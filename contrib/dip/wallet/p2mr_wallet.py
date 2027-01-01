#!/usr/bin/env python3
"""Core wallet P2MR signing on regtest: policies A-D, stateful SHRINCS,
mixed inputs and an encrypted wallet.

Usage: p2mr_wallet.py ./src/dogecoind
Set CORE_SIGNED_OUT=file.json to export the signed transactions for
p2mr_xverify_test.go, which checks them with the DogeGo verifier."""
import sys, os
from decimal import Decimal
sys.path.insert(0, os.path.dirname(__file__))
from common import *

binary = sys.argv[1]
node = Node(binary, ["-p2mrheight=120"])
node.start()
records = []
def record(hexstr):
    tx = node.decoderawtransaction(hexstr)
    spent = []
    for vin in tx["vin"]:
        o = node.gettxout(vin["txid"], vin["vout"], True)
        spent.append({"value": int(o["value"] * 100000000), "script": o["scriptPubKey"]["hex"]})
    records.append({"hex": hexstr, "spent": spent})
try:
    mine_to(node, 118)
    expect_error(lambda: node.getnewp2mraddress("B"), "P2MR is not active")
    mine_to(node, 120)

    for unsupported in ("A", "C"):
        expect_error(lambda: node.getnewp2mraddress(unsupported, {"stateful": True}),
                     "Stateful signing requires policy B or D")
    assert node.listp2mraddresses() == []
    addrs = {p: node.getnewp2mraddress(p) for p in "ABCD"}
    stateful = node.getnewp2mraddress("B", {"stateful": True})
    expect_error(lambda: node.getnewp2mraddress("E"), "Policy must be")
    for p, a in addrs.items():
        assert node.validateaddress(a["address"])["isvalid"], a
        assert a["scriptPubKey"] == "5220" + a["root"]
    assert [k["algorithm"] for k in addrs["D"]["keys"]] == ["shrincs", "falcon1024"]
    assert addrs["D"]["keys"][0]["anchor"] != addrs["D"]["keys"][1]["anchor"]
    assert len(node.listp2mraddresses()) == 5

    outs = {a["address"]: Decimal("10") for a in addrs.values()}
    outs[stateful["address"]] = Decimal("10")
    fund(node, outs)
    node.generate(1)
    utxos = node.listp2mrunspent()
    assert len(utxos) == 5, utxos
    by_addr = {u["address"]: u for u in utxos}

    sink = node.getnewp2mraddress("B")["address"]
    sizes = {}
    for p, a in addrs.items():
        u = by_addr[a["address"]]
        raw = node.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]}], {sink: Decimal("9.9")})
        signed = node.signrawtransaction(raw)
        assert signed["complete"], (p, signed)
        record(signed["hex"])
        txid = node.sendrawtransaction(signed["hex"])
        sizes[p] = len(signed["hex"]) // 2
        print("policy", p, "spent", txid, "bytes", sizes[p])

    # Stateful SHRINCS: two spends use positions 0 and 1 and shrink the witness.
    u = by_addr[stateful["address"]]
    raw = node.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]}],
                                    {stateful["address"]: Decimal("9.9")})
    # A non-directory is a deterministic storage failure even when run as root.
    markers = os.path.join(node.datadir, "regtest", "shrincs-reservations")
    with open(markers, "x"):
        failed = node.signrawtransaction(raw)
        assert not failed["complete"] and "reservation marker" in failed["errors"][0]["error"], failed
        assert failed["hex"] == raw
        saved = next(e for e in node.listp2mraddresses() if e["root"] == stateful["root"])
        assert saved["stateful_remaining"] == 9, saved
    os.unlink(markers)
    s1 = node.signrawtransaction(raw)
    assert s1["complete"], s1
    record(s1["hex"])
    t1 = node.sendrawtransaction(s1["hex"])
    assert len(s1["hex"]) // 2 < sizes["B"] - 4000, (len(s1["hex"]) // 2, sizes["B"])
    entry = [e for e in node.listp2mraddresses() if e["root"] == stateful["root"]][0]
    assert entry["stateful_remaining"] == 8, entry
    node.generate(1)

    # Mixed transaction: a legacy input and a P2MR input in one signrawtransaction call.
    legacy = [x for x in node.listunspent() if x["amount"] > 1][0]
    raw = node.createrawtransaction(
        [{"txid": t1, "vout": 0}, {"txid": legacy["txid"], "vout": legacy["vout"]}],
        {sink: Decimal("9.8") + legacy["amount"] - Decimal("1")})
    mixed = node.signrawtransaction(raw)
    assert mixed["complete"], mixed
    record(mixed["hex"])
    node.sendrawtransaction(mixed["hex"])
    node.generate(1)
    assert node.getrawmempool() == []

    # A tampered witness is rejected by the node.
    u = [x for x in node.listp2mrunspent() if x["address"] == sink and x["amount"] == Decimal("9.9")][0]
    raw = node.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]}], {sink: Decimal("9")})
    good = node.signrawtransaction(raw)["hex"]
    bad = good[:-200] + ("00" if good[-200:-198] != "00" else "11") + good[-198:]
    expect_error(lambda: node.sendrawtransaction(bad), "")

    # Missing prevout data is reported, not guessed.
    raw2 = node.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]}, {"txid": "11" * 32, "vout": 0}], {sink: Decimal("9")})
    r = node.signrawtransaction(raw2)
    assert not r["complete"] and "every previous output" in str(r["errors"]), r

    # Encrypted wallet: P2MR keys follow walletlock.
    node.encryptwallet("pw")
    node.proc.wait(timeout=120)
    node.start()
    expect_error(lambda: node.signrawtransaction(raw), "walletpassphrase")
    node.walletpassphrase("pw", 60)
    r = node.signrawtransaction(raw)
    assert r["complete"], r
    node.sendrawtransaction(r["hex"])
    node.generate(1)

    # Wallet tracking: P2MR coins are the wallet's, but never in the legacy selection.
    def outpoints(us):
        return sorted((u["txid"], u["vout"]) for u in us)
    tracked = node.listp2mrunspent()
    assert tracked and outpoints(tracked) == outpoints(node.listp2mrunspent(1, True)), tracked
    scripts = {u["scriptPubKey"] for u in tracked}
    assert not [x for x in node.listunspent(0) if x["scriptPubKey"] in scripts]

    # Stateful positions are also reserved outside wallet.dat.
    reserved = os.listdir(os.path.join(node.datadir, "regtest", "shrincs-reservations"))
    assert sorted(r[-2:] for r in reserved) == ["-0", "-1"], reserved  # first spend, mixed spend

    # sendp2mr pays from P2MR coins only; change goes to a new policy B key.
    dest = node.getnewaddress()
    keys = len(node.listp2mraddresses())
    node.walletlock()
    expect_error(lambda: node.sendp2mr({dest: Decimal("5")}), "walletpassphrase")
    node.walletpassphrase("pw", 60)
    total = sum(u["amount"] for u in tracked)
    expect_error(lambda: node.sendp2mr({dest: total}), "Insufficient P2MR funds")
    # Refused before a change key or a signature position is used.
    expect_error(lambda: node.sendp2mr({dest: Decimal("0.00001")}), "dust")
    assert len(node.listp2mraddresses()) == keys
    sent = node.sendp2mr({dest: Decimal("5")})
    tx = node.decoderawtransaction(sent["hex"])
    spent = {(v["txid"], v["vout"]) for v in tx["vin"]}
    assert spent <= set(outpoints(tracked)), (spent, tracked)
    assert len(node.listp2mraddresses()) == keys + 1
    node.generate(1)
    assert node.getreceivedbyaddress(dest) == Decimal("5")
    change = [o for o in tx["vout"] if o["scriptPubKey"]["hex"].startswith("5220")]
    assert len(change) == 1 and (sent["txid"], change[0]["n"]) in outpoints(node.listp2mrunspent())
    print("sendp2mr", sent["txid"], "fee", sent["fee"])

    # -salvagewallet keeps the P2MR records.
    before = outpoints(node.listp2mrunspent())
    node.stop()
    node.start(["-salvagewallet"])
    assert len(node.listp2mraddresses()) == keys + 1
    assert outpoints(node.listp2mrunspent()) == before
    node.walletpassphrase("pw", 60)
    default = node.getnewp2mraddress()
    assert default["policy"] == "D" and not default["stateful"]
    assert [k["algorithm"] for k in default["keys"]] == ["shrincs", "falcon1024"]
    if os.environ.get("CORE_SIGNED_OUT"):
        import json
        with open(os.environ["CORE_SIGNED_OUT"], "w") as f:
            json.dump({"genesis": node.getblockhash(0), "txs": records}, f)
    print("PASS p2mr wallet", node.getblockcount())
finally:
    node.stop()
