#!/usr/bin/env python3
"""Core wallet PSTB v3 on regtest: approval, commitment, release and refund.

In v3 the legacy keys approve only the migration key. The recipient and the
fee are chosen at release.

Usage: pstb_wallet.py ./src/dogecoind
Set CORE_SIGNED_OUT=file.json to export releases and refunds for pstb_xverify_test.go."""
import sys, os
from decimal import Decimal
sys.path.insert(0, os.path.dirname(__file__))
from common import *

node = Node(sys.argv[1], ["-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130"])
node.start()
try:
    mine_to(node, 116)
    expect_error(lambda: node.pstbprepare([], 1), "not protected yet")
    mine_to(node, 118)
    a1, a2, a3, a4 = (node.getnewaddress() for _ in range(4))
    t = fund(node, {a1: Decimal("5"), a2: Decimal("7"), a3: Decimal("2"), a4: Decimal("3")})
    node.generate(1)

    def coin(addr):
        tx = node.getrawtransaction(t, 1)
        return "%s:%d" % (t, [o["n"] for o in tx["vout"] if o["scriptPubKey"].get("addresses") == [addr]][0])

    dest = node.getnewp2mraddress("D")["address"]
    # Plan 1: two legacy inputs, refund key, stateful release key. No recipient yet.
    p1 = node.pstbprepare([coin(a1), coin(a2)], Decimal("1"), {"stateful": True})
    assert p1["locktime"] == 129 and p1["input_total"] == Decimal("12") and "refund_root" in p1, p1
    # Plan 2: refund only. Plan 3: original 40-byte body without refund.
    p2 = node.pstbprepare([coin(a3)], Decimal("1"))
    p3 = node.pstbprepare([coin(a4)], Decimal("1"), {"refund": False})
    assert "refund_root" not in p3
    # The template inputs stay locked across a restart.
    inputs = {coin(a1), coin(a2), coin(a3), coin(a4)}
    locked = lambda: {"%s:%d" % (x["txid"], x["vout"]) for x in node.listlockunspent()}
    assert inputs <= locked(), locked()
    node.stop()
    node.start()
    assert inputs <= locked(), locked()

    # Fund all three commitments in phase 1 with ordinary wallet coins.
    f = fund(node, {p1["address"]: Decimal("1"), p2["address"]: Decimal("1"), p3["address"]: Decimal("1")})
    node.generate(1)  # confirmed at 120
    ftx = node.getrawtransaction(f, 1)
    def commit(p):
        return "%s:%d" % (f, [o["n"] for o in ftx["vout"] if o["scriptPubKey"]["hex"] == p["scriptPubKey"]][0])

    plans = {x["plan"]: x for x in node.listpstbplans()}
    assert set(plans) == {p1["plan"], p2["plan"], p3["plan"]}, plans
    assert plans[p1["plan"]]["funding"] == commit(p1) and plans[p1["plan"]]["funding_height"] == 120, plans
    assert plans[p1["plan"]]["input_total"] == Decimal("12") and len(plans[p1["plan"]]["inputs"]) == 2
    assert plans[p1["plan"]]["refund"] and not plans[p3["plan"]]["refund"]
    assert plans[p1["plan"]]["address"] == p1["address"] and plans[p1["plan"]]["locktime"] == 129
    early = node.pstbrelease(p1["plan"], commit(p1), {dest: Decimal("12.5")})
    assert not early["ready"] and early["fee"] == Decimal("0.5"), early
    expect_error(lambda: node.sendrawtransaction(early["hex"]), "")
    expect_error(lambda: node.pstbrefund(p3["plan"], commit(p3), Decimal("0.1")), "no refund key")
    expect_error(lambda: node.pstbrelease(p1["plan"], commit(p2), {dest: 1}), "commitment")
    expect_error(lambda: node.pstbrelease("00" * 32, commit(p1), {dest: 1}), "Unknown PSTB plan")
    expect_error(lambda: node.pstbrelease(p1["plan"], commit(p1), {node.getnewaddress(): 1}), "P2PKH")
    expect_error(lambda: node.pstbrelease(p1["plan"], commit(p1), {dest: 14}), "exceed")

    # v3 shape: one 0x83 authorization output per legacy input, then the payment.
    d = node.decoderawtransaction(early["hex"])
    assert d["locktime"] == 129 and len(d["vout"]) == 3, d
    assert d["vout"][0]["scriptPubKey"]["hex"] == d["vout"][1]["scriptPubKey"]["hex"]
    assert d["vout"][0]["scriptPubKey"]["hex"].startswith("6a20") and d["vout"][0]["value"] == 0
    assert all(v["sequence"] == 0xfffffffe and v["scriptSig"]["asm"].split()[0].endswith("[SINGLE|ANYONECANPAY]")
               for v in d["vin"][:2]), d["vin"]

    mine_to(node, 129)  # the last block that may pay a P2PKH coinbase
    # The owner can choose another recipient or fee at release, with no new wait.
    other = node.getnewp2mraddress("B")["address"]
    r1a = node.pstbrelease(p1["plan"], commit(p1), {other: Decimal("12.9")})
    r1 = node.pstbrelease(p1["plan"], commit(p1), {dest: Decimal("12.4"), other: Decimal("0.5")})
    r3 = node.pstbrelease(p3["plan"], commit(p3), {dest: Decimal("3.9")})
    assert r1a["ready"] and r1["ready"] and r3["ready"], (r1a["ready"], r1["ready"], r3["ready"])
    assert r1a["fee"] == Decimal("0.1") and r1["fee"] == Decimal("0.1") and r3["fee"] == Decimal("0.1")
    # A changed payment breaks the migration key's signature.
    out3 = node.decoderawtransaction(r3["hex"])["vout"][1]["scriptPubKey"]["hex"]
    swap = node.decoderawtransaction(r1a["hex"])["vout"][2]["scriptPubKey"]["hex"]
    assert out3 != swap and out3 in r3["hex"]
    expect_error(lambda: node.sendrawtransaction(r3["hex"].replace(out3, swap)), "")
    exports = []
    def export(kind, hexstr):
        tip = node.getblockcount()
        spent = []
        for vin in node.decoderawtransaction(hexstr)["vin"]:
            o = node.gettxout(vin["txid"], vin["vout"], True)
            spent.append({"height": tip - o["confirmations"] + 1, "value": int(o["value"] * 100000000),
                          "script": o["scriptPubKey"]["hex"]})
        exports.append({"kind": kind, "hex": hexstr, "height": tip + 1, "spent": spent})
    export("release", r1["hex"])
    export("release", r3["hex"])
    s1 = node.sendrawtransaction(r1["hex"])
    s3 = node.sendrawtransaction(r3["hex"])
    node.generatetoaddress(1, dest)
    assert node.getblockcount() == 130 and node.getrawmempool() == []
    assert node.getrawtransaction(s1, 1)["confirmations"] == 1
    assert node.getrawtransaction(s3, 1)["confirmations"] == 1
    assert r1a["txid"] not in node.getrawmempool()
    expect_error(lambda: node.sendrawtransaction(r1a["hex"]), "")  # the commitment is already spent
    entry = [e for e in node.listp2mraddresses() if e["purpose"] == "pstb-migration" and e["stateful"]][0]
    assert entry["stateful_remaining"] == 6, entry  # three releases of plan 1 used three positions

    # Plan 2 is refunded instead: 300 blocks after the commitment confirmed at 120.
    rf = node.pstbrefund(p2["plan"], commit(p2), Decimal("0.01"))
    assert not rf["ready"], rf
    mine_to(node, 419, dest)
    rf = node.pstbrefund(p2["plan"], commit(p2), Decimal("0.01"))
    assert rf["ready"], rf
    export("refund", rf["hex"])
    refund_txid = node.sendrawtransaction(rf["hex"])
    node.generatetoaddress(1, dest)
    mine = {u["txid"]: u for u in node.listp2mrunspent()}
    assert mine[refund_txid]["purpose"] == "pstb-refund" and mine[refund_txid]["amount"] == Decimal("0.99"), mine
    expect_error(lambda: node.sendrawtransaction(node.pstbrelease(p2["plan"], commit(p2), {dest: 2})["hex"]), "")

    # The refunded output and the sweep payment (after the two authorization outputs) are ordinary wallet P2MR coins.
    raw = node.createrawtransaction([{"txid": refund_txid, "vout": 0}, {"txid": s1, "vout": 2}],
                                    {dest: Decimal("13.3")})
    s = node.signrawtransaction(raw)
    assert s["complete"], s
    node.sendrawtransaction(s["hex"])
    node.generatetoaddress(1, dest)
    assert node.getrawmempool() == []
    if os.environ.get("CORE_SIGNED_OUT"):
        import json
        with open(os.environ["CORE_SIGNED_OUT"], "w") as f:
            json.dump({"genesis": node.getblockhash(0), "commit": 118, "activation": 130, "delay": 10,
                       "txs": exports}, f)
    print("PASS pstb wallet", node.getblockcount())
finally:
    node.stop()
