#!/usr/bin/env python3
"""Core wallet PSTB on regtest: plan, commitment, release and refund.

The legacy keys sign at prepare with ALL|ANYONECANPAY (0x81). The one output
pays all the coins to a new migration key in this wallet. The commitment holds
the hash of the signed template; its value is the fee of the sweep.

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
    mine_to(node, 117)
    expect_error(lambda: node.pstbprepare([], 1), "not protected yet")
    mine_to(node, 118)
    a1, a2, a3, a4 = (node.getnewaddress() for _ in range(4))
    t = fund(node, {a1: Decimal("5"), a2: Decimal("7"), a3: Decimal("2"), a4: Decimal("3")})
    node.generate(1)

    def coin(addr):
        tx = node.getrawtransaction(t, 1)
        return "%s:%d" % (t, [o["n"] for o in tx["vout"] if o["scriptPubKey"].get("addresses") == [addr]][0])

    dest = node.getnewp2mraddress("D")["address"]
    # Plan 1: two legacy inputs, stateful migration key. No recipient yet.
    p1 = node.pstbprepare([coin(a1), coin(a2)], Decimal("1"), {"stateful": True})
    assert p1["locktime"] == 129 and p1["input_total"] == Decimal("12") and len(p1["migration_root"]) == 64 and "refund_root" not in p1, p1
    # Plan 2 is refunded later. Every plan can be refunded by its migration key.
    p2 = node.pstbprepare([coin(a3)], Decimal("1"))
    p3 = node.pstbprepare([coin(a4)], Decimal("1"))
    expect_error(lambda: node.pstbprepare([coin(a4)], Decimal("1"), {"refund": False}), "Unknown option")
    # The template inputs stay locked across a restart.
    inputs = {coin(a1), coin(a2), coin(a3), coin(a4)}
    locked = lambda: {"%s:%d" % (x["txid"], x["vout"]) for x in node.listlockunspent()}
    assert inputs <= locked(), locked()
    node.stop()
    node.start()
    assert inputs <= locked(), locked()

    # Fund all three commitments in phase 1 with ordinary wallet coins. The
    # plan does not fix the value: plan 2 gets more and plan 3 gets less.
    f = fund(node, {p1["address"]: Decimal("1"), p2["address"]: Decimal("2"), p3["address"]: Decimal("0.5")})
    node.generate(1)  # confirmed at 120
    ftx = node.getrawtransaction(f, 1)
    def commit(p):
        return "%s:%d" % (f, [o["n"] for o in ftx["vout"] if o["scriptPubKey"]["hex"] == p["scriptPubKey"]][0])

    plans = {x["plan"]: x for x in node.listpstbplans()}
    assert set(plans) == {p1["plan"], p2["plan"], p3["plan"]}, plans
    # The wallet watches the commitments, but they are not P2MR coins it can send.
    scripts = {p["scriptPubKey"] for p in (p1, p2, p3)}
    assert not [u for u in node.listp2mrunspent(0) if u["scriptPubKey"] in scripts], node.listp2mrunspent(0)
    assert plans[p1["plan"]]["funding"] == commit(p1) and plans[p1["plan"]]["funding_height"] == 120, plans
    assert plans[p1["plan"]]["input_total"] == Decimal("12") and len(plans[p1["plan"]]["inputs"]) == 2
    assert plans[p1["plan"]]["address"] == p1["address"] and plans[p1["plan"]]["locktime"] == 129
    early = node.pstbrelease(p1["plan"], commit(p1))
    assert not early["ready"] and early["fee"] == Decimal("1"), early  # the fee is the commitment
    expect_error(lambda: node.sendrawtransaction(early["hex"]), "")
    assert not node.pstbrefund(p3["plan"], commit(p3), Decimal("0.1"))["ready"]  # too early
    expect_error(lambda: node.pstbrelease(p1["plan"], commit(p2)), "commitment")
    expect_error(lambda: node.pstbrelease("00" * 32, commit(p1)), "Unknown PSTB plan")
    expect_error(lambda: node.pstbrelease(p1["plan"], commit(p1), {dest: 1}), "")  # no chosen outputs

    # Plan 4 is cancelled: its legacy coin is spent by another transaction before H_S.
    status = lambda p: [x for x in node.listpstbplans() if x["plan"] == p["plan"]][0]["status"]
    a5 = node.getnewaddress()
    t5 = fund(node, {a5: Decimal("4")})
    node.generate(1)
    n5 = [o["n"] for o in node.getrawtransaction(t5, 1)["vout"] if o["scriptPubKey"].get("addresses") == [a5]][0]
    p4 = node.pstbprepare(["%s:%d" % (t5, n5)], Decimal("1"))
    assert status(p4) == "open"
    node.lockunspent(True, [{"txid": t5, "vout": n5}])
    other = node.signrawtransaction(node.createrawtransaction([{"txid": t5, "vout": n5}], {node.getnewaddress(): Decimal("3.9")}))
    node.sendrawtransaction(other["hex"])
    assert status(p4) == "pending"
    node.generate(1)
    assert status(p4) == "cancelled" and status(p1) == "funded", node.listpstbplans()

    # Sweep shape: 0x81 legacy signatures made at prepare, and exactly one output
    # that hands all the coins to the plan's migration key.
    d = node.decoderawtransaction(early["hex"])
    assert d["locktime"] == 129 and len(d["vout"]) == 1, d
    assert d["vout"][0]["scriptPubKey"]["hex"] == "5220" + p1["migration_root"] and d["vout"][0]["value"] == Decimal("12"), d
    assert all(v["sequence"] == 0xfffffffe and v["scriptSig"]["asm"].split()[0].endswith("[ALL|ANYONECANPAY]")
               for v in d["vin"][:2]), d["vin"]

    mine_to(node, 129)  # the last block that may pay a P2PKH coinbase
    r1 = node.pstbrelease(p1["plan"], commit(p1))
    r3 = node.pstbrelease(p3["plan"], commit(p3))
    assert r1["ready"] and r3["ready"], (r1["ready"], r3["ready"])
    assert r1["fee"] == Decimal("1") and r3["fee"] == Decimal("0.5")
    # The legacy signatures are the same in every release of a plan.
    assert [v["scriptSig"]["hex"] for v in node.decoderawtransaction(r1["hex"])["vin"][:2]] == \
        [v["scriptSig"]["hex"] for v in d["vin"][:2]]
    # The commitment witness is [signature, body, d7] with body = C || P (80 bytes).
    w1 = node.decoderawtransaction(r1["hex"])["vin"][-1]["txinwitness"]
    assert len(w1) == 3 and len(w1[1]) == 160 and w1[1][:64] == p1["plan"] and w1[2] == "d7", w1
    w3 = node.decoderawtransaction(r3["hex"])["vin"][-1]["txinwitness"]
    # The two plans use different migration keys, so their bodies end differently.
    assert w3[1][64:] != w1[1][64:]
    # The output cannot go to another key.
    out3 = "5220" + p3["migration_root"]
    assert out3 in r3["hex"]
    expect_error(lambda: node.sendrawtransaction(r3["hex"].replace(out3, "5220" + p1["migration_root"])), "")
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
    # A second release of a sent plan is refused before it signs.
    expect_error(lambda: node.pstbrelease(p1["plan"], commit(p1)), "Already sent, waiting for confirmation")
    assert status(p1) == "pending"
    node.generatetoaddress(1, dest)
    assert status(p1) == "released" and status(p3) == "released" and status(p2) == "ready"
    assert status(p4) == "cancelled"
    assert node.getblockcount() == 130 and node.getrawmempool() == []
    assert node.getrawtransaction(s1, 1)["confirmations"] == 1
    assert node.getrawtransaction(s3, 1)["confirmations"] == 1
    expect_error(lambda: node.sendrawtransaction(early["hex"]), "")  # the commitment is already spent
    moved = {u["txid"]: u for u in node.listp2mrunspent()}
    assert moved[s1]["purpose"] == "pstb-migration" and moved[s1]["amount"] == Decimal("12"), moved
    entry = [e for e in node.listp2mraddresses() if e["purpose"] == "pstb-migration" and e["stateful"]][0]
    assert entry["stateful_remaining"] == 7, entry  # two releases of plan 1 used two positions
    plan1 = [x for x in node.listpstbplans() if x["plan"] == p1["plan"]][0]
    assert plan1["stateful"] and plan1["migration_root"] == p1["migration_root"] == entry["root"], plan1

    # From H_S sendp2mr refuses new P2PKH outputs before it signs.
    expect_error(lambda: node.sendp2mr({node.getnewaddress(): Decimal("1")}),
                 "From block 130 new P2PKH outputs are not allowed. Send to a P2MR address.")
    again = [e for e in node.listp2mraddresses() if e["root"] == entry["root"]][0]
    assert again["stateful_remaining"] == 7, again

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
    assert mine[refund_txid]["purpose"] == "pstb-migration" and mine[refund_txid]["amount"] == Decimal("1.99"), mine
    # A refunded plan is over: its status says so and its legacy coin is free again.
    assert status(p2) == "refunded" and "funding" not in [x for x in node.listpstbplans() if x["plan"] == p2["plan"]][0]
    assert coin(a3) not in locked() and status(p1) == "released" and status(p4) == "cancelled", locked()
    expect_error(lambda: node.sendrawtransaction(node.pstbrelease(p2["plan"], commit(p2))["hex"]), "")

    # The refunded output and the sweep payment are ordinary wallet P2MR coins.
    raw = node.createrawtransaction([{"txid": refund_txid, "vout": 0}, {"txid": s1, "vout": 0}],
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
    if os.environ.get("CORE_BLOCKS_OUT"):
        # The chain for wallet-vectors: every block and the names of the PSTB
        # transactions. Then run: wallet-vectors/audit.py --write pstb
        import gzip, json
        blocks = [node.getblock(node.getblockhash(h), False) for h in range(1, node.getblockcount() + 1)]
        names = {s1: "release-plan-1", s3: "release-plan-3", refund_txid: "refund-plan-2"}
        with gzip.open(os.environ["CORE_BLOCKS_OUT"], "wt") as f:
            json.dump({"Blocks": blocks, "Names": names, "Invalid": []}, f)

    # After the wallet-vectors chain: a plan made after H_S (DIP-PSTB allows
    # it) and funded by a sponsor, a transaction that this wallet did not make.
    node.stop()
    node.start()
    assert status(p2) == "refunded" and coin(a3) not in locked(), locked()
    # A new plan may use the freed coin; the refunded plan does not unlock it again.
    p6 = node.pstbprepare([coin(a3)], Decimal("1"))
    node.listpstbplans()
    assert coin(a3) in locked() and status(p6) == "open" and status(p2) == "refunded", locked()
    legacy = [u for u in node.listunspent() if u["scriptPubKey"].startswith("76a914") and u["spendable"]][0]
    p5 = node.pstbprepare(["%s:%d" % (legacy["txid"], legacy["vout"])], Decimal("1"))
    assert status(p5) == "open"
    node.stop()
    node.start(["-wallet=sponsor.dat"])
    sponsor = node.getnewp2mraddress("B")["address"]
    node.stop()
    node.start()
    node.sendp2mr({sponsor: Decimal("5"), p6["address"]: Decimal("1")})
    node.generatetoaddress(1, dest)
    f6 = [x for x in node.listpstbplans() if x["plan"] == p6["plan"]][0]["funding"]
    assert status(p6) == "funded" and status(p2) == "refunded"
    node.stop()
    node.start(["-wallet=sponsor.dat"])
    paid = node.sendp2mr({p5["address"]: Decimal("1")})["txid"]
    node.generatetoaddress(1, sponsor)
    funded_at = node.getblockcount()
    node.stop()
    node.start()
    plan5 = [x for x in node.listpstbplans() if x["plan"] == p5["plan"]][0]
    assert plan5["status"] == "funded" and plan5["funding"].startswith(paid + ":") and plan5["funding_height"] == funded_at, plan5
    assert not node.pstbrelease(p5["plan"], plan5["funding"])["ready"]
    mine_to(node, funded_at + 9, dest)
    assert status(p5) == "ready" and status(p6) == "ready"
    # The new plan on the refunded plan's freed coin is released. The refunded
    # plan stays refunded, with its refund output, while the release waits and
    # after it confirms.
    s6 = node.sendrawtransaction(node.pstbrelease(p6["plan"], f6)["hex"])
    old = lambda: [x for x in node.listpstbplans() if x["plan"] == p2["plan"]][0]
    assert status(p6) == "pending" and old()["status"] == "refunded", old()
    node.generatetoaddress(1, dest)
    assert status(p6) == "released" and node.gettransaction(s6)["confirmations"] == 1
    assert old()["status"] == "refunded" and old()["refund"] == refund_txid + ":0" and \
        old()["refund_amount"] == Decimal("1.99"), old()
    r5 = node.pstbrelease(p5["plan"], plan5["funding"])
    assert r5["ready"] and r5["fee"] == Decimal("1"), r5
    s5 = node.sendrawtransaction(r5["hex"])
    node.generatetoaddress(1, dest)
    assert status(p5) == "released" and node.gettransaction(s5)["confirmations"] == 1
    print("PASS pstb wallet", node.getblockcount())
finally:
    node.stop()
