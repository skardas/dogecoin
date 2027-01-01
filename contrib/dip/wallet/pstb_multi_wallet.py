#!/usr/bin/env python3
"""Core wallet PSTB on regtest: one migration key for many commitments.

DIP-PSTB allows the same migration key P for several commitments, also when
different templates have the same output value. Each sweep still needs its own
SHRINCS release signature over the whole transaction, and a stateful key must
never use a position twice. This test covers:

- pstbprepare with migration_address: reuse, checks and errors
- the same template again (same commitment), another template for the same
  coins (output value, order), other coins with the same and another value,
  coins shared between plans
- several fundings of one commitment, each with its own release and refund
  height; a sweep with one funding keeps the refund of the others
- default and chosen fundings for pstbrelease and pstbrefund
- swapped signatures and fundings, merged inputs, extra and missing inputs,
  changed outputs: the node rejects all of them
- conflicting sweeps (refused before signing), fee replacement of a waiting
  sweep of the same plan, child pays for parent
- stateful positions shared by the plans of one key, concurrent signing,
  kill -9 after a stateful release, exhaustion (stateless fallback) and no
  reuse after a restore
- restart, backupwallet restored into a fresh node, seed restore and reorg

Usage: pstb_multi_wallet.py ./src/dogecoind
Set CORE_BLOCKS_OUT=wallet-vectors/pstb-multi.blocks.json.gz to record the chain."""
import sys, os, shutil, tempfile, threading
from decimal import Decimal
sys.path.insert(0, os.path.dirname(__file__))
from common import *

ARGS = ["-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130"]
node = Node(sys.argv[1], ARGS)
VERBOSE = os.environ.get("VERBOSE")


def log(*a):
    if VERBOSE:
        print(*a, flush=True)


# --- transaction bytes -------------------------------------------------------
def parse_tx(hexstr):
    b, i = bytes.fromhex(hexstr), 0
    def rd(n):
        nonlocal i
        i += n
        return b[i - n:i]
    def cs():
        n = rd(1)[0]
        return n if n < 253 else int.from_bytes(rd({253: 2, 254: 4, 255: 8}[n]), "little")
    t = {"ver": rd(4)}
    wit = b[i] == 0
    if wit:
        rd(2)
    t["vin"] = [[rd(36), rd(cs()), rd(4), []] for _ in range(cs())]
    t["vout"] = [[rd(8), rd(cs())] for _ in range(cs())]
    if wit:
        for x in t["vin"]:
            x[3] = [rd(cs()) for _ in range(cs())]
    t["lock"] = rd(4)
    assert i == len(b)
    return t


def ser_cs(n):
    return bytes([n]) if n < 253 else b"\xfd" + n.to_bytes(2, "little")


def ser_tx(t):
    wit = any(x[3] for x in t["vin"])
    out = t["ver"] + (b"\0\1" if wit else b"")
    out += ser_cs(len(t["vin"])) + b"".join(p + ser_cs(len(s)) + s + q for p, s, q, _ in t["vin"])
    out += ser_cs(len(t["vout"])) + b"".join(v + ser_cs(len(s)) + s for v, s in t["vout"])
    if wit:
        for x in t["vin"]:
            out += ser_cs(len(x[3])) + b"".join(ser_cs(len(w)) + w for w in x[3])
    return (out + t["lock"]).hex()


def wire(outpoint):
    txid, n = outpoint.split(":")
    return bytes.fromhex(txid)[::-1] + int(n).to_bytes(4, "little")


def release_sig(hexstr):
    return parse_tx(hexstr)["vin"][-1][3][0]


def position(sig):
    """The stateful SHRINCS position (height byte, index), or None if stateless."""
    return None if sig[0] == 0xff else (sig[0], sig[17])


def bech32m(hrp, root_hex):
    bits = int(root_hex, 16) << 4
    words = [2] + [(bits >> i) & 31 for i in range(255, -1, -5)]
    chk = 1
    for v in [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + words + [0] * 6:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i, g in enumerate([0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]):
            if top & (1 << i):
                chk ^= g
    chk ^= 0x2bc830a3
    words += [(chk >> i) & 31 for i in range(25, -1, -5)]
    return hrp + "1" + "".join("qpzry9x8gf2tvdw0s3jn54khce6mua7l"[x] for x in words)


def rejected(hexstr, label):
    msg = expect_error(lambda: node.sendrawtransaction(hexstr), "")
    assert "-26" in msg or "-25" in msg, msg
    log("rejected", label, msg)
    return msg


try:
    node.start()
    mine_to(node, 118)
    words = node.setp2mrseed()["mnemonic"]
    # From H_S a block may not pay a P2PKH coinbase.
    dest = node.getnewp2mraddress("B")["address"]
    gen = lambda: node.generatetoaddress(1, dest)
    def drain():
        while node.getrawmempool():
            gen()
    legacy = {n: node.getnewaddress() for n in ("a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9")}
    values = {"a1": 5, "a2": 7, "a3": 12, "a4": 3, "a5": 4, "a6": 6, "a7": 2, "a8": 8, "a9": 9}
    t = fund(node, {legacy[n]: Decimal(values[n]) for n in legacy})
    gen()  # the legacy coins are born at 119
    ltx = node.getrawtransaction(t, 1)
    def coin(n):
        return "%s:%d" % (t, [o["n"] for o in ltx["vout"] if o["scriptPubKey"].get("addresses") == [legacy[n]]][0])
    plans = lambda: {x["plan"]: x for x in node.listpstbplans()}
    plan = lambda p: plans()[p["plan"]]
    status = lambda p: plan(p)["status"]
    def fundings(p):
        return {f["outpoint"]: f for f in plan(p)["fundings"]}
    def remaining(addr_root):
        return [e for e in node.listp2mraddresses() if e["root"] == addr_root][0].get("stateful_remaining")

    # --- 1. migration keys -----------------------------------------------
    X1 = node.pstbprepare([coin("a1"), coin("a2")], Decimal("1"))
    assert not X1["existing"] and not X1["stateful"] and X1["output_value"] == Decimal("12"), X1
    MK = X1["migration_address"]
    assert MK == bech32m("dcrt", X1["migration_root"]), X1
    # The same coins, the same key and the same template: the same commitment.
    X1b = node.pstbprepare([coin("a1"), coin("a2")], Decimal("1"), {}, MK)
    X1c = node.pstbprepare([coin("a1"), coin("a2")], Decimal("1"), {"migration_address": MK})
    assert X1b["plan"] == X1c["plan"] == X1["plan"] and X1b["address"] == X1["address"], (X1, X1b)
    assert X1b["existing"] and X1c["existing"]
    # The same coins and key, another template: another output value or order.
    X2 = node.pstbprepare([coin("a1"), coin("a2")], Decimal("1"), {"migration_address": MK, "output_value": Decimal("11")})
    X2o = node.pstbprepare([coin("a2"), coin("a1")], Decimal("1"), {}, MK)
    # Other coins, the same value (12) and another value (3). X5 shares a2 with X1.
    X3 = node.pstbprepare([coin("a3")], Decimal("1"), {}, MK)
    X4 = node.pstbprepare([coin("a4")], Decimal("1"), {}, MK)
    X5 = node.pstbprepare([coin("a2"), coin("a5")], Decimal("1"), {}, MK)
    ids = [p["plan"] for p in (X1, X2, X2o, X3, X4, X5)]
    assert len(set(ids)) == 6 and len({p["address"] for p in (X1, X2, X2o, X3, X4, X5)}) == 6, ids
    assert all(p["migration_root"] == X1["migration_root"] and not p["existing"] for p in (X2, X2o, X3, X4, X5))
    assert X2["output_value"] == Decimal("11") and X3["output_value"] == Decimal("12") == X1["output_value"]
    # By default every plan gets a new key (best for privacy).
    Z = node.pstbprepare([coin("a9")], Decimal("1"))
    assert Z["migration_root"] != X1["migration_root"]
    # A policy B receive address of the wallet can be the migration key too.
    brecv = node.getnewp2mraddress("B")
    W = node.pstbprepare([coin("a9")], Decimal("1"), {}, brecv["address"])
    assert W["migration_root"] == brecv["root"] and W["migration_address"] == brecv["address"], W

    # Stateful: a new stateful key S, used again by Y2 and Y3.
    Y1 = node.pstbprepare([coin("a6")], Decimal("1"), {"stateful": True})
    S = Y1["migration_address"]
    assert Y1["stateful"] and Y1["stateful_remaining"] == 9, Y1
    Y2 = node.pstbprepare([coin("a7")], Decimal("1"), {}, S)
    Y3 = node.pstbprepare([coin("a8")], Decimal("1"), {"stateful": True}, S)
    assert Y2["stateful"] and Y3["stateful"] and Y2["migration_root"] == Y3["migration_root"] == Y1["migration_root"]

    # Wrong keys are refused before any legacy key signs: no plan is made.
    before = set(plans())
    other = node.getnewaddress()
    bad = [
        ({"stateful": False}, S, "this key is stateful"),
        ({"stateful": True}, MK, "this key is stateless"),
        ({}, other, "not a legacy address"),
        ({}, node.getnewp2mraddress("D")["address"], "policy B address"),
        ({}, node.getnewp2mraddress("A")["address"], "policy B address"),
        ({}, node.getnewp2mraddress("C")["address"], "policy B address"),
        ({}, bech32m("dcrt", "11" * 32), "not a key of this wallet"),
        ({}, bech32m("doge", X1["migration_root"]), "not a P2MR address of this network"),
        ({}, bech32m("tdge", X1["migration_root"]), "not a P2MR address of this network"),
        ({}, "dcrt1zzzz", "Invalid migration address"),
        ({"migration_address": MK}, S, "Two different migration addresses"),
        ({"output_value": Decimal("13")}, None, "at most the sum of the coins"),
        ({"output_value": Decimal("0")}, None, "must be positive"),
        ({"output_value": Decimal("0.00001")}, None, "too small (dust)"),
        ({"recipient": MK}, None, "Unknown option"),
    ]
    for opts, addr, text in bad:
        args = [[coin("a9")], Decimal("1"), opts] + ([addr] if addr else [])
        expect_error(lambda: node.pstbprepare(*args), text)
    assert set(plans()) == before

    # --- 2. fundings: several per commitment -------------------------------
    f = fund(node, {X1["address"]: Decimal("1"), X2["address"]: Decimal("1"), X3["address"]: Decimal("0.5"),
                    X4["address"]: Decimal("1"), X5["address"]: Decimal("1"), Y1["address"]: Decimal("1"),
                    Y2["address"]: Decimal("1"), Y3["address"]: Decimal("1")})
    # Unconfirmed first.
    assert [x["status"] for x in plan(X1)["fundings"]] == ["unconfirmed"] and status(X1) == "funded"
    gen()  # 120
    ftx = node.getrawtransaction(f, 1)
    def out_of(txid, p):
        tx = node.getrawtransaction(txid, 1)
        return "%s:%d" % (txid, [o["n"] for o in tx["vout"] if o["scriptPubKey"]["hex"] == p["scriptPubKey"]][0])
    f1a, f2, f3, f4, f5 = (out_of(f, p) for p in (X1, X2, X3, X4, X5))
    fy1, fy2, fy3 = (out_of(f, p) for p in (Y1, Y2, Y3))
    fy1b = out_of(fund(node, {Y1["address"]: Decimal("0.7")}), Y1)
    gen()  # 121
    f1c = out_of(fund(node, {X1["address"]: Decimal("0.1")}), X1)  # a small commitment
    gen()  # 122
    f1b = out_of(fund(node, {X1["address"]: Decimal("2.5")}), X1)
    gen()  # 123
    gen()
    f2b = out_of(fund(node, {X2["address"]: Decimal("0.8")}), X2)
    gen()  # 125
    mine_to(node, 129, dest)

    # Each funding has its own heights: release max(130, h + 10), refund h + 300.
    fx1 = fundings(X1)
    assert list(fx1) == [f1a, f1c, f1b], fx1
    assert (fx1[f1c]["height"], fx1[f1c]["release_height"], fx1[f1c]["refund_height"], fx1[f1c]["amount"]) == (122, 132, 422, Decimal("0.1")), fx1
    assert (fx1[f1a]["height"], fx1[f1a]["release_height"], fx1[f1a]["refund_height"], fx1[f1a]["status"]) == (120, 130, 420, "ready"), fx1
    assert (fx1[f1b]["height"], fx1[f1b]["release_height"], fx1[f1b]["refund_height"], fx1[f1b]["status"]) == (123, 133, 423, "waiting"), fx1
    assert fx1[f1a]["amount"] == Decimal("1") and fx1[f1b]["amount"] == Decimal("2.5")
    assert fx1[f1a]["can_release"] and not fx1[f1b]["can_release"] and not fx1[f1a]["can_refund"]
    assert plan(X1)["funding"] == f1a and plan(X1)["funding_height"] == 120 and status(X1) == "ready"
    fx2 = fundings(X2)
    assert [(x["status"], x["release_height"], x["refund_height"]) for x in fx2.values()] == [("ready", 130, 420), ("waiting", 135, 425)], fx2
    assert plan(X2o)["fundings"] == [] and status(X2o) == "open"
    for p in (X1, X2, X3, X4, X5):
        assert plan(p)["migration_address"] == MK, plan(p)

    # --- 3. stateful releases of two plans with one key, and CPFP ----------
    sigs = []  # every stateful signature of S
    rY1 = node.pstbrelease(Y1["plan"])  # default: the oldest ready funding
    assert rY1["funding"] == fy1 and rY1["ready"], rY1
    rY2 = node.pstbrelease(Y2["plan"], fy2)
    sigs += [release_sig(rY1["hex"]), release_sig(rY2["hex"])]
    assert remaining(Y1["migration_root"]) == 7 and plan(Y3)["stateful_remaining"] == 7
    sY1 = node.sendrawtransaction(rY1["hex"])
    sY2 = node.sendrawtransaction(rY2["hex"])
    # CPFP: the owner spends the waiting sweep output with a higher fee.
    rX4 = node.pstbrelease(X4["plan"])
    assert rX4["ready"] and rX4["fee"] == Decimal("1")
    sX4 = node.sendrawtransaction(rX4["hex"])
    child_to = node.getnewp2mraddress("B")["address"]
    child = node.signrawtransaction(node.createrawtransaction([{"txid": sX4, "vout": 0}], {child_to: Decimal("2.5")}))
    assert child["complete"], child
    sChild = node.sendrawtransaction(child["hex"])
    assert {sY1, sY2, sX4, sChild} <= set(node.getrawmempool())
    gen()  # 130
    assert node.getrawmempool() == []
    assert all(node.gettransaction(x)["confirmations"] == 1 for x in (sY1, sY2, sX4, sChild))
    assert status(Y1) == status(Y2) == status(X4) == "released"
    fy = fundings(Y1)
    # Y1 is released; its second funding can only be refunded now.
    assert fy[fy1]["status"] == "swept" and fy[fy1]["spent_by"] == sY1, fy
    assert fy[fy1b]["status"] == "refund-waiting" and fy[fy1b]["refund_height"] == 421, fy
    # A refused call does not use a position.
    expect_error(lambda: node.pstbrelease(Y1["plan"], fy1b), "Input already spent")
    assert remaining(Y1["migration_root"]) == 7

    # --- 4. swapped signatures, merged inputs, changed outputs ------------
    mine_to(node, 132, dest)  # both fundings of X1 are ready now
    assert [x["status"] for x in plan(X1)["fundings"]] == ["ready", "ready", "ready"]
    rA = node.pstbrelease(X1["plan"])
    assert rA["funding"] == f1a and rA["ready"] and rA["fee"] == Decimal("1"), rA
    rB = node.pstbrelease(X1["plan"], f1b)
    assert rB["ready"] and rB["fee"] == Decimal("2.5"), rB
    r3 = node.pstbrelease(X3["plan"], f3)
    r2 = node.pstbrelease(X2["plan"], f2)
    assert r3["ready"] and r2["ready"] and r2["fee"] == Decimal("2"), r2  # 1 from the coins + 1 commitment
    rT3 = r3["hex"]
    A, B, T3 = parse_tx(rA["hex"]), parse_tx(rB["hex"]), parse_tx(rT3)
    # The legacy signatures of one template are the same in every release.
    assert [x[1] for x in A["vin"][:2]] == [x[1] for x in B["vin"][:2]]
    # The release signature of one funding does not work for another.
    m = parse_tx(rB["hex"]); m["vin"][-1][3][0] = A["vin"][-1][3][0]
    rejected(ser_tx(m), "release signature of f1a on f1b")
    m = parse_tx(rA["hex"]); m["vin"][-1][0] = wire(f1b)
    rejected(ser_tx(m), "release of f1a pointed at f1b")
    # Two plans with the same key and the same value: signatures do not swap.
    m = parse_tx(rT3); m["vin"][-1][3][0] = A["vin"][-1][3][0]
    rejected(ser_tx(m), "release signature of plan X1 on plan X3")
    # Merging both plans into one sweep with one output of 12 fails.
    for last in (A["vin"][-1], T3["vin"][-1]):
        m = parse_tx(rA["hex"]); m["vin"] = A["vin"][:2] + T3["vin"][:1] + [last]
        rejected(ser_tx(m), "merged legacy inputs of X1 and X3")
    # An extra or a missing legacy input, or another order, fails.
    m = parse_tx(rA["hex"]); m["vin"] = A["vin"][:2] + T3["vin"][:1] + A["vin"][2:]
    rejected(ser_tx(m), "extra legacy input")
    m = parse_tx(rA["hex"]); m["vin"] = A["vin"][:1] + A["vin"][2:]
    rejected(ser_tx(m), "missing legacy input")  # the output is then more than the inputs
    m = parse_tx(rA["hex"]); m["vin"] = [A["vin"][1], A["vin"][0], A["vin"][2]]
    rejected(ser_tx(m), "another order")
    # The output is fixed: another value or another key fails.
    m = parse_tx(rA["hex"]); m["vout"][0][0] = (1199000000).to_bytes(8, "little")
    rejected(ser_tx(m), "lower output value")
    m = parse_tx(rA["hex"]); m["vout"][0][1] = bytes.fromhex("5220" + Y1["migration_root"])
    rejected(ser_tx(m), "output to another key")
    # Legacy coins cannot move without a valid commitment input.
    m = parse_tx(rA["hex"]); m["vin"] = A["vin"][:2]
    rejected(ser_tx(m), "template without commitment")
    assert node.getrawmempool() == []

    # --- 5. conflicting sweeps and fee replacement ------------------------
    sA = node.sendrawtransaction(rA["hex"])
    assert status(X1) == "pending" and fundings(X1)[f1a]["status"] == "sweep-pending"
    assert fundings(X1)[f1a]["spent_by"] == sA
    # While one sweep waits, no other sweep of these coins is signed.
    expect_error(lambda: node.pstbrelease(X1["plan"], f1b), "Already sent, waiting for confirmation")
    expect_error(lambda: node.pstbrelease(X2["plan"], f2), "Already sent, waiting for confirmation")
    expect_error(lambda: node.pstbrelease(X5["plan"], f5), "Already sent, waiting for confirmation")
    expect_error(lambda: node.pstbrelease(X1["plan"], f1a), "Already sent, waiting for confirmation")
    expect_error(lambda: node.pstbrefund(X1["plan"], f1a, Decimal("0.1")), "Already sent, waiting for confirmation")
    # Replacement is only for a waiting sweep of the same plan, with a higher fee.
    expect_error(lambda: node.pstbrelease(X2["plan"], f2, {"replace": True}), "Only a waiting sweep of the same plan")
    expect_error(lambda: node.pstbrelease(X1["plan"], f1a, {"replace": True}), "already uses this commitment")
    expect_error(lambda: node.pstbrelease(X1["plan"], f1b, {"recipient": True}), "Unknown option")
    # A smaller commitment cannot replace the waiting sweep: refused before signing.
    expect_error(lambda: node.pstbrelease(X1["plan"], f1c, {"replace": True}), "clearly higher fee")
    rR = node.pstbrelease(X1["plan"], f1b, {"replace": True})
    assert rR["ready"] and rR["fee"] == Decimal("2.5"), rR
    sR = node.sendrawtransaction(rR["hex"])
    assert sR in node.getrawmempool() and sA not in node.getrawmempool()
    assert fundings(X1)[f1b]["status"] == "sweep-pending" and fundings(X1)[f1a]["status"] == "ready"
    # The replaced sweep still counts in the wallet until the new one confirms.
    expect_error(lambda: node.pstbrelease(X1["plan"], f1a, {"replace": True}), "Already sent, waiting for confirmation")
    s3 = node.sendrawtransaction(r3["hex"])
    gen()  # 133
    assert node.getrawmempool() == []
    snap_tip = node.getblockcount()
    assert status(X1) == "released" and status(X3) == "released"
    # Plans that share a coin with the released plan are cancelled. Their
    # commitments, and the unused one of X1, stay for the refund.
    assert status(X2) == status(X2o) == status(X5) == "cancelled", plans()
    fx1 = fundings(X1)
    assert fx1[f1b]["status"] == "swept" and fx1[f1b]["spent_by"] == sR, fx1
    assert fx1[f1a]["status"] == "refund-waiting" and fx1[f1a]["refund_height"] == 420, fx1
    assert fx1[f1c]["status"] == "refund-waiting" and fx1[f1c]["refund_height"] == 422, fx1
    assert [x["status"] for x in plan(X2)["fundings"]] == ["refund-waiting", "refund-waiting"]
    assert [x["refund_height"] for x in plan(X2)["fundings"]] == [420, 425]
    assert [x["status"] for x in plan(X5)["fundings"]] == ["refund-waiting"]
    # Nothing else can spend the coins now.
    expect_error(lambda: node.sendrawtransaction(r2["hex"]), "")
    expect_error(lambda: node.sendrawtransaction(rA["hex"]), "")
    expect_error(lambda: node.pstbrelease(X2["plan"], f2), "Input already spent")
    expect_error(lambda: node.pstbrelease(X1["plan"]), "no confirmed unspent commitment that can release")
    # Both sweeps pay the same key, with the same value, in separate sweeps.
    moved = [u for u in node.listp2mrunspent() if u["scriptPubKey"] == "5220" + X1["migration_root"]]
    assert sorted(u["amount"] for u in moved) == [Decimal("12"), Decimal("12")], moved

    # --- 6. reorg ----------------------------------------------------------
    snapshot = node.listpstbplans()
    top = node.getbestblockhash()
    node.invalidateblock(top)
    assert status(X1) == "pending" and fundings(X1)[f1b]["status"] == "sweep-pending"
    assert status(X2) == "pending" and status(X3) == "pending"
    node.reconsiderblock(top)
    assert node.getbestblockhash() == top and node.listpstbplans() == snapshot
    # Deeper: without block 123 the larger funding of X1 is unconfirmed again.
    b123 = node.getblockhash(123)
    node.invalidateblock(b123)
    assert node.getblockcount() == 122
    fx1 = fundings(X1)
    assert fx1[f1b]["status"] == "unconfirmed" and fx1[f1a]["status"] == "waiting", fx1
    assert status(X1) == "funded"
    node.reconsiderblock(b123)
    assert node.getbestblockhash() == top
    assert node.listpstbplans() == snapshot, (node.listpstbplans(), snapshot)

    # --- 7. restart --------------------------------------------------------
    # Unspent locked coins (a spent coin may stay in the lock list until a restart).
    locked = lambda: {"%s:%d" % (x["txid"], x["vout"]) for x in node.listlockunspent()
                      if node.gettxout(x["txid"], x["vout"]) is not None}
    held = locked()
    node.stop()
    node.start()
    now = node.listpstbplans()
    for x, y in zip(now, snapshot):
        if x != y:
            log("DIFF", {k: (x.get(k), y.get(k)) for k in set(x) | set(y) if x.get(k) != y.get(k)})
    log("locked", held ^ locked())
    assert now == snapshot and locked() == held and coin("a9") in held, held

    # --- 8. backupwallet, restored into a fresh node ----------------------
    node.backupwallet("multi-backup.dat")
    backup = os.path.join(node.datadir, "regtest", "backups", "multi-backup.dat")
    assert os.path.exists(backup), backup
    blocks = [node.getblock(node.getblockhash(h), False) for h in range(1, node.getblockcount() + 1)]
    node.stop()
    fresh = Node(sys.argv[1], ARGS, datadir=tempfile.mkdtemp(prefix="dipw-restore-"))
    os.makedirs(os.path.join(fresh.datadir, "regtest"))
    shutil.copy(backup, os.path.join(fresh.datadir, "regtest", "wallet.dat"))
    fresh.start()
    for raw in blocks:
        assert fresh.submitblock(raw) is None
    assert fresh.getbestblockhash() == top
    def without_counts(ps):
        return [{k: v for k, v in x.items() if k != "stateful_remaining"} for x in ps]
    restored = fresh.listpstbplans()
    assert without_counts(restored) == without_counts(snapshot), (restored, snapshot)
    # The copy cannot know which stateful positions the old wallet used
    # after the backup: its stateful keys sign statelessly from now on.
    skey = [e for e in fresh.listp2mraddresses() if e["root"] == Y1["migration_root"]][0]
    assert skey["stateful"] and skey["stateful_remaining"] == 0, skey
    assert [x["stateful_remaining"] for x in restored if x["plan"] == Y3["plan"]] == [0]
    r = fresh.pstbrelease(Y3["plan"], fy3)
    assert r["ready"] and position(release_sig(r["hex"])) is None  # stateless
    expect_error(lambda: fresh.pstbprepare([coin("a9")], Decimal("1"), {}, S), "no stateful signatures left")
    fresh.stop()
    fresh.start()  # the copy is now at home here; the count stays 0
    assert [e for e in fresh.listp2mraddresses() if e["root"] == Y1["migration_root"]][0]["stateful_remaining"] == 0
    fresh.stop()
    node.start()
    assert remaining(Y1["migration_root"]) == 7  # the original wallet is unchanged
    assert node.listpstbplans() == snapshot

    # --- 9. concurrent stateful signing -----------------------------------
    results, errors = [], []
    def sign():
        try:
            results.append(node.pstbrelease(Y3["plan"], fy3))
        except Exception as e:
            errors.append(e)
    workers = [threading.Thread(target=sign) for _ in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert not errors and len(results) == 4, errors
    sigs += [release_sig(x["hex"]) for x in results]
    assert remaining(Y1["migration_root"]) == 3
    assert len({position(s) for s in sigs}) == len(sigs) == 6, [position(s) for s in sigs]

    # --- 10. kill -9 right after a stateful release ------------------------
    crash = node.pstbrelease(Y3["plan"], fy3)
    sigs.append(release_sig(crash["hex"]))
    node.proc.kill()
    node.proc.wait()
    node.proc = None
    node.start()
    assert remaining(Y1["migration_root"]) == 2
    after = node.pstbrelease(Y3["plan"], fy3)
    sigs.append(release_sig(after["hex"]))
    assert len({position(s) for s in sigs}) == len(sigs) == 8, [position(s) for s in sigs]
    sY3 = node.sendrawtransaction(after["hex"])
    gen()  # 134
    assert status(Y3) == "released" and node.gettransaction(sY3)["confirmations"] == 1
    # The last position: an early refund of Y1's unused funding (not valid yet).
    early = node.pstbrefund(Y1["plan"], None, Decimal("0.01"))
    assert early["funding"] == fy1b and not early["ready"], early
    sigs.append(release_sig(early["hex"]))
    assert len({position(s) for s in sigs}) == len(sigs) == 9 and None not in [position(s) for s in sigs]
    assert remaining(Y1["migration_root"]) == 0 and plan(Y1)["stateful_remaining"] == 0
    # Exhausted: no new plan may use the key as a stateful key.
    expect_error(lambda: node.pstbprepare([coin("a9")], Decimal("1"), {}, S), "no stateful signatures left")

    # --- 11. seed restore ---------------------------------------------------
    node.stop()
    node.start(["-wallet=recovered.dat"])
    node.setp2mrseed(words, "", {"gap": 5})
    assert node.listpstbplans() == []  # plans live only in wallet.dat
    keys = {e["root"]: e for e in node.listp2mraddresses()}
    assert X1["migration_root"] in keys and Y1["migration_root"] in keys
    assert not keys[Y1["migration_root"]]["stateful"]  # recovered keys are stateless
    expect_error(lambda: node.pstbprepare([coin("a9")], Decimal("1"), {"stateful": True}, S), "this key is stateless")
    found = sorted(u["amount"] for u in node.listp2mrunspent() if u["scriptPubKey"] == "5220" + X1["migration_root"])
    assert found == [Decimal("12"), Decimal("12")], found
    node.stop()
    node.start()

    # --- 12. refunds: each commitment on its own ---------------------------
    mine_to(node, 419, dest)
    fx1 = fundings(X1)
    assert fx1[f1a]["status"] == "refundable" and fx1[f1a]["can_refund"], fx1
    fx2 = fundings(X2)
    assert fx2[f2]["status"] == "refundable" and fx2[f2b]["status"] == "refund-waiting", fx2
    assert fundings(Y1)[fy1b]["status"] == "refund-waiting"
    rf1 = node.pstbrefund(X1["plan"], None, Decimal("0.01"))
    assert rf1["funding"] == f1a and rf1["ready"], rf1
    sf1 = node.sendrawtransaction(rf1["hex"])
    assert not node.pstbrefund(X2["plan"], f2b, Decimal("0.01"))["ready"]  # 425
    rf2 = node.pstbrefund(X2["plan"], None, Decimal("0.01"))
    assert rf2["funding"] == f2 and rf2["ready"], rf2
    sf2 = node.sendrawtransaction(rf2["hex"])
    expect_error(lambda: node.pstbrefund(X2["plan"], f2, Decimal("0.02")), "Already sent, waiting for confirmation")
    rf5 = node.pstbrefund(X5["plan"], None, Decimal("0.01"))
    # A refund signature of one commitment does not work for another.
    m = parse_tx(rf5["hex"]); m["vin"][0][3][0] = release_sig(rf1["hex"])
    rejected(ser_tx(m), "refund signature of f1a on f5")
    m = parse_tx(rf1["hex"]); m["vin"][0][0] = wire(f5)
    rejected(ser_tx(m), "refund of f1a pointed at f5")
    sf5 = node.sendrawtransaction(rf5["hex"])
    drain()  # 420 to 422: the block verification budget takes two stateless spends
    assert node.getblockcount() == 422
    assert status(X1) == "released" and fundings(X1)[f1a]["status"] == "refunded", plan(X1)
    assert status(X5) == "refunded" and status(X2) == "cancelled"
    # The exhausted stateful key still signs, statelessly (valid from 421).
    rfy = node.pstbrefund(Y1["plan"], None, Decimal("0.01"))
    assert rfy["funding"] == fy1b and rfy["ready"] and position(release_sig(rfy["hex"])) is None, rfy
    sfy = node.sendrawtransaction(rfy["hex"])
    drain()
    mine_to(node, 424, dest)
    # The small commitment of X1 is refunded too (0.1 - 0.01).
    rf1c = node.pstbrefund(X1["plan"], None, Decimal("0.01"))
    assert rf1c["funding"] == f1c and rf1c["ready"], rf1c
    sf1c = node.sendrawtransaction(rf1c["hex"])
    rf2b = node.pstbrefund(X2["plan"], None, Decimal("0.01"))
    assert rf2b["funding"] == f2b and rf2b["ready"], rf2b
    sf2b = node.sendrawtransaction(rf2b["hex"])
    drain()
    assert status(X2) == "refunded" and [x["status"] for x in plan(X2)["fundings"]] == ["refunded", "refunded"]
    assert status(X1) == "released" and [x["status"] for x in plan(X1)["fundings"]] == ["refunded", "refunded", "swept"]
    assert status(Y1) == "released" and [x["status"] for x in plan(Y1)["fundings"]] == ["swept", "refunded"]
    assert status(X3) == status(X4) == status(Y2) == status(Y3) == "released"
    assert status(Z) == status(W) == "open"

    if os.environ.get("CORE_BLOCKS_OUT"):
        # The chain for wallet-vectors. Then run: wallet-vectors/audit.py --write pstb-multi
        import gzip, json
        blocks = [node.getblock(node.getblockhash(h), False) for h in range(1, node.getblockcount() + 1)]
        names = {sY1: "release-stateful-plan-1", sY2: "release-stateful-plan-2", sX4: "release-value-3",
                 sChild: "cpfp-child", sR: "release-replacement-larger-commitment", s3: "release-same-key-same-value",
                 sY3: "release-stateful-plan-3", sf1: "refund-unused-commitment", sf2: "refund-cancelled-plan",
                 sf5: "refund-overlapping-plan", sfy: "refund-stateless-after-exhaustion",
                 sf2b: "refund-later-funding", sf1c: "refund-small-commitment"}
        with gzip.open(os.environ["CORE_BLOCKS_OUT"], "wt") as out:
            json.dump({"Blocks": blocks, "Names": names, "Invalid": []}, out)
    print("PASS pstb multi wallet", node.getblockcount())
finally:
    node.stop()
