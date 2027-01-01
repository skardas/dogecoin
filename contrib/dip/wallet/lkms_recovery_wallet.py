#!/usr/bin/env python3
"""Core wallet Legacy Key Migration Safety (LKMS) on regtest, part 2.

2  reorg below the activation height: readiness blocks the release, the
   recorded exposure stays
3  concurrent signing: pstbrelease and releasepstbgroup from two threads at
   once never use one stateful position twice
4  stateful exhaustion in normal group flows: three groups share one stateful
   migration key; after two are released the third is blocked by
   signing_capacity, and no position is used twice
5  a real refund through the new checks: it confirms, the plan is refunded,
   its migration lock ends and its coin is uncovered again
6  importmulti: keys imported without a rescan from the start are
   scan_incomplete (coverage unknown); a rescan from the start clears it

Test keys come from fixed seeds (no real keys).
Usage: lkms_recovery_wallet.py ./src/dogecoind"""
import hashlib, os, sys, threading, time
from decimal import Decimal
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "wallet-vectors", "coverage"))
from common import *
import coverage as cov

ARGS = ["-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130"]
node = Node(sys.argv[1], ARGS)
VERBOSE = os.environ.get("VERBOSE")


def log(*a):
    if VERBOSE:
        print(*a, flush=True)


def wif(seed, compressed=True):
    secret = (int.from_bytes(hashlib.sha256(b"lkms-fixture/" + seed.encode()).digest(), "big") % cov.N).to_bytes(32, "big")
    return cov.base58check(b"\xef" + secret + (b"\x01" if compressed else b""))


def seed_address(seed):
    return cov.p2pkh_address(cov.seed_key(seed)[0], 111)


def outs(txid, addr):
    tx = node.getrawtransaction(txid, 1)
    return ["%s:%d" % (txid, o["n"]) for o in tx["vout"] if o["scriptPubKey"].get("addresses") == [addr]]


TEST_COINS = []


def as_json(outpoints):
    return [{"txid": o.split(":")[0], "vout": int(o.split(":")[1])} for o in outpoints]


def fund_safe(outputs):
    """fund() that never spends a test coin: they are locked for the call."""
    locked = {"%s:%d" % (x["txid"], x["vout"]) for x in node.listlockunspent()}
    mine = [o for o in TEST_COINS if o not in locked]
    if mine:
        node.lockunspent(False, as_json(mine))
    try:
        return fund(node, outputs)
    finally:
        if mine:
            node.lockunspent(True, as_json(mine))


def pay(addr, amount):
    coin = outs(fund_safe({addr: Decimal(amount)}), addr)[0]
    TEST_COINS.append(coin)
    return coin


def key_of(report, addr):
    return [k for k in report["keys"] if addr in k["addresses"]][0]


def parse_witness_sig(hexstr):
    """The release signature: the first witness item of the last input."""
    b, i = bytes.fromhex(hexstr), 0
    def rd(n):
        nonlocal i
        i += n
        return b[i - n:i]
    def cs():
        n = rd(1)[0]
        return n if n < 253 else int.from_bytes(rd({253: 2, 254: 4, 255: 8}[n]), "little")
    rd(4)
    assert b[i] == 0
    rd(2)
    nin = cs()
    for _ in range(nin):
        rd(36); rd(cs()); rd(4)
    for _ in range(cs()):
        rd(8); rd(cs())
    wit = []
    for _ in range(nin):
        wit.append([rd(cs()) for _ in range(cs())])
    return wit[-1][0]


def position(hexstr):
    """The stateful SHRINCS position (height byte, index), or None if stateless."""
    sig = parse_witness_sig(hexstr)
    return None if sig[0] == 0xff else (sig[0], sig[17])


def remaining(migration_address):
    return [p for p in node.listpstbplans() if p["migration_address"] == migration_address][0]["stateful_remaining"]


def parallel(fn, n=2):
    results, errors = [], []
    def run():
        try:
            results.append(fn())
        except Exception as e:
            errors.append(e)
    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results, errors


try:
    node.start()
    mine_to(node, 118)
    gen_to = node.getnewp2mraddress("B")["address"]
    gen = lambda n=1: node.generatetoaddress(n, gen_to)
    pq = node.getnewp2mraddress("B")["address"]
    fund_safe({pq: Decimal("5000")})
    names = ("R1", "E1", "S1", "S2", "S3", "C1", "F1")
    count = {"R1": 2, "E1": 2, "S1": 4, "S2": 4, "S3": 4, "C1": 2, "F1": 1}
    addr = {n: node.getnewaddress() for n in names}
    coins = {n: [pay(addr[n], 10 + i) for i in range(count[n])] for n in names}
    m1, m2, m3 = seed_address("lkms-multi-1"), seed_address("lkms-multi-2"), seed_address("lkms-multi-3")
    coins["M"] = [pay(m1, 3), pay(m2, 4), pay(m3, 5)]
    gen()  # 119

    # --- 2. reorg below H_S -------------------------------------------------------
    GR = node.preparepstbgroup([addr["R1"]])
    gen()  # 120
    fund_safe({b["commitment_address"]: b["est_fee"] for b in GR["batches"]})
    t, n = coins["E1"][0].split(":")
    raw = node.createrawtransaction([{"txid": t, "vout": int(n)}], {node.getnewaddress(): Decimal("9.9")})
    spendE = node.sendrawtransaction(node.signrawtransaction(raw)["hex"])
    fork = node.generatetoaddress(1, gen_to)[0]  # 121: funding and the exposing spend
    gen(3)  # 124
    g = node.getpstbgroup(GR["group_id"])
    assert g["summary"]["funded_batches"] == 1 and "activation_not_reached" in g["summary"]["blocking_reasons"], g["summary"]
    assert g["group_status"] == "awaiting_maturity" and not g["summary"]["release_ready"], g
    expect_error(lambda: node.releasepstbgroup(GR["group_id"]), "activation_not_reached")
    kE = key_of(node.inspectpstbcoverage([addr["E1"]]), addr["E1"])
    assert kE["exposure_status"] == "known_exposed" and kE["first_exposed_txid"] == spendE, kE
    node.invalidateblock(fork)  # back to 120, still below H_S
    assert node.getblockcount() == 120
    g = node.getpstbgroup(GR["group_id"])
    assert not g["summary"]["release_ready"] and "activation_not_reached" in g["summary"]["blocking_reasons"], g["summary"]
    assert g["summary"]["funded_batches"] == 0 and "batch_unfunded" in g["summary"]["blocking_reasons"], g["summary"]
    expect_error(lambda: node.releasepstbgroup(GR["group_id"]), "not ready")
    kE = key_of(node.inspectpstbcoverage([addr["E1"]]), addr["E1"])
    assert kE["exposure_status"] == "known_exposed" and kE["first_exposed_txid"] == spendE, kE
    node.reconsiderblock(fork)
    assert node.getblockcount() == 124
    assert node.getpstbgroup(GR["group_id"])["summary"]["funded_batches"] == 1
    log("reorg ok")

    # --- setup for 3, 4 and 5 ---------------------------------------------------
    W1 = cov.batch_weight([181], {"release_witness_bytes": 747})  # one coin per stateful sweep
    SA = node.preparepstbgroup([addr["S1"]], {"stateful": True, "max_weight": W1})
    key = SA["migration_address"]
    SB = node.preparepstbgroup([addr["S2"]], {"migration_address": key, "max_weight": W1})
    SC = node.preparepstbgroup([addr["S3"]], {"migration_address": key, "max_weight": W1})
    for G in (SA, SB, SC):
        assert G["stateful"] and G["sized_for_stateful"] and len(G["batches"]) == 4, G
    GC = node.preparepstbgroup([addr["C1"]], {"stateful": True, "max_weight": W1})
    assert GC["sized_for_stateful"] and len(GC["batches"]) == 2, GC
    PF = node.pstbprepare(coins["F1"], Decimal("1"))
    fund_safe({b["commitment_address"]: b["est_fee"] for G in (SA, SB, SC, GC) for b in G["batches"]})
    fund_safe({PF["address"]: Decimal("1")})
    gen()  # 125
    mine_to(node, 140, gen_to)
    assert remaining(key) == 9 and remaining(GC["migration_address"]) == 9

    # --- 3. concurrent signing ----------------------------------------------------
    res, err = parallel(lambda: node.pstbrelease(GC["plans"][0]))
    assert not err and len(res) == 2, (res, err)
    pos = [position(r["hex"]) for r in res]
    res, err = parallel(lambda: node.releasepstbgroup(GC["group_id"]))
    released = [x for r in res for x in r["released"]]
    assert len(released) == 2 and len({x["txid"] for x in released}) == 2, (res, err)
    assert len(res) + len(err) == 2 and all("not ready" in str(e) for e in err), err
    pos += [position(node.getrawtransaction(x["txid"])) for x in released]
    assert None not in pos and len(set(pos)) == 4, pos  # four signatures, four positions
    assert remaining(GC["migration_address"]) == 5, remaining(GC["migration_address"])
    gen()
    assert node.getpstbgroup(GC["group_id"])["group_status"] == "completed"
    log("concurrent ok", pos)

    # --- 4. stateful exhaustion -----------------------------------------------------
    used = []
    for G, left in ((SA, 5), (SB, 1)):
        r = node.releasepstbgroup(G["group_id"])
        assert len(r["released"]) == 4 and not r["failed"], r
        used += [position(node.getrawtransaction(x["txid"])) for x in r["released"]]
        assert remaining(key) == left, (remaining(key), left)
        gen()
        assert node.getpstbgroup(G["group_id"])["group_status"] == "completed"
    assert None not in used and len(set(used)) == 8, used
    g = node.getpstbgroup(SC["group_id"])
    assert g["stateful_remaining"] == 1 and "signing_capacity" in g["summary"]["blocking_reasons"], g
    assert not g["summary"]["release_ready"] and g["group_status"] == "ready", g  # lifecycle word only
    expect_error(lambda: node.releasepstbgroup(SC["group_id"]), "signing_capacity")
    assert remaining(key) == 1  # nothing was signed
    log("exhaustion ok", used)

    # --- 5. refund ------------------------------------------------------------------
    plan = [p for p in node.listpstbplans() if p["plan"] == PF["plan"]][0]
    mine_to(node, 125 + 300, gen_to)
    r = node.pstbrefund(PF["plan"], None, Decimal("0.01"))
    assert r["ready"], r
    refund = node.sendrawtransaction(r["hex"])
    gen()
    assert node.gettransaction(refund)["confirmations"] == 1
    plan = [p for p in node.listpstbplans() if p["plan"] == PF["plan"]][0]
    assert plan["status"] == "refunded", plan
    locked = {"%s:%d" % (x["txid"], x["vout"]) for x in node.listlockunspent()}
    assert coins["F1"][0] not in locked, locked
    kF = key_of(node.inspectpstbcoverage([addr["F1"]]), addr["F1"])
    assert kF["coverage_status"] == "incomplete" and kF["uncovered"][0]["reason"] == "not_in_plan", kF
    log("refund ok")
    # --- 6. importmulti ---------------------------------------------------------
    imp = lambda a, seed, ts, rescan: node.importmulti(
        [{"scriptPubKey": {"address": a}, "keys": [wif(seed)], "timestamp": ts}], {"rescan": rescan})
    assert imp(m1, "lkms-multi-1", 0, False)[0]["success"]
    k = key_of(node.inspectpstbcoverage([m1]), m1)
    assert k["coverage_status"] == "unknown" and k["unknown_reasons"] == ["scan_incomplete"], k
    expect_error(lambda: node.pstbprepare([coins["M"][0]], Decimal("1")), "cannot verify")
    # A rescan from "now" does not read the key's older history. Later
    # blocks get a time 4 hours ahead, so that "now" minus the 2 hour margin
    # starts the scan above the coins.
    node.setmocktime(int(time.time()) + 4 * 3600)
    gen(12)
    assert imp(m3, "lkms-multi-3", "now", True)[0]["success"]
    k = key_of(node.inspectpstbcoverage([m3]), m3)
    assert k["coverage_status"] == "unknown" and "scan_incomplete" in k["unknown_reasons"], k
    # A rescan from the start: the history is known again (for every key).
    assert imp(m2, "lkms-multi-2", 0, True)[0]["success"]
    for a in (m1, m2, m3):
        k = key_of(node.inspectpstbcoverage([a]), a)
        assert k["scan_complete"] and k["coverage_status"] == "incomplete" and k["total_utxos"] == 1, k
    log("importmulti ok")

    print("PASS lkms recovery wallet", node.getblockcount())
finally:
    node.stop()
