#!/usr/bin/env python3
"""Core wallet Legacy Key Migration Safety (LKMS) on regtest.

A PSTB sweep shows the public key of every legacy key it spends. Other coins
of the same key (both P2PKH address forms) are then exposed unless they are
protected by an older commitment. This test checks the wallet rules that
keep a migration complete. They are wallet policy only: the node still
accepts a consensus-valid sweep that leaves coins of its key behind.

A  key discovery and coverage: one key with several coins, several keys,
   compressed and uncompressed forms, complete / incomplete / unknown
   (import without rescan, address-only watch key), watch-only, immature
   coinbase, coins locked with lockunspent
B  groups: several commitments, batches that share a legacy key and a
   migration key, mixed maturity, a missing commitment, a new coin after the
   commitment, partial release, conflicts, several fundings of one batch
C  migration lock, exposure, fee limits, concurrent group creation,
   restart, kill -9 after signing, reorg, backup/restore (no position reuse),
   merged sweeps and swapped signatures, cancel
D  a consensus-valid sweep with incomplete coverage: the node accepts it, the
   wallet refuses it by default (pstbrelease and releasepstbgroup)

Test keys come from fixed seeds (no real keys).
Usage: lkms_wallet.py ./src/dogecoind"""
import hashlib, os, shutil, sys, tempfile, threading
from decimal import Decimal
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "wallet-vectors", "coverage"))
from common import *
import coverage as cov

ARGS = ["-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130"]
node = Node(sys.argv[1], ARGS)
VERBOSE = os.environ.get("VERBOSE")
WARNING = "This migration does not cover all known coins controlled by the same legacy key."


def log(*a):
    if VERBOSE:
        print(*a, flush=True)


def wif(seed, compressed):
    secret = (int.from_bytes(hashlib.sha256(b"lkms-fixture/" + seed.encode()).digest(), "big") % cov.N).to_bytes(32, "big")
    return cov.base58check(b"\xef" + secret + (b"\x01" if compressed else b""))


def seed_addresses(seed):
    comp, unc = cov.seed_key(seed)
    return comp.hex(), cov.p2pkh_address(comp, 111), cov.p2pkh_address(unc, 111)


def outs(txid, addr):
    tx = node.getrawtransaction(txid, 1)
    return ["%s:%d" % (txid, o["n"]) for o in tx["vout"] if o["scriptPubKey"].get("addresses") == [addr]]


def pay(addr, amount):
    t = fund(node, {addr: Decimal(amount)})
    return outs(t, addr)[0]


def key_of(report, addr):
    return [k for k in report["keys"] if addr in k["addresses"]][0]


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


def rejected(hexstr, label):
    msg = expect_error(lambda: node.sendrawtransaction(hexstr), "")
    assert "-26" in msg or "-25" in msg, msg
    log("rejected", label, msg)


try:
    node.start()
    mine_to(node, 118)
    gen_to = node.getnewp2mraddress("B")["address"]
    gen = lambda n=1: node.generatetoaddress(n, gen_to)
    pq = node.getnewp2mraddress("B")["address"]
    fund(node, {pq: Decimal("5000")})  # post-quantum coins for commitments after H_S

    addr = {n: node.getnewaddress() for n in ("K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8", "K9", "K10", "K11")}
    coins = {}
    plan_of = {"K1": 3, "K2": 2, "K3": 2, "K4": 1, "K5": 5, "K6": 3, "K7": 2, "K8": 2, "K9": 1, "K10": 2, "K11": 3}
    for n, count in plan_of.items():
        coins[n] = [pay(addr[n], 10 + i) for i in range(count)]
    # Both address forms of one imported test key, a watch-only key with a
    # public key, an address-only watch key and a key imported without rescan.
    both_id, both_c, both_u = seed_addresses("lkms-wallet-both")
    node.importprivkey(wif("lkms-wallet-both", True), "", False)
    node.importprivkey(wif("lkms-wallet-both", False), "", False)
    watch_id, watch_c, watch_u = seed_addresses("lkms-watch-pub")
    node.importpubkey(cov.seed_key("lkms-watch-pub")[0].hex(), "", False)
    _, addr_only, _ = seed_addresses("lkms-watch-addr")
    node.importaddress(addr_only, "", False)
    noscan_id, noscan_c, _ = seed_addresses("lkms-noscan")
    node.importprivkey(wif("lkms-noscan", True), "", False)
    coins["both"] = [pay(both_u, 7), pay(both_c, 8)]
    coins["watch"] = [pay(watch_c, 4)]
    coins["addr"] = [pay(addr_only, 3)]
    coins["noscan"] = [pay(noscan_c, 2)]
    gen()  # 119
    # A P2PKH coinbase coin of K4 (immature until 60 blocks later).
    node.generatetoaddress(1, addr["K4"])  # 120
    cb = "%s:0" % node.getblock(node.getbestblockhash())["tx"][0]
    log("height", node.getblockcount())

    # --- A. discovery and coverage --------------------------------------
    # The imports above were made without a rescan: the wallet does not know
    # the history of those keys, so it never reports them complete.
    r = node.inspectpstbcoverage([both_u])
    assert r["coverage_status"] == "unknown" and "scan_incomplete" in key_of(r, both_u)["unknown_reasons"], r
    expect_error(lambda: node.pstbprepare([coins["both"][0]], Decimal("1")), "cannot verify")
    # A restart with -rescan reads the history again.
    node.stop()
    node.start(["-rescan"])
    r = node.inspectpstbcoverage([both_u])
    k = key_of(r, both_u)
    assert k["key_id"] == both_id and k["addresses"] == [both_c, both_u], k
    assert k["total_utxos"] == 2 and k["coverage_status"] == "incomplete" and k["scan_complete"], k
    assert {u["reason"] for u in k["uncovered"]} == {"not_in_plan"}
    assert r["summary"]["legacy_key_count"] == 1 and r["summary"]["uncovered_utxos"] == 2, r["summary"]
    assert sorted(r["eligible"]) == sorted(coins["both"]), r

    # One key, three coins: pstbprepare takes the other two by default.
    p1 = node.pstbprepare([coins["K1"][0]], Decimal("1"))
    assert sorted(p1["coverage"]["added_inputs"]) == sorted(coins["K1"][1:]), p1["coverage"]
    assert p1["coverage"]["coverage_status"] == "complete" and not p1["coverage"]["allow_incomplete"]
    assert p1["input_total"] == Decimal("33"), p1
    plans = {x["plan"]: x for x in node.listpstbplans()}
    assert plans[p1["plan"]]["inputs"][0] == coins["K1"][0] and set(plans[p1["plan"]]["inputs"]) == set(coins["K1"])
    k1 = key_of(node.inspectpstbcoverage([addr["K1"]]), addr["K1"])
    assert k1["coverage_status"] == "complete" and k1["covered_utxos"] == 3 and k1["exposure_status"] == "no_known_exposure", k1
    assert k1["exposure_note"] == "No known exposure in the history this wallet has."
    # The same call again gives the same plan (no new plan for covered coins).
    again = node.pstbprepare([coins["K1"][0]], Decimal("1"), {"migration_address": p1["migration_address"]})
    again2 = node.pstbprepare([coins["K1"][0]], Decimal("1"), {"migration_address": p1["migration_address"]})
    assert again["plan"] == again2["plan"] and again2["existing"], (again, again2)

    # Both address forms of one key: the plan takes both.
    pb = node.pstbprepare([coins["both"][0]], Decimal("1"))
    assert pb["coverage"]["added_inputs"] == [coins["both"][1]] and pb["coverage"]["coverage_status"] == "complete", pb

    # allow_incomplete keeps only the given coin; the result says so.
    p2 = node.pstbprepare([coins["K2"][0]], Decimal("1"), {"allow_incomplete": True})
    assert p2["coverage"]["allow_incomplete"] and p2["coverage"]["coverage_status"] == "incomplete", p2
    assert p2["input_total"] == Decimal("10") and p2["coverage"]["added_inputs"] == []

    # A coin locked with lockunspent is never added; the plan is refused.
    t3, n3 = coins["K3"][1].split(":")
    node.lockunspent(False, [{"txid": t3, "vout": int(n3)}])
    msg = expect_error(lambda: node.pstbprepare([coins["K3"][0]], Decimal("1")), WARNING)
    assert "locked_by_user" in msg, msg
    k3 = key_of(node.inspectpstbcoverage([coins["K3"][0]]), addr["K3"])
    assert k3["locked_by_user"] == [coins["K3"][1]], k3
    assert {u["outpoint"]: u["reason"] for u in k3["uncovered"]} == {coins["K3"][0]: "not_in_plan", coins["K3"][1]: "locked_by_user"}, k3

    # Watch-only with a public key: both addresses, the coin is uncovered (no signer).
    kw = key_of(node.inspectpstbcoverage([watch_c]), watch_c)
    assert kw["key_id"] == watch_id and kw["watch_only"] == coins["watch"] and kw["uncovered"][0]["reason"] == "watch_only", kw
    expect_error(lambda: node.pstbprepare(coins["watch"], Decimal("1"), {"allow_incomplete": True}), "cannot sign")
    # An address without a public key: the other form is unknown.
    ka = node.inspectpstbcoverage([addr_only])
    assert ka["coverage_status"] == "unknown" and ka["keys"][0]["key_id"] == "addr:" + addr_only, ka
    assert ka["keys"][0]["unknown_reasons"] == ["pubkey_unknown"] and ka["exposure_status"] == "unknown", ka
    expect_error(lambda: node.preparepstbgroup([addr_only]), "does not know the public key")

    # An immature coinbase coin is a future coin: it joins the plan.
    p4 = node.pstbprepare([coins["K4"][0]], Decimal("1"))
    assert p4["coverage"]["added_inputs"] == [cb], p4["coverage"]
    k4 = key_of(node.inspectpstbcoverage([addr["K4"]]), addr["K4"])
    assert k4["immature_coinbase"] == [cb] and k4["coverage_status"] == "complete", k4

    # Exposure: a normal (raw) spend of a K8 coin shows its public key.
    t8, n8 = coins["K8"][0].split(":")
    raw = node.createrawtransaction([{"txid": t8, "vout": int(n8)}], {node.getnewaddress(): Decimal("9.9")})
    spend8 = node.sendrawtransaction(node.signrawtransaction(raw)["hex"])
    k8 = key_of(node.inspectpstbcoverage([addr["K8"]]), addr["K8"])
    assert k8["exposure_status"] == "known_exposed" and k8["first_exposed_txid"] == spend8, k8
    # The spent coin waits in the mempool: it leaves the count.
    assert k8["total_utxos"] == 1 and k8["pending"] == [{"outpoint": coins["K8"][0], "kind": "spend"}], k8
    gen()  # 121

    # --- B. groups -----------------------------------------------------------
    # Two keys (5 + 3 coins), one migration key, batches of at most 3 coins.
    W3 = cov.batch_weight([149] * 3, {"release_witness_bytes": 5864})
    G = node.preparepstbgroup([addr["K5"], coins["K6"][0]], {"max_weight": W3})
    gid = G["group_id"]
    assert len(G["batches"]) == 3 and [len(b["outpoints"]) for b in G["batches"]] == [3, 3, 2], G["batches"]
    assert G["coverage_status"] == "complete" and G["group_status"] == "awaiting_funding" and not G["existing"], G
    assert G["summary"]["blocking_reasons"] == ["batch_unfunded", "activation_not_reached"] and G["summary"]["total_batches"] == 3, G["summary"]
    assert gid == cov.group_id(coins["K5"] + coins["K6"], G["migration_root"]), gid
    migs = {x["migration_root"] for x in node.listpstbplans() if x["plan"] in G["plans"]}
    assert migs == {G["migration_root"]}, migs
    # Batch order: (height, txid, vout). All coins are in exactly one batch.
    flat = [o for b in G["batches"] for o in b["outpoints"]]
    assert sorted(flat) == sorted(coins["K5"] + coins["K6"]) and len(set(flat)) == 8
    # No needless re-creation: the same keys give the same group.
    assert node.preparepstbgroup([addr["K6"]])["existing"]
    # The migration lock: the coins are out of normal coin selection.
    unspent = {"%s:%d" % (u["txid"], u["vout"]) for u in node.listunspent(0)}
    assert not set(flat) & unspent, "locked coins listed"
    # Fund two batches now and one later (mixed maturity); two fundings for batch 0.
    b = G["batches"]
    fund(node, {b[0]["commitment_address"]: b[0]["est_fee"], b[1]["commitment_address"]: b[1]["est_fee"]})
    gen()  # 122
    g = node.getpstbgroup(gid)
    assert g["group_status"] == "awaiting_funding" and g["summary"]["funded_batches"] == 2, g["summary"]
    expect_error(lambda: node.releasepstbgroup(gid), "batch_unfunded")
    fund(node, {b[2]["commitment_address"]: b[2]["est_fee"], b[0]["commitment_address"]: Decimal("0.5")})
    gen()  # 123
    g = node.getpstbgroup(gid)
    assert g["group_status"] == "awaiting_maturity" and g["summary"]["funded_batches"] == 3, g["summary"]
    assert [len(x["fundings"]) for x in g["batches"]] == [2, 1, 1], g["batches"]
    assert [x["blocks_left"] for x in g["batches"]] == [8, 8, 9], g["batches"]

    # A new coin of K5 after the commitments: release stops until it is covered.
    new5 = pay(addr["K5"], 1)
    gen()  # 124
    g = node.getpstbgroup(gid)
    assert g["coverage_status"] == "incomplete" and g["group_status"] == "awaiting_funding", g
    assert g["summary"]["blocking_reasons"][0] == "coverage_incomplete" and g["warning"].startswith(WARNING), g
    # A normal spend of the new coin would show the key: listed, not spendable.
    u5 = [u for u in node.listunspent(0) if "%s:%d" % (u["txid"], u["vout"]) == new5][0]
    assert not u5["spendable"], u5
    # An extra batch for the new coin; the existing commitments stay.
    G2 = node.preparepstbgroup([addr["K5"]], {"group": gid, "max_weight": W3})
    assert G2["group_id"] == gid and len(G2["batches"]) == 4 and G2["batches"][3]["outpoints"] == [new5], G2
    assert G2["coverage_status"] == "complete" and G2["group_status"] == "awaiting_funding"
    fund(node, {G2["batches"][3]["commitment_address"]: G2["batches"][3]["est_fee"]})
    gen()  # 125

    # Partial release and conflict groups (K7: two batches, K9: one).
    W1 = cov.batch_weight([181], {"release_witness_bytes": 5864})  # one coin of either form
    G7 = node.preparepstbgroup([addr["K7"]], {"max_weight": W1})
    G9 = node.preparepstbgroup([addr["K9"]])
    assert len(G7["batches"]) == 2 and len(G9["batches"]) == 1
    fund(node, {x["commitment_address"]: x["est_fee"] for x in G7["batches"] + G9["batches"]})
    # Concurrent group creation for one key: exactly one group is made.
    results, errors = [], []
    def make():
        try:
            results.append(node.preparepstbgroup([addr["K10"]]))
        except Exception as e:
            errors.append(e)
    workers = [threading.Thread(target=make) for _ in range(4)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert not errors and len(results) == 4 and sum(not x["existing"] for x in results) == 1, (errors, results)
    assert len({x["group_id"] for x in results}) == 1
    G10 = results[0]["group_id"]
    # A stateful group: every batch and its refund fit the key's 9 positions.
    G11 = node.preparepstbgroup([addr["K11"]], {"stateful": True, "max_weight": cov.batch_weight([181], {"release_witness_bytes": 747})})
    assert G11["stateful"] and G11["sized_for_stateful"] and len(G11["batches"]) == 3 and G11["stateful_remaining"] == 9, G11
    gen()  # 126
    # Conflict: a K9 coin is spent by another (raw) transaction before H_S.
    t9, n9 = coins["K9"][0].split(":")
    node.lockunspent(True, [{"txid": t9, "vout": int(n9)}])
    raw = node.createrawtransaction([{"txid": t9, "vout": int(n9)}], {node.getnewaddress(): Decimal("9.9")})
    node.sendrawtransaction(node.signrawtransaction(raw)["hex"])
    gen()  # 127
    g9 = node.getpstbgroup(G9["group_id"])
    assert g9["group_status"] == "conflicted" and "conflicted" in g9["summary"]["blocking_reasons"], g9
    expect_error(lambda: node.releasepstbgroup(G9["group_id"]), "conflicted")

    # Fee limits: a commitment above max_fee is refused before any key signs.
    expect_error(lambda: node.preparepstbgroup([coins["K3"][0]], {"commitment": 1, "max_fee": Decimal("0.5"),
                                                                  "allow_incomplete": True}), "higher than max_fee")
    # D (group): K3 keeps a user-locked coin: the group is incomplete and never auto-released.
    G3 = node.preparepstbgroup([coins["K3"][0]], {"allow_incomplete": True})
    assert G3["allow_incomplete"] and G3["coverage_status"] == "incomplete" and G3["warning"].startswith(WARNING), G3
    fund(node, {G3["batches"][0]["commitment_address"]: G3["batches"][0]["est_fee"]})
    # D (single plan): fund the K2 plan that covers only one of its two coins.
    fund(node, {p2["address"]: Decimal("1")})
    fund(node, {pb["address"]: Decimal("1")})
    gen()  # 128
    mine_to(node, 140, gen_to)
    log("height", node.getblockcount())

    # --- D. consensus-valid, incomplete: the node accepts, the wallet refuses --
    msg = expect_error(lambda: node.pstbrelease(p2["plan"]), WARNING)
    assert coins["K2"][1] in msg, msg
    g3 = node.getpstbgroup(G3["group_id"])
    assert g3["group_status"] == "awaiting_funding" and "coverage_incomplete" in g3["summary"]["blocking_reasons"], g3
    expect_error(lambda: node.releasepstbgroup(G3["group_id"]), WARNING)
    r2 = node.pstbrelease(p2["plan"], None, {"allow_incomplete": True})
    assert r2["ready"] and r2["allow_incomplete"] and r2["coverage"]["coverage_status"] == "incomplete", r2
    s2 = node.sendrawtransaction(r2["hex"])  # the node accepts it
    gen()
    assert node.gettransaction(s2)["confirmations"] == 1
    k2 = key_of(node.inspectpstbcoverage([addr["K2"]]), addr["K2"])
    assert k2["exposure_status"] == "known_exposed" and k2["first_exposed_txid"] == s2, k2
    assert [u["outpoint"] for u in k2["uncovered"]] == [coins["K2"][1]], k2

    # The both-forms plan signs compressed and uncompressed legacy inputs.
    rb = node.pstbrelease(pb["plan"])
    assert rb["ready"] and rb["coverage"]["coverage_status"] == "complete", rb
    sigs = [v["scriptSig"]["asm"].split()[1] for v in node.decoderawtransaction(rb["hex"])["vin"][:2]]
    assert sorted(len(x) for x in sigs) == [66, 130], sigs
    node.sendrawtransaction(rb["hex"])

    # --- B/C. the group: ready, dry run, kill -9, release, reorg ---------------
    g = node.getpstbgroup(gid)
    assert g["group_status"] == "ready" and g["summary"]["release_ready"] and g["summary"]["ready_batches"] == 4, g["summary"]
    chosen = [[f for f in x["fundings"] if f["chosen"]][0] for x in g["batches"]]
    assert chosen[0]["amount"] == b[0]["est_fee"] and chosen[0]["maturity_height"] == 132, chosen  # the oldest ready one
    expect_error(lambda: node.releasepstbgroup(gid, {"max_fee": Decimal("0.00001")}), "fee_limit")
    dry = node.releasepstbgroup(gid, {"dry_run": True, "max_fee": Decimal("10")})
    assert dry["dry_run"] and len(dry["tested"]) == 4 and not dry["failed"], dry
    assert not [t for t in dry["tested"] if t["txid"] in node.getrawmempool()]
    # Merged sweeps and swapped release signatures are rejected by the node.
    A, B = parse_tx(dry["tested"][0]["hex"]), parse_tx(dry["tested"][1]["hex"])
    m = parse_tx(dry["tested"][0]["hex"]); m["vin"] = A["vin"][:-1] + B["vin"][:-1] + A["vin"][-1:]
    rejected(ser_tx(m), "merged batches")
    m = parse_tx(dry["tested"][1]["hex"]); m["vin"][-1][3][0] = A["vin"][-1][3][0]
    rejected(ser_tx(m), "release signature of batch 0 on batch 1")
    # kill -9 after signing: the stored sweeps are sent as they are. A killed
    # regtest node may lose its unflushed block index, so the blocks are
    # submitted again after the restart (the wallet file is what is tested).
    height = node.getblockcount()
    saved = [node.getblock(node.getblockhash(h), False) for h in range(1, height + 1)]
    node.proc.kill()
    node.proc.wait()
    node.proc = None
    node.start()
    for raw in saved:
        node.submitblock(raw)
    assert node.getblockcount() == height
    rel = node.releasepstbgroup(gid)
    assert sorted(x["txid"] for x in rel["released"]) == sorted(t["txid"] for t in dry["tested"]), (rel, dry)
    assert not rel["failed"] and rel["summary"]["group_status"] == "partially_released", rel
    g = node.getpstbgroup(gid)
    assert [x["status"] for x in g["batches"]] == ["sweep_pending"] * 4, g["batches"]
    gen()
    g = node.getpstbgroup(gid)
    assert g["group_status"] == "completed" and "nothing_to_release" in g["summary"]["blocking_reasons"], g["summary"]
    assert all(k["exposure_status"] == "known_exposed" for k in g["keys"]), g["keys"]
    assert g["actual_fee_total"] > 0
    # Reorg: the sweeps go back to the mempool; the exposure stays.
    top = node.getbestblockhash()
    node.invalidateblock(top)
    g = node.getpstbgroup(gid)
    assert g["group_status"] == "reorg_pending" and "reorg_pending" in g["summary"]["blocking_reasons"], g["summary"]
    assert all(k["exposure_status"] == "known_exposed" for k in g["keys"])
    node.reconsiderblock(top)
    assert node.getpstbgroup(gid)["group_status"] == "completed"

    # Partial release: batch 0 of K7 by hand, then the group continues.
    g7 = node.getpstbgroup(G7["group_id"])
    assert g7["group_status"] == "ready", g7["summary"]
    r7 = node.pstbrelease(g7["plans"][0])  # the other batch of this key has a commitment
    node.sendrawtransaction(r7["hex"])
    rel7 = node.releasepstbgroup(G7["group_id"])
    assert rel7["skipped"] == [g7["plans"][0]] and len(rel7["released"]) == 1, rel7
    gen()
    assert node.getpstbgroup(G7["group_id"])["group_status"] == "completed"

    # Exposure survives a restart with -rescan.
    node.stop()
    node.start(["-rescan"])
    k8 = key_of(node.inspectpstbcoverage([addr["K8"]]), addr["K8"])
    assert k8["exposure_status"] == "known_exposed" and k8["first_exposed_txid"] == spend8, k8
    info = node.getlegacymigrationinfo()
    assert info["synced"] and info["scan_complete"] and gid in info["groups"], info
    assert info["summary"]["coverage_status"] in ("incomplete", "unknown"), info["summary"]

    # --- C. backup/restore: no stateful position is used twice ----------------
    node.backupwallet("lkms-backup.dat")  # written to <datadir>/regtest/backups/
    backup = [os.path.join(d, "lkms-backup.dat") for d, _, f in os.walk(node.datadir) if "lkms-backup.dat" in f][0]
    blocks = [node.getblock(node.getblockhash(h), False) for h in range(1, node.getblockcount() + 1)]
    node.stop()
    fresh = Node(sys.argv[1], ARGS, datadir=tempfile.mkdtemp(prefix="dipw-lkms-restore-"))
    os.makedirs(os.path.join(fresh.datadir, "regtest"))
    shutil.copy(backup, os.path.join(fresh.datadir, "regtest", "wallet.dat"))
    fresh.start()
    for raw in blocks:
        assert fresh.submitblock(raw) is None
    g11 = fresh.getpstbgroup(G11["group_id"])
    assert g11["stateful_remaining"] == 0 and "signing_capacity" in g11["summary"]["blocking_reasons"], g11
    assert fresh.getpstbgroup(gid)["group_status"] == "completed"
    fresh.stop()
    node.start()
    assert node.getpstbgroup(G11["group_id"])["stateful_remaining"] == 9

    # --- C. cancel: the migration lock of that group ends ---------------------
    g10 = node.getpstbgroup(G10)
    locked = lambda: {"%s:%d" % (x["txid"], x["vout"]) for x in node.listlockunspent()}
    assert set(coins["K10"]) <= locked()
    c = node.cancelpstbgroup(G10)
    assert sorted(c["unlocked"]) == sorted(coins["K10"]) and len(c["cancelled_plans"]) == 1, c
    assert not set(coins["K10"]) & locked()
    plans = {x["plan"]: x for x in node.listpstbplans()}
    assert plans[g10["plans"][0]]["status"] == "cancelled"
    expect_error(lambda: node.pstbrelease(g10["plans"][0], None, {"allow_incomplete": True}), "")
    node.stop()
    node.start()
    assert not set(coins["K10"]) & locked() and node.getpstbgroup(G10)["group_status"] == "cancelled"
    # Cancelled coins are uncovered again.
    assert node.inspectpstbcoverage([addr["K10"]])["coverage_status"] == "incomplete"

    # --- C. -maxtxfee: release and refund fees above it need allow_high_fee ---
    node.stop()
    node.start(["-maxtxfee=0.001"])
    p3 = G3["plans"][0]
    expect_error(lambda: node.pstbrefund(p3, None, Decimal("0.01")), "higher than -maxtxfee")
    assert not node.pstbrefund(p3, None, Decimal("0.01"), {"allow_high_fee": True})["ready"]  # refund height not reached
    expect_error(lambda: node.pstbrelease(p3, None, {"allow_incomplete": True}), "higher than -maxtxfee")
    r3 = node.pstbrelease(p3, None, {"allow_incomplete": True, "allow_high_fee": True})
    assert r3["ready"] and r3["allow_incomplete"], r3
    expect_error(lambda: node.releasepstbgroup(G3["group_id"]), WARNING)
    print("PASS lkms wallet", node.getblockcount())
finally:
    node.stop()
