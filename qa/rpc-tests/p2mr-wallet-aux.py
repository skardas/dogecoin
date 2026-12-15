#!/usr/bin/env python3
"""Legacy-only regtest: cold signer, persistent watch wallet, two AuxPoW RPCs, fresh peers."""
import hashlib
import json
import os
import shutil
import subprocess
import time
import sys
from pathlib import Path

from test_framework import legacy_oracle, scrypt_auxpow
from test_framework.legacy_signer import LegacySigner, TestCounterGuard
from test_framework.legacy_pool import checked_template, job_target, merged_pool
from test_framework.mininode import COIN, CTransaction, FromHex
from test_framework.p2mr import (FalconKey, K1Key, ShrincsKey, Leaf, CONTROL_BYTE, key_commitment,
                                 merkle_root, sign_message, spend_digest)
from test_framework.p2mr_legacy import legacy_leaf, legacy_spend, P521Key, envelope, output
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, assert_raises, assert_raises_jsonrpc, connect_nodes, start_node,
                                 stop_node, sync_blocks, rpc_port, initialize_datadir, dogecoind_processes)
from pq_pool_evidence import observe_legacy, confirm_litecoin


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "contrib" / "pq-docker"))
from legacy_backup import address as regtest_address, fingerprint


def solve(job):
    return scrypt_auxpow.computeAuxpowWithChainId(
        job["hash"], job_target(job)[::-1].hex(), "98", True)


def rpc(node):
    return lambda name, *args: getattr(node, name)(*args)


class ColdPolicy:
    """Independent reference, disposable keys only. No signer accepts a blind digest."""
    def __init__(self, genesis, version, rows):
        self.genesis = genesis
        assert version == 1
        self.version = version
        self.leaves = [Leaf(keys) for keys in rows]
        self.keys = [[(bytes([k.suite]) + k.pk).hex() for k in leaf.signers] for leaf in self.leaves]
        for leaf in self.leaves:
            leaf.hash = legacy_leaf(leaf.hash)
        self.root, self.paths = merkle_root([leaf.hash for leaf in self.leaves])
        self.script = output(self.root)

    def check_policy(self, result, warning="warning"):
        suites = [[k.suite for k in leaf.signers] for leaf in self.leaves]
        bypass = [i for i, row in enumerate(suites) if not set(row).intersection((0x53, 0x54))]
        preset = "KS" if suites == [[0x50, 0x54]] else "PS" if suites == [[0x52, 0x54]] else "custom"
        assert_equal(result["wallet_preset"], preset)
        assert_equal(result["classical_only_leaves"], bypass)
        assert_equal(result["requires_pq"], not bypass)
        assert_equal(warning in result, bool(bypass))
        if bypass:
            assert "classical-only" in result[warning]

    def register(self, n):
        args = [self.version, self.keys]
        preview = n.legacyp2mrpolicy(*args)
        self.check_policy(preview)
        assert_equal(preview["scriptPubKey"], self.script.hex())
        assert not preview["registered"]
        assert "regtest_address" not in preview
        ordered = hashlib.sha256(b"".join(leaf.hash for leaf in self.leaves)).digest()
        assert_equal(preview["registration_version"], 1)
        assert_equal(preview["version"], 1)
        assert_equal(preview["ordered_leaves_hash"], ordered.hex())
        proofs = []
        for i, leaf in enumerate(self.leaves):
            row = []
            for j, key in enumerate(leaf.signers):
                msg = hashlib.sha256(b"DogePQ/LegacyRegistration/v1" + self.genesis + self.script +
                                     ordered + leaf.hash + key_commitment(key.suite, key.pk)).digest()
                assert_equal(preview["challenges"][i][j], msg.hex())
                sig = key.sign_registration(msg) if isinstance(key, LegacySigner) else key.sign(msg)
                assert legacy_oracle.verify(key, msg, sig)
                row.append(sig.hex())
            proofs.append(row)
        if len(self.leaves) > 1:
            # Changing the tree changes even the challenges for retained leaves.
            assert_raises_jsonrpc(-8, "Invalid registration", n.legacyp2mrpolicy,
                                  self.version, self.keys[:-1], proofs[:-1])
        bad = [row[:] for row in proofs]
        if self.keys[-1][-1].startswith("54"):
            bad[-1][-1] = "00"
            assert_raises_jsonrpc(-8, "Only stateless", n.legacyp2mrpolicy, *args, bad)
        bad[-1][-1] = proofs[-1][-1][:-2] + ("%02x" % (int(proofs[-1][-1][-2:], 16) ^ 1))
        assert_raises_jsonrpc(-8, "Invalid registration", n.legacyp2mrpolicy, *args, bad)
        assert_raises_jsonrpc(-8, "Missing leaf", n.legacyp2mrpolicy, *args, proofs[:-1])
        assert not n.legacyp2mrpolicy(*args)["registered"]
        if len(self.leaves) == 3:
            swapped = [self.keys[1], self.keys[0], self.keys[2]]
            swapped_proofs = [proofs[1], proofs[0], proofs[2]]
            alt = n.legacyp2mrpolicy(self.version, swapped)
            assert_equal(alt["scriptPubKey"], self.script.hex())
            assert alt["ordered_leaves_hash"] != ordered.hex()
            assert_raises_jsonrpc(-8, "Invalid registration", n.legacyp2mrpolicy,
                                  self.version, swapped, swapped_proofs)
        self.proofs = proofs
        saved = n.legacyp2mrpolicy(*args, proofs)
        self.check_policy(saved)
        assert_equal(n.legacyp2mrpolicy(*args, proofs), saved)
        if len(self.leaves) == 3:
            assert_raises_jsonrpc(-8, "different leaf order", n.legacyp2mrpolicy, self.version, swapped)
        assert saved["registered"]
        assert_equal(saved.get("regtest_address"), regtest_address(self.root) if saved["active"] else None)
        return saved

    def sweep(self, n, outpoint, chosen, destination, cost, mode, strict=None, destination_pq=False, guard=None, stateless_only=False):
        args = outpoint + [chosen, destination, 1]
        request = n.spendlegacyp2mr(*args)
        assert not request["complete"]
        assert "p2mrcost" not in request and "shrincs_mode" not in request
        tx = FromHex(CTransaction(), request["hex"])
        assert_equal(len(tx.vin), 1)
        assert_equal(len(tx.vout), 1)
        assert_equal(tx.vin[0].prevout.hash, int(outpoint[0], 16))
        assert_equal(tx.vin[0].prevout.n, outpoint[1])
        assert_equal(tx.vout[0].nValue, 9 * COIN)
        expected_output = destination[5:] if destination.startswith("p2mr:") else n.validateaddress(destination)["scriptPubKey"]
        assert_equal(tx.vout[0].scriptPubKey.hex(), expected_output)
        leaf = self.leaves[chosen]
        assert_equal(request["leaf_index"], chosen)
        assert_equal(request["leaf_hash"], leaf.hash.hex())
        assert_equal(request["leaf_requires_pq"], any(k.suite in (0x53, 0x54) for k in leaf.signers))
        digest = spend_digest(self.genesis, tx, [(10 * COIN, self.script)], 0, self.root, leaf.hash)
        digest = legacy_spend(digest)
        expected = [sign_message(k.suite, key_commitment(k.suite, k.pk), digest).hex() for k in leaf.signers]
        assert_equal(request["messages"], expected)
        path = self.paths[chosen]
        has_s = any(k.suite == 0x54 for k in leaf.signers)
        preference = "stateless" if stateless_only else "prefer_stateful_if_safe"
        assert_equal(request["shrincs_policy"], preference if has_s else "none")
        assert_equal(request["shrincs_stateful_allowed"], has_s and not stateless_only)
        stack = []
        for key, message in zip(leaf.signers, expected):
            msg = bytes.fromhex(message)
            sig = (key.sign(msg, request["shrincs_policy"], guard)
                   if isinstance(key, LegacySigner) else key.sign(msg))
            stack.extend([key.pk, sig])
        stack.extend([leaf.body, bytes([CONTROL_BYTE]) + b"".join(path)])
        signatures = [s.hex() for s in stack[1:-2:2]]
        # Compare every suite with a separate verifier and the native script path.
        for index, key in enumerate(leaf.signers):
            msg = bytes.fromhex(expected[index])
            sig = bytes.fromhex(signatures[index])
            assert legacy_oracle.verify(key, msg, sig)
            assert not legacy_oracle.verify(key, bytes([msg[0] ^ 1]) + msg[1:], sig)
            bad_sig = legacy_oracle.negative(key, sig)
            assert not legacy_oracle.verify(key, msg, bad_sig)
            damaged = signatures[:]
            damaged[index] = bad_sig.hex()
            assert_raises_jsonrpc(-8, "Invalid legacy", n.spendlegacyp2mr, *args, damaged)
        assert_raises_jsonrpc(-8, "Wrong signature count", n.spendlegacyp2mr, *args, signatures[:-1])
        assert_raises_jsonrpc(-8, "Invalid legacy", n.spendlegacyp2mr, *(args[:-1] + [2, signatures]))
        assert_raises_jsonrpc(-8, "Invalid legacy", n.spendlegacyp2mr, *(args[:-2] + [n.getnewaddress(), 1, signatures]))
        if mode == "stateful":
            restricted = strict.spendlegacyp2mr(*args)
            assert_equal(restricted["shrincs_policy"], "stateless")
            assert not restricted["shrincs_stateful_allowed"]
            assert_raises_jsonrpc(-8, "Only stateless", strict.spendlegacyp2mr, *args, signatures)
            bad = [row[:] for row in self.proofs]
            bad[chosen][-1] = signatures[-1]
            assert_raises_jsonrpc(-8, "Only stateless", n.legacyp2mrpolicy, self.version, self.keys, bad)
            damaged = signatures[:-1] + ["ff" + signatures[-1][2:]]
            assert_raises_jsonrpc(-8, "signature length", n.spendlegacyp2mr, *args, damaged)
        short = [signatures[0][:-2]] + signatures[1:]
        assert_raises_jsonrpc(-8, "length",
                              n.spendlegacyp2mr, *args, short)
        result = n.spendlegacyp2mr(*args, signatures)
        assert_equal(result["shrincs_policy"], request["shrincs_policy"])
        assert result["complete"]
        for response in (request, result):
            self.check_policy(response, "input_warning")
            assert_equal(response["destination_requires_pq"], destination_pq)
            assert_equal("warning" in response, not destination_pq)
            assert_equal(response["leaf_requires_pq"], request["leaf_requires_pq"])
        assert_equal((result["p2mrcost"], result["shrincs_mode"]), (cost, mode))
        payload = bytes([len(path)]) + stack[-1] + stack[-2] + b"".join(stack[:-2])
        tx.vin[0].scriptSig = envelope(payload)
        assert_equal(result["hex"], tx.serialize().hex())
        txid = n.sendrawtransaction(result["hex"])
        assert_raises_jsonrpc(-8, "Unavailable", n.spendlegacyp2mr, *args)
        return txid


class Settlement(BitcoinTestFramework):
    """One controlled deposit and withdrawal, followed by a bounded AuxPoW soak."""

    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.settlement_args = ["-acceptnonstdtxn=0", "-legacyp2mrheight=90", "-legacyp2mrstateful=0"]

    def setup_network(self):
        self.nodes = [start_node(i, self.options.tmpdir, self.settlement_args) for i in range(3)]
        self.nodes.append(start_node(3, self.options.tmpdir, [], binary=os.environ["DOGECOIND_LEGACY"]))
        for peer in self.nodes[1:]:
            connect_nodes(peer, 0)
        self.is_network_split = False

    def run_test(self):
        n, peer, observer, old = self.nodes
        n.generate(89)
        sync_blocks(self.nodes)
        policy = ColdPolicy(bytes.fromhex(n.getblockhash(0))[::-1], 1, [[K1Key(), ShrincsKey()]])
        addr = policy.register(n)["regtest_address"]
        funding = n.fundlegacyp2mr(addr, 10)
        point = [n.sendrawtransaction(funding["hex"]), funding["vout"]]
        eligible = {}

        def reconcile(expected_script):
            # Test an unspent inventory, not a customer balance ledger.
            coin = observer.gettxout(*point)
            if (coin and coin.get("p2mrenforced") and coin["confirmations"] >= 2 and
                    coin["scriptPubKey"]["hex"] == expected_script):
                eligible[tuple(point)] = coin["value"]
            else:
                eligible.pop(tuple(point), None)
            return sum(eligible.values())

        script = policy.script.hex()
        assert_equal(reconcile(script), 0)
        funding_block = n.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(reconcile(script), 0)
        n.generate(1)
        sync_blocks(self.nodes)
        assert_equal(reconcile("51"), 0)
        for _ in range(2):
            assert_equal(reconcile(script), 10)
        observer.invalidateblock(funding_block)
        assert_equal(reconcile(script), 0)
        observer.reconsiderblock(funding_block)
        sync_blocks(self.nodes)
        assert_equal(reconcile(script), 10)
        out = n.getnewaddress()
        withdrawal = policy.sweep(n, point, 0, out, 800, "stateless", stateless_only=True)
        n.generate(1)
        sync_blocks(self.nodes)
        assert_equal(reconcile(script), 0)
        assert_equal(observer.gettxout(withdrawal, 0)["value"], 9)
        assert_equal(observer.gettxout(withdrawal, 0)["scriptPubKey"]["hex"], n.validateaddress(out)["scriptPubKey"])

        rounds = int(os.getenv("P2MR_SOAK_BLOCKS", "32"))
        assert 4 <= rounds <= 10000
        timings = []
        # Linux-only optional observations, never a consensus or timing assertion.
        proc = Path("/proc") / str(dogecoind_processes[0].pid)
        def sample():
            if not (proc / "stat").exists():
                return {}
            fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
            return dict(cpu_ticks=int(fields[11]) + int(fields[12]), ticks_per_second=os.sysconf("SC_CLK_TCK"),
                        rss_bytes=int(fields[21]) * os.sysconf("SC_PAGE_SIZE"),
                        file_bytes=sum(p.stat().st_size for p in Path(self.options.tmpdir, "node0").rglob("*")
                                       if p.is_file() and not p.name.endswith(".log")))
        before = sample()
        started = time.monotonic()
        for index in range(rounds):
            if index == rounds // 2:
                stop_node(peer, 1)
                peer = self.nodes[1] = start_node(1, self.options.tmpdir, self.settlement_args)
                connect_nodes(peer, 0)
                sync_blocks(self.nodes)
            start = time.monotonic()
            miner = peer if index % 2 else n
            job = miner.getauxblock() if index % 2 else miner.createauxblock(out)
            submit = miner.getauxblock if index % 2 else miner.submitauxblock
            assert submit(job["hash"], solve(job))
            timings.append((time.monotonic() - start) * 1000)
            sync_blocks(self.nodes)
            assert all(node.getbestblockhash() == job["hash"] for node in self.nodes)
        assert_equal(n.getblockcount(), 92 + rounds)
        assert_equal(old.getblock(old.getbestblockhash(), 0), n.getblock(n.getbestblockhash(), 0))
        assert all(node.verifychain(3, rounds + 3) for node in self.nodes)
        timings.sort()
        print("SETTLEMENT", json.dumps(dict(nodes=len(self.nodes), aux_blocks=rounds,
              elapsed_s=round(time.monotonic() - started, 2), tip=n.getblockcount(), before=before, after=sample(),
              local_job_solve_submit_ms=[round(timings[int((rounds-1)*q)], 3) for q in (.5, .95, .99)])))


class WalletPresets(BitcoinTestFramework):
    """Compare real KS and PS spends and exercise both sides of a rollover."""

    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = [start_node(0, self.options.tmpdir, ["-legacyp2mrheight=90", "-acceptnonstdtxn=0"])]

    def run_test(self):
        n = self.nodes[0]
        n.generate(90)
        genesis = bytes.fromhex(n.getblockhash(0))[::-1]
        k, p, s = K1Key(), P521Key(), ShrincsKey()
        ks = ColdPolicy(genesis, 1, [[k, s]])
        ps = ColdPolicy(genesis, 1, [[p, s]])
        mixed = ColdPolicy(genesis, 1, [[p, s], [p]])
        for version, rows in [(1, [[s], [k]]), (1, [[p], [s]]), (1, [[k], [p, s], [k, p]]),
                              (1, [[k, s]]), (1, [[k, s], [p, s]])]:
            tree = ColdPolicy(genesis, version, rows)
            tree.check_policy(n.legacyp2mrpolicy(version, tree.keys))
        assert_raises_jsonrpc(-8, "template version", n.legacyp2mrpolicy, 2, ps.keys)
        points = []
        for tree in (ks, ps, mixed):
            tree.register(n)
            address = regtest_address(tree.root)
            for invalid in (regtest_address(tree.root, 0), regtest_address(tree.root, 1),
                            regtest_address(tree.root, version=2), address[:-1] + "0",
                            address[:-1] + ("1" if address[-1] != "1" else "2"),
                            address + " ", address + chr(0), address + "A" * 100):
                assert_raises_jsonrpc(-8, "P2MR", n.fundlegacyp2mr, invalid, 10)
            fund = n.fundlegacyp2mr(address, 10)
            tree.check_policy(fund)
            points.append([n.sendrawtransaction(fund["hex"]), fund["vout"]])
        saved = {item["scriptPubKey"]: item for item in n.listlegacyp2mr()}
        for tree in (ks, ps, mixed):
            tree.check_policy(saved[tree.script.hex()])
        n.generate(1)
        assert n.gettxout(*points[2])["p2mrenforced"]
        assert_raises_jsonrpc(-8, "registered", n.fundlegacyp2mr, regtest_address(bytes([42]) * 32), 1)
        assert_raises_jsonrpc(-8, "regtest address", n.spendlegacyp2mr, *points[2], 0,
                              regtest_address(ps.root, 1), 1)
        assert_equal(n.spendlegacyp2mr(*points[2], 0, regtest_address(ps.root), 1),
                     n.spendlegacyp2mr(*points[2], 0, "p2mr:" + ps.script.hex(), 1))
        # The same input can select PS while the destination also permits P alone.
        preview = n.spendlegacyp2mr(*points[2], 0, "p2mr:" + mixed.script.hex(), 1)
        mixed.check_policy(preview, "input_warning")
        assert preview["leaf_requires_pq"] and not preview["destination_requires_pq"]
        assert "warning" in preview
        mixed.sweep(n, points[2], 0, "p2mr:" + ps.script.hex(), 3400, "stateless", destination_pq=True)
        address = n.getnewaddress()
        for tree, point, cost, size in [(ks, points[0], 800, 6121), (ps, points[1], 3400, 6223)]:
            txid = tree.sweep(n, point, 0, address, cost, "stateless")
            assert_equal(len(bytes.fromhex(n.getrawtransaction(txid))), size)
        n.generate(1)
        assert_equal(n.getrawmempool(), [])
        print("KS 6121 bytes / 800 units, PS 6223 bytes / 3400 units, classical bypass warnings passed")


class WalletUpgrade(BitcoinTestFramework):
    """Restore a funded v1.14.9 wallet without reusing its chain directory."""

    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.old_dir = str(Path(self.options.tmpdir) / "before")
        initialize_datadir(self.old_dir, 1)
        old = os.environ["DOGECOIND_LEGACY"]
        self.nodes = [start_node(0, self.options.tmpdir, binary=old),
                      start_node(1, self.old_dir, binary=old)]
        connect_nodes(self.nodes[1], 0)

    def run_test(self):
        payer, owner = self.nodes
        payer.generate(70)
        sync_blocks(self.nodes)
        address = owner.getnewaddress()
        source = payer.sendtoaddress(address, 20)
        payer.generate(1)
        sync_blocks(self.nodes)
        assert_equal(owner.getbalance(), 20)
        encrypted = os.getenv("P2MR_ENCRYPTED_BACKUP") == "1"
        if encrypted:
            # v1.14.9 stops after encryption. Back up the reopened, locked wallet.
            owner.encryptwallet("disposable regtest passphrase")
            assert_equal(dogecoind_processes[1].wait(timeout=60), 0)
            self.nodes.pop()
            del dogecoind_processes[1]
            owner = start_node(1, self.old_dir, binary=os.environ["DOGECOIND_LEGACY"])
            self.nodes.append(owner)
            assert_equal(owner.getwalletinfo()["unlocked_until"], 0)
        owner.backupwallet("old.dat")
        stop_node(self.nodes.pop(), 1)
        fresh = Path(self.options.tmpdir) / "node1" / "regtest"
        fresh.mkdir(exist_ok=True)
        shutil.copyfile(Path(self.old_dir) / "node1/regtest/backups/old.dat", fresh / "old.dat")
        wallet = start_node(1, self.options.tmpdir, ["-wallet=old.dat", "-rescan", "-txindex",
                                                    "-acceptnonstdtxn=0", "-legacyp2mrheight=90"])
        self.nodes.append(wallet)
        connect_nodes(wallet, 0)
        sync_blocks(self.nodes)
        assert wallet.validateaddress(address)["ismine"]
        assert_equal(wallet.getbalance(), 20)
        assert_equal(wallet.listlegacyp2mr(), [])
        genesis = bytes.fromhex(wallet.getblockhash(0))[::-1]
        policy = ColdPolicy(genesis, 1, [[K1Key(), ShrincsKey()]])
        assert policy.register(wallet)["requires_pq"]
        assert_raises_jsonrpc(-8, "Inactive", wallet.fundlegacyp2mr, policy.script.hex(), 10)
        payer.generate(18)
        sync_blocks(self.nodes)
        assert_equal(wallet.getblockcount(), 89)
        if encrypted:
            assert_raises_jsonrpc(-13, "walletpassphrase", wallet.fundlegacyp2mr, policy.script.hex(), 10)
            assert_raises_jsonrpc(-14, "incorrect", wallet.walletpassphrase, "wrong", 10)
            assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
            wallet.walletpassphrase("disposable regtest passphrase", 60)
            # The test framework defaults to a single spare key. Reserve
            # enough for change, mining and the wrong-destination check.
            wallet.keypoolrefill(10)
        fund = wallet.fundlegacyp2mr(policy.script.hex(), 10)
        if encrypted:
            wallet.walletlock()
            assert_raises_jsonrpc(-13, "walletpassphrase", wallet.fundlegacyp2mr, policy.script.hex(), 10)
        decoded = wallet.decoderawtransaction(fund["hex"])
        assert_equal([vin["txid"] for vin in decoded["vin"]], [source])
        assert decoded["vin"][0]["scriptSig"]["asm"].endswith(wallet.validateaddress(address)["pubkey"])
        assert_equal(decoded["vout"][fund["vout"]]["scriptPubKey"]["hex"], policy.script.hex())
        assert_equal(fund["change_amount"] + fund["fee"], 10)
        assert "change_warning" in fund
        txid = wallet.sendrawtransaction(fund["hex"])
        point = [txid, fund["vout"]]
        assert not wallet.gettxout(*point)["p2mrenforced"]
        wallet.generate(1)
        sync_blocks(self.nodes)
        coin = wallet.gettxout(*point)
        assert coin["p2mrenforced"] and coin["creationheight"] == 90
        change = wallet.gettxout(txid, fund["change_vout"])
        assert_equal(change["value"], fund["change_amount"])
        assert_equal(change["scriptPubKey"]["type"], "pubkeyhash")
        assert "p2mrenforced" not in change
        assert_equal(wallet.getbalance(), fund["change_amount"])
        spend = policy.sweep(wallet, point, 0, "p2mr:" + policy.script.hex(), 800, "stateless", destination_pq=True)
        wallet.generate(1)
        sync_blocks(self.nodes)
        assert wallet.gettxout(spend, 0)["p2mrenforced"]
        assert_equal(payer.gettxout(spend, 0)["value"], 9)
        print("v1.14.9 backup, P2PKH disclosure, ordinary change and KS rollover passed")


class WalletPool(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 5
        self.setup_clean_chain = True
        self.voting = os.getenv("P2MR_LEGACY_SIGNALING") == "1"
        self.profile = ["-txindex", "-acceptnonstdtxn=0",
                     "-legacyp2mrdeployment=60:80" if self.voting else "-legacyp2mrheight=90"]
        self.miner = self.profile + (["-signallegacyp2mr=1"] if self.voting else [])
        if os.getenv("P2MR_NAMECOIN") == "1":
            self.miner.append("-rpcnamecoinapi=1")
        self.stateful = os.getenv("P2MR_STATEFUL") == "1"
        # Peers can disable stateful wallet finalization and still validate it.
        self.profile = self.profile + ["-legacyp2mrstateful=0"]

    def setup_network(self):
        self.nodes = [start_node(0, self.options.tmpdir, self.miner),
                      start_node(1, self.options.tmpdir, self.profile),
                      start_node(2, self.options.tmpdir, [], binary=os.environ["DOGECOIND_LEGACY"])]
        for i in (1, 2):
            connect_nodes(self.nodes[i], 0)
        self.is_network_split = False

    def run_test(self):
        with merged_pool(self.options.tmpdir) as pool:
            self.exercise(pool)

    def exercise(self, pool):
        n, peer, old = self.nodes
        for method in ("legacyp2mrpolicy", "listlegacyp2mr", "fundlegacyp2mr", "spendlegacyp2mr"):
            assert method in n.help(method)
        genesis = bytes.fromhex(n.getblockhash(0))[::-1]
        k, p, f = K1Key(), P521Key(), FalconKey()
        if self.stateful:
            journal = Path(self.options.tmpdir) / "external.sqlite"
            checkpoint = Path(self.options.tmpdir) / "checkpoint.sqlite"
            s, seed = LegacySigner.create(journal, checkpoint)
            guard = TestCounterGuard(s.pk)
        else:
            s = ShrincsKey()
        original = ColdPolicy(genesis, 1, [[k, s if self.stateful else f]])
        policy = ColdPolicy(genesis, 1, [[k, p], [p, f], [s]])
        all_keys = ColdPolicy(genesis, 1, [[k, p, f, s]])
        assert_raises_jsonrpc(-8, "template version", n.legacyp2mrpolicy, 2, [policy.keys[0]])
        assert_raises_jsonrpc(-8, "unsorted", n.legacyp2mrpolicy, 1, [list(reversed(policy.keys[0]))])
        assert_raises_jsonrpc(-8, "Repeated", n.legacyp2mrpolicy, 1, policy.keys[:1] * 2)
        assert_raises_jsonrpc(-8, "registered", n.fundlegacyp2mr, policy.script.hex(), 10)
        assert_raises_jsonrpc(-8, "template version", n.legacyp2mrpolicy, 2, original.keys)
        assert_raises_jsonrpc(-8, "template version", n.legacyp2mrpolicy, 3, original.keys)
        assert_raises_jsonrpc(-8, "16 leaves", n.legacyp2mrpolicy, 1, policy.keys * 6)
        assert_raises_jsonrpc(-8, "AND leaf", n.legacyp2mrpolicy, 1, [[]])
        assert_raises_jsonrpc(-8, "oversized hex", n.legacyp2mrpolicy, 1, [["xx"]])
        assert original.register(n)["requires_pq"]
        assert not policy.register(n)["requires_pq"]
        assert all_keys.register(n)["requires_pq"]
        if self.stateful:
            assert_equal(s.position(), 0)
            for tree in (original, policy):
                assert peer.legacyp2mrpolicy(tree.version, tree.keys, tree.proofs)["registered"]
        print("All policy registrations and negative checks passed")
        saved = n.listlegacyp2mr()
        assert_equal(len(saved), 3)
        witness = fingerprint(saved)
        assert_equal(fingerprint(saved[::-1]), witness)
        assert_raises(ValueError, fingerprint, saved + saved[:1])
        damaged = json.loads(json.dumps(saved))
        next(item for item in damaged if len(item["leaves"]) > 1)["leaves"].reverse()
        assert_raises(ValueError, fingerprint, damaged)
        assert_raises_jsonrpc(-8, "Inactive", n.fundlegacyp2mr, regtest_address(policy.root), 10)
        backup = Path(self.options.tmpdir) / "node3" / "regtest" / "recovered.dat"
        backup.parent.mkdir(exist_ok=True, parents=True)
        n.backupwallet(backup.name)
        shutil.copyfile(Path(self.options.tmpdir) / "node0" / "regtest" / "backups" / backup.name, backup)
        assert backup.is_file()
        assert_raises_jsonrpc(-8, "Inactive", n.fundlegacyp2mr, policy.script.hex(), 10)
        stop_node(n, 0)
        for args in (["-legacyp2mrstateful=1"], self.profile + ["-legacyp2mrstateful=2"]):
            invalid = subprocess.run([os.environ["DOGECOIND"], "-datadir=" + str(Path(self.options.tmpdir) / "node0")]
                                     + args, capture_output=True, timeout=15)
            assert invalid.returncode and b"-legacyp2mrstateful requires" in invalid.stderr
        n = self.nodes[0] = start_node(0, self.options.tmpdir, self.miner)
        connect_nodes(peer, 0)
        connect_nodes(old, 0)
        assert_equal(n.listlegacyp2mr(), saved)
        print("Watch wallet restored from disk")
        n.generate(59)
        job = n.getauxblock()
        assert_equal("_target" in job, os.getenv("P2MR_NAMECOIN") == "1")
        assert_equal(job["legacyp2mr"]["voting"], self.voting)
        assert_equal(job["legacyp2mr"]["status"], "started" if self.voting else "defined")
        assert "cost" not in job["legacyp2mr"]
        if pool:
            pool.submit(n, job)
        else:
            assert n.getauxblock(job["hash"], solve(job))
        n.generate(29)
        sync_blocks(self.nodes)
        assert all(item["active"] for item in n.listlegacyp2mr())
        targets = [n.getnewaddress(), n.getnewaddress()]
        def jobs():
            return [n.getauxblock()] + [n.createauxblock(a) for a in targets]
        mock = int(time.time()) + 100
        n.setmocktime(mock)
        empty = jobs()
        assert_equal(empty, jobs())
        assert_equal(len({j["hash"] for j in empty}), 3)
        for j in empty:
            assert_equal(j["legacyp2mr"]["cost"], 0)
            assert_equal(j["legacyp2mr"]["activationheight"], 90)
        points = []
        assert_raises_jsonrpc(-8, "positive", n.fundlegacyp2mr, policy.script.hex(), 0)
        assert_raises_jsonrpc(-4, "", n.fundlegacyp2mr, policy.script.hex(), n.getbalance() + 100)
        trees = [original, policy, policy, policy, all_keys]
        for tree in trees:
            fund = n.fundlegacyp2mr(tree.script.hex(), 10)
            assert_equal("warning" in fund, tree is policy)
            assert_equal("change_warning" in fund, "change_vout" in fund)
            tx = n.sendrawtransaction(fund["hex"])
            points.append([tx, fund["vout"]])
            assert not n.gettxout(*points[-1])["p2mrenforced"]
        assert_raises_jsonrpc(-8, "unconfirmed", n.spendlegacyp2mr, *points[0], 0, targets[0], 1)
        n.setmocktime(mock + 60)
        assert_equal(jobs(), empty)
        n.setmocktime(mock + 61)
        refreshed = jobs()
        for j, stale in zip(refreshed, empty):
            assert j["hash"] != stale["hash"]
        assert_raises_jsonrpc(-22, "Cannot decode", n.submitauxblock, refreshed[0]["hash"], "00")
        assert_raises_jsonrpc(-1, "Trailing", n.submitauxblock, refreshed[0]["hash"], solve(refreshed[0]) + "00")
        if pool:
            pool.submit(n, refreshed[0])
        else:
            assert n.getauxblock(refreshed[0]["hash"], solve(refreshed[0]))
        sync_blocks(self.nodes)
        assert_equal(n.getblockcount(), 90)
        # Before requesting any new work, both submission routes must reject
        # the previous parent, including an already accepted hash.
        assert_raises_jsonrpc(-8, "stale legacy", n.submitauxblock, refreshed[1]["hash"], solve(refreshed[1]))
        assert_raises_jsonrpc(-8, "stale legacy", n.getauxblock, refreshed[0]["hash"], solve(refreshed[0]))
        assert all(n.gettxout(*pt)["p2mrenforced"] for pt in points)
        assert_equal(len([u for u in n.listunspent() if [u["txid"], u["vout"]] in points and not u["spendable"]]), 5)
        jobs()
        assert_raises_jsonrpc(-8, "unknown", n.submitauxblock, empty[1]["hash"], "00")
        assert_raises_jsonrpc(-8, "excessive", n.spendlegacyp2mr, *points[0], 0, targets[0], 10)
        assert_raises_jsonrpc(-8, "leaf", n.spendlegacyp2mr, *points[0], 3, targets[0], 1)
        stop_node(n, 0)
        n = self.nodes[0] = start_node(0, self.options.tmpdir, self.miner)
        connect_nodes(peer, 0)
        connect_nodes(old, 0)
        mock += 121
        n.setmocktime(mock)
        for pt in points:
            assert n.gettxout(*pt)["p2mrenforced"]
        lock = [{"txid": points[0][0], "vout": points[0][1]}]
        assert n.lockunspent(False, lock)
        assert_raises_jsonrpc(-8, "locked", n.spendlegacyp2mr, *points[0], 0, targets[0], 1)
        assert n.lockunspent(True, lock)
        assert_raises_jsonrpc(-8, "Invalid destination", n.spendlegacyp2mr, *points[0], 0, "invalid", 1)
        assert_raises_jsonrpc(-8, "registered", n.spendlegacyp2mr, *points[0], 0, "p2mr:51", 1)
        assert_raises_jsonrpc(-8, "Invalid destination", n.spendlegacyp2mr, *points[0], 0, targets[0] + " ", 1)
        fresh = jobs()
        print("Funding and cache checks passed")
        spends = {}
        costs = [250, 2700, 2775, 200, 3575] if self.stateful else [175, 2700, 2775, 750, 3575]
        modes = ["stateful" if self.stateful else "none", "none", "none",
                 "stateful" if self.stateful else "stateless", "stateless"]
        cases = list(zip(trees, points, [0, 0, 1, 2, 0], costs))
        assert_equal(len(cases), 5)
        for i, (tree, pt, leaf, cost) in enumerate(cases):
            destination = "p2mr:" + original.script.hex() if i == 4 else targets[0]
            if self.stateful and i == 4:
                # A single journal spans all policies. Recover the same public
                # policy without importing any prior one-time key position.
                assert_equal(LegacySigner.resume(journal, checkpoint, seed, s.pk).position(), 2)
                s.retire_stateful(guard)
                assert_equal(guard.next_index, s.LIMIT)
                restored = LegacySigner.recover(seed, s.pk)
                recovered_tree = ColdPolicy(genesis, 1, [[k, p, f, restored]])
                assert_equal(recovered_tree.script, tree.script)
                tree = recovered_tree
            txid = tree.sweep(n, pt, leaf, destination, cost, modes[i], peer if self.stateful else None,
                              destination_pq=(i == 4), guard=guard if self.stateful else None)
            spends[txid] = cost
            if i == 0:
                first_spend = txid
            if i == 4:
                rollover = txid
        assert_equal(jobs(), fresh)
        n.setmocktime(mock + 61)
        ready = jobs()
        # Also exercise the adapter boundary without optional Litecoin fixtures.
        direct = n.getblocktemplate({"rules": []})
        adapter = {k: v for k, v in direct.items() if not k.startswith(("legacyp2mr", "p2mr"))}
        adapter["auxpow"] = dict(chainid=98, target=direct["target"], coinbasevalue=direct["coinbasevalue"])
        assert_equal(checked_template(adapter, direct)["p2mrcostlimit"], 200000)
        assert_raises(ValueError, checked_template, dict(adapter, p2mrcostlimit=200000.0), direct)
        assert_raises(ValueError, checked_template, dict(adapter, legacyp2mrvoting=True), direct)
        assert_raises(ValueError, checked_template, dict(adapter, transactions=[]), direct)
        for j in ready:
            info = j["legacyp2mr"]
            assert_equal({t["txid"]: t["cost"] for t in info["spends"]}, spends)
            assert_equal((info["cost"], info["txcostlimit"], info["blockcostlimit"]), (9500 if self.stateful else 9975, 20000, 200000))
        job = ready[1]
        if os.getenv("P2MR_POOL_CHURN") == "1":
            # Rotate one more payout than the FIFO holds. Check the exact
            # eviction boundary while all five paid spends remain pending.
            payouts = [n.getnewaddress() for _ in range(65)]
            issued, latency = [], []
            for i in range(1040):
                start = time.monotonic()
                current = n.createauxblock(payouts[i % 65])
                latency.append((time.monotonic() - start) * 1000)
                assert_equal(current["legacyp2mr"], job["legacyp2mr"])
                assert_equal(current["previousblockhash"], job["previousblockhash"])
                issued.append(current["hash"])
                if i >= 64 and i % 65 == 64:
                    assert_raises_jsonrpc(-8, "unknown", n.submitauxblock, issued[-65], "00")
                    assert_raises_jsonrpc(-22, "Cannot decode", n.submitauxblock, issued[-64], "00")
                    assert_equal(n.createauxblock(payouts[64]), current)
            assert_equal(len(set(issued)), len(issued))
            latency.sort()
            print("1040 jobs, 16 FIFO boundaries, RPC ms p50/p95/p99",
                  [round(latency[int(p * len(latency)) - 1], 2) for p in (0.50, 0.95, 0.99)])
            job = n.createauxblock(targets[0])
            assert_equal(job["legacyp2mr"], ready[1]["legacyp2mr"])
        if pool:
            job = pool.submit(n, job, targets[0], multi=self.voting)
        else:
            assert n.submitauxblock(job["hash"], solve(job))
        print("Verified 11 spend signatures across K/P/F/S and 11 same-width negative cases")
        n.setmocktime(0)
        sync_blocks(self.nodes)
        block = n.getblock(job["hash"])
        assert_equal(block["legacyp2mrheight"], 90)
        assert_equal(block["tx"][1:], [t["txid"] for t in job["legacyp2mr"]["spends"]])
        for i, args, binary in ((3, self.profile + ["-wallet=recovered.dat", "-rescan"], os.environ["DOGECOIND"]),
                                (4, ["-bip9params=segwit:0:0"], os.environ["DOGECOIND_LEGACY"])):
            self.nodes.append(start_node(i, self.options.tmpdir, args, binary=binary))
            connect_nodes(self.nodes[i], 0)
        sync_blocks(self.nodes, timeout=120)
        recovered = self.nodes[3]
        assert_equal(recovered.listlegacyp2mr(), n.listlegacyp2mr())
        assert_equal(fingerprint(recovered.listlegacyp2mr()), witness)
        assert_raises(ValueError, fingerprint, [dict(saved[0], requires_pq=not saved[0]["requires_pq"])])
        # The trusted fingerprint must survive rescan even though addresses are now enabled.
        restored = Path(self.options.tmpdir) / "policies.json"
        restored.write_text(json.dumps(recovered.listlegacyp2mr()), encoding="utf-8")
        command = [sys.executable, str(Path(__file__).resolve().parents[2] / "contrib" / "pq-docker" /
                                       "legacy_backup.py"), str(restored), "--expect"]
        assert_equal(subprocess.check_output(command + [witness]).decode().strip(), witness)
        assert subprocess.run(command + ["00" * 32], capture_output=True).returncode != 0
        assert recovered.gettxout(rollover, 0)["p2mrenforced"]
        assert any(u["txid"] == rollover and not u["spendable"] for u in recovered.listunspent())
        assert recovered.spendlegacyp2mr(rollover, 0, 0, targets[0], 1)["requires_pq"]
        for h in (89, 90, 91):
            bh = n.getblockhash(h)
            for node in self.nodes:
                assert_equal(node.getblock(bh, 0), n.getblock(bh, 0))
        assert_equal(observe_legacy(rpc(recovered), rpc(old), job["hash"], rollover)["covered"][0]["version"], 1)
        txid = first_spend
        check = observe_legacy(rpc(self.nodes[3]), rpc(self.nodes[4]), job["hash"], txid)
        assert_equal(check["covered"][0]["version"], 1)
        if pool:
            assert_equal(sorted(pool.records), [60, 90, 91])
            assert_equal(check["parent_hash"], pool.records[91])
        for h, t in ((refreshed[0]["hash"], points[0][0]), (job["hash"], points[0][0])):
            try:
                observe_legacy(rpc(n), rpc(old), h, t)
                raise AssertionError("unexpected funding evidence")
            except ValueError:
                pass
        path = Path(self.options.tmpdir)
        env = dict(os.environ, PATH=str(Path(os.environ["DOGECOIND"]).parent) + os.pathsep + os.environ["PATH"])
        cli = subprocess.check_output(["python3", "pq_pool_evidence.py", "--legacy-p2mr",
                                       str(path/"node3"), str(path/"node4"), job["hash"], txid], env=env)
        assert_equal(json.loads(cli), check)
        if pool:
            def litecoin(*args):
                return pool.ltc(6, *args)
            confirmed = confirm_litecoin(check, litecoin)
            assert_equal(confirmed["litecoin_regtest"]["height"], 4)
            env["PATH"] = str(Path(os.environ["LITECOIND"]).parent) + os.pathsep + env["PATH"]
            cli = subprocess.check_output(["python3", "pq_pool_evidence.py", "--legacy-p2mr",
                                           "--litecoin-datadir", str(path/"ltc6"),
                                           "--litecoin-rpcport", str(rpc_port(6)),
                                           str(path/"node3"), str(path/"node4"), job["hash"], txid], env=env)
            assert_equal(json.loads(cli), confirmed)
            # Parent-chain membership is optional evidence, never a child consensus rule.
            litecoin("invalidateblock", check["parent_hash"])
            try:
                confirm_litecoin(check, litecoin)
                raise AssertionError("disconnected Litecoin parent accepted")
            except ValueError as exc:
                assert "inactive Litecoin parent" in str(exc)
            finally:
                litecoin("reconsiderblock", check["parent_hash"])
            assert_equal(confirm_litecoin(check, litecoin), confirmed)
            assert_equal(n.getbestblockhash(), job["hash"])
            print("Verified Litecoin parent disconnect and reconsideration without changing DOGE")
            check = confirmed
        oldest = n.createauxblock(targets[0])
        assert_raises_jsonrpc(-8, "32-byte job hash", n.submitauxblock, "ff", "00")
        assert_raises_jsonrpc(-1, "Invalid AuxPoW", n.submitauxblock, oldest["hash"], "not hex")
        for _ in range(64):
            newest = n.createauxblock(n.getnewaddress())
        assert_raises_jsonrpc(-8, "unknown", n.submitauxblock, oldest["hash"], "00")
        assert_raises_jsonrpc(-1, "Invalid AuxPoW", n.submitauxblock, newest["hash"], "z")
        # Disconnect below the funding boundary. Registration survives, permission to fund does not.
        fork = recovered.getblockhash(89)
        recovered.invalidateblock(fork)
        assert_equal(recovered.getblockcount(), 88)
        assert not any(item["active"] for item in recovered.listlegacyp2mr())
        assert_equal(fingerprint(recovered.listlegacyp2mr()), witness)
        assert_raises_jsonrpc(-8, "Inactive", recovered.fundlegacyp2mr, regtest_address(original.root), 10)
        assert_raises_jsonrpc(-8, "Inactive", recovered.fundlegacyp2mr, original.script.hex(), 10)
        assert_raises_jsonrpc(-8, "unconfirmed", recovered.spendlegacyp2mr, rollover, 0, 0, targets[0], 1)
        recovered.reconsiderblock(fork)
        assert_equal(recovered.getbestblockhash(), job["hash"])
        assert recovered.spendlegacyp2mr(rollover, 0, 0, targets[0], 1)["requires_pq"]
        if self.stateful:
            assert_equal(s.position(), s.LIMIT)
            assert not recovered.spendlegacyp2mr(rollover, 0, 0, targets[0], 1)["shrincs_stateful_allowed"]
            print("KS and S stateful, recovered KPFS stateless, 9500 units")
        print("Verified backup, five wallet spends, AuxPoW, late join and reorg recovery")
        print(json.dumps(check))


if __name__ == "__main__":
    if os.getenv("P2MR_SETTLEMENT") == "1":
        Settlement().main()
    elif os.getenv("P2MR_WALLET_PRESETS") == "1":
        WalletPresets().main()
    else:
        (WalletUpgrade if os.getenv("P2MR_WALLET_UPGRADE") == "1" else WalletPool)().main()
