#!/usr/bin/env python3
"""Legacy fixed height or v2 voting, with both envelope sizes. Two strict peers and an unmodified v1.14.9 observer, no witness."""
import os
import subprocess

from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, COIN
from test_framework.p2mr import (K1Key, FalconKey, ShrincsKey, Leaf, T, branch,
                                 spend_digest, witness_for)
from test_framework.p2mr_legacy import P521Key, envelope, output
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, assert_raises_jsonrpc, start_node,
                                 connect_nodes, stop_node, sync_blocks, sync_mempools)


VOTE_SCRIPT = "6a09446f676550512f7632"


def extended_cases():
    """AND within a leaf, OR across leaves. Fund each OR root twice to exercise both choices."""
    keys = {"K": K1Key, "P": P521Key, "F": FalconKey, "S": ShrincsKey}

    def make_leaf(name, stateful=False):
        leaf = Leaf([ShrincsKey(True) if k == "S" and stateful else keys[k]() for k in name])
        leaf.hash = T("DogePQ/LegacyLeaf/v2", leaf.hash)
        return leaf

    for name in ("P", "KP", "PF", "PS", "KPF", "KPS", "PFS", "KPFS"):
        for stateful in ([True, False] if "S" in name else [False]):
            leaf = make_leaf(name, stateful)
            path = [bytes([j + 1]) * 32 for j in range(8)] if name.endswith("PFS") and not stateful else []
            root = leaf.hash
            for sibling in path:
                root = branch(root, sibling)
            yield name, stateful, leaf, path, output(root, True)
    for other in ("K", "F", "S", "FS"):
        p, alt = make_leaf("P"), make_leaf(other)
        script = output(branch(p.hash, alt.hash), True)
        yield "P", False, p, [alt.hash], script
        yield other, False, alt, [p.hash], script


class LegacyP2MR(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.sustained = os.getenv("P2MR_LEGACY_SIGNALING") == "sustained"
        self.voting = self.sustained or os.getenv("P2MR_LEGACY_SIGNALING") == "1"
        profile = "-legacyp2mrdeployment=40:80" if self.voting else "-legacyp2mrheight=90"
        if self.sustained:
            profile = "-legacyp2mrdeployment=40:120"
        self.node_args = [profile, "-acceptnonstdtxn=0", "-txindex"]

    def setup_network(self):
        vote = ["-signallegacyp2mr=1"] if self.voting else []
        self.nodes = [start_node(0, self.options.tmpdir, self.node_args + vote),
                      start_node(1, self.options.tmpdir, self.node_args)]
        self.nodes.append(start_node(2, self.options.tmpdir, [], binary=os.environ["DOGECOIND_LEGACY"]))
        for i in (1, 2):
            connect_nodes(self.nodes[i], 0)
        self.is_network_split = False

    def check_state(self, status, candidate, first=None, votes=None, activation=None):
        sync_blocks(self.nodes)
        for i, node in enumerate(self.nodes[:2]):
            info = node.getblockchaininfo()
            state = info["legacyp2mrdeployment"]
            assert_equal((state["status"], state["candidateheight"], state.get("windowstart"),
                          state.get("votes"), state.get("activationheight")),
                         (status, candidate, first, votes, activation))
            assert_equal(info["nextblockrules"]["legacy_p2mr"], status == "active")
            tpl = node.getblocktemplate({"rules": []})
            assert_equal(tpl["legacyp2mrstate"], status)
            assert_equal(state["votescript"], VOTE_SCRIPT)
            assert_equal(tpl["legacyp2mrvotescript"], VOTE_SCRIPT)
            assert_equal(tpl["legacyp2mrvoting"], i == 0 and status == "started")
            assert_equal(tpl["version"] & 255, 4)
            assert_equal("legacy_p2mr" in tpl["rules"], status == "active")

    def aux_vote(self, legacy_rpc):
        from test_framework import scrypt_auxpow
        n = self.nodes[0]
        job = n.getauxblock() if legacy_rpc else n.createauxblock(n.getnewaddress())
        assert_equal(job["chainid"], 98)
        proof = scrypt_auxpow.computeAuxpowWithChainId(
            job["hash"], scrypt_auxpow.reverseHex(job["target"]), "98", True)
        submit = n.getauxblock if legacy_rpc else n.submitauxblock
        assert_equal(submit(job["hash"], proof), True)
        assert_equal(n.getbestblockhash(), job["hash"])
        assert_equal(n.getblock(job["hash"])["version"], (98 << 16) | 256 | 4)
        return job["hash"]

    def vote(self):
        n, peer = self.nodes[:2]
        n.generate(38)
        self.check_state("defined", 39)
        n.generate(1)
        self.check_state("started", 40, 40, 0)
        self.aux_vote(True)
        n.generate(13)
        self.check_state("started", 54, 40, 14)
        peer.generate(6)
        self.check_state("started", 60, 60, 0)
        self.aux_vote(False)
        n.generate(14)
        self.check_state("started", 75, 60, 15)
        peer.generate(5)
        self.check_state("locked_in", 80, 60, 15, 90)
        n.generate(9)
        self.check_state("locked_in", 89, 60, 15, 90)
        old = self.nodes[2]
        assert_equal(old.getbestblockhash(), n.getbestblockhash())
        votes = []
        for height in range(39, 89):
            block = old.getblock(old.getblockhash(height))
            assert_equal(block["version"] & 255, 4)
            cb = n.getrawtransaction(block["tx"][0], 1)
            if any(out["value"] == 0 and out["scriptPubKey"]["hex"] == VOTE_SCRIPT
                   for out in cb["vout"]):
                votes.append(height)
        assert_equal(votes, list(range(40, 54)) + list(range(60, 75)))

    def fork_test(self, tip, raw):
        # Restart without a miner preference and build a silent alternate branch.
        stop_node(self.nodes[0], 0)
        n = self.nodes[0] = start_node(0, self.options.tmpdir, self.node_args + ["-connect=0"])
        assert_equal(n.getblockchaininfo()["legacyp2mrdeployment"]["activationheight"], 90)
        fork = n.getblockhash(60)
        n.invalidateblock(fork)
        assert_equal(n.getblockcount(), 59)
        assert_equal(n.getrawmempool(), [])
        assert_equal(n.getblockchaininfo()["legacyp2mrdeployment"]["status"], "started")
        n.generate(20)
        failed = n.getblockchaininfo()["legacyp2mrdeployment"]
        assert_equal((failed["status"], failed["votes"]), ("failed", 0))
        assert "activationheight" not in failed
        n.generate(11)
        assert_equal(n.getblockchaininfo()["legacyp2mrdeployment"]["status"], "failed")
        assert_raises_jsonrpc(-8, "P2MR funding", n.signrawtransaction, raw)
        n.reconsiderblock(fork)
        assert_equal(n.getbestblockhash(), tip)
        assert_equal(n.getblockchaininfo()["legacyp2mrdeployment"]["status"], "active")
        # The same parameters can yield an earlier H on a different history.
        stop_node(n, 0)
        n = self.nodes[0] = start_node(0, self.options.tmpdir, self.node_args +
                                       ["-connect=0", "-signallegacyp2mr=1"])
        first = n.getblockhash(40)
        n.invalidateblock(first)
        n.generate(29)
        early = n.getblockchaininfo()["legacyp2mrdeployment"]
        assert_equal((early["status"], early["votes"], early["activationheight"]), ("locked_in", 20, 70))
        n.generate(1)
        assert_equal(n.getblockchaininfo()["nextblockrules"]["legacy_p2mr"], True)
        n.generate(12)
        assert_equal(n.getblockchaininfo()["legacyp2mrdeployment"]["activationheight"], 70)
        n.reconsiderblock(first)
        assert_equal(n.getbestblockhash(), tip)
        assert_equal(n.getblockchaininfo()["legacyp2mrdeployment"]["activationheight"], 90)
        print("Deployment threshold, expiry, restart and branch restoration passed")

    def check_observer(self, height, count):
        n, _, old = self.nodes
        assert_equal(old.getbestblockhash(), n.getbestblockhash())
        assert_equal(old.getblockcount(), height)
        with open(os.path.join(self.options.tmpdir, "node2", "regtest", "debug.log")) as log:
            lines = log.read()
        assert "height=%d version=" % height in lines
        assert "blocks have unexpected version" not in lines
        assert "Unknown block versions being mined" not in lines
        print("Unmodified observer at %d: %d coinbase votes, no version warnings" % (height, count))

    def sustained_votes(self):
        # Exercise the old node's >50-of-100 warning threshold without locking in early.
        n, peer, old = self.nodes
        n.generate(39)
        self.check_state("started", 40, 40, 0)
        for start in (40, 60, 80, 100):
            votes = 15 if start == 100 else 14
            n.generate(votes)
            self.check_state("started", start + votes, start, votes)
            peer.generate(20 - votes)
            sync_blocks(self.nodes)
        self.check_state("locked_in", 120, 100, 15, 130)
        self.check_observer(119, 57)
        for height in range(40, 120):
            assert_equal(old.getblock(old.getblockhash(height))["version"] & 255, 4)

    def run_test(self):
        if self.sustained:
            return self.sustained_votes()
        n, peer, old = self.nodes
        if self.voting:
            self.vote()
        else:
            n.generate(88)
        sync_blocks(self.nodes)
        genesis = bytes.fromhex(n.getblockhash(0))[::-1]
        dest = bytes.fromhex(n.validateaddress(n.getnewaddress())["scriptPubKey"])
        assert_equal(n.getblockchaininfo()["nextblockrules"],
                     {"segwit": False, "p2mr": False, "legacy_p2mr": False})
        assert_equal(int(n.getnetworkinfo()["localservices"], 16) & 8, 0)
        cases = []
        for name in ("K", "F", "KF", "S", "KS", "FS", "KFS"):
            for stateful in ([True, False] if "S" in name else [False]):
                keys = {"K": K1Key, "F": FalconKey, "S": lambda: ShrincsKey(stateful)}
                leaf = Leaf([keys[k]() for k in name])
                leaf.hash = T("DogePQ/LegacyLeaf/v1", leaf.hash)
                path = [bytes([j + 1]) * 32 for j in range(8 if name == "KFS" and not stateful else 0)]
                root = leaf.hash
                for sibling in path:
                    root = branch(root, sibling)
                cases.append((name, stateful, leaf, path, output(root)))
        cases.extend(extended_cases())
        assert_equal(len(cases), 31)
        for name, _, leaf, _, _ in cases:
            assert_equal(leaf.name, name)
        funding = 10 * len(cases) + 1
        u = next(u for u in n.listunspent() if u["spendable"] and u["amount"] > funding)
        fund = CTransaction()
        fund.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"]), b"", 0xffffffff)]
        fund.vout = [CTxOut(10 * COIN, case[-1]) for case in cases]
        fund.vout.append(CTxOut(int(u["amount"] * COIN) - funding * COIN, dest))
        raw = fund.serialize().hex()
        assert_raises_jsonrpc(-8, "P2MR funding", n.signrawtransaction, raw)
        assert_raises_jsonrpc(-26, "p2mr-funding", peer.sendrawtransaction, raw)
        n.generate(1)
        sync_blocks(self.nodes)
        assert_equal(n.getblockchaininfo()["nextblockrules"],
                     {"segwit": False, "p2mr": False, "legacy_p2mr": True})
        if self.voting:
            self.check_state("active", 90, 60, 15, 90)
            self.check_observer(89, 29)
        original = fund.vout[0].scriptPubKey
        fund.vout[0].scriptPubKey = output(bytes(32))
        assert_raises_jsonrpc(-8, "P2MR funding", n.signrawtransaction, fund.serialize().hex())
        fund.vout[0].scriptPubKey = original
        parent = n.sendrawtransaction(n.signrawtransaction(raw)["hex"])
        sync_mempools(self.nodes[:2])
        # A valid spend in the activation block, with an unconfirmed parent.
        def signed(i):
            name, stateful, leaf, path, script = cases[i]
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(parent, 16), i), b"", 0xffffffff)]
            tx.vout = [CTxOut(9 * COIN, dest)]
            d = spend_digest(genesis, tx, [(10 * COIN, script)], 0, script[1:33], leaf.hash)
            extended = len(script) == 46
            tag = "DogePQ/LegacySpend/v2" if extended else "DogePQ/LegacySpend/v1"
            stack = witness_for(leaf, path, T(tag, d))
            payload = bytes([len(path)]) + stack[-1] + stack[-2] + b"".join(stack[:-2])
            tx.vin[0].scriptSig = envelope(payload, extended)
            tx.rehash()
            return tx, payload

        def proposal(tx):
            tpl = n.getblocktemplate({"rules": []})
            block = create_block(int(n.getbestblockhash(), 16), create_coinbase(tpl["height"]), tpl["curtime"])
            block.nBits = int(tpl["bits"], 16)
            tx.rehash()
            block.vtx.append(tx)
            block.hashMerkleRoot = block.calc_merkle_root()
            block.rehash()
            return n.getblocktemplate({"mode": "proposal", "data": block.serialize().hex()})

        first, opening = signed(0)
        # The unconfirmed parent is covered. Neither empty authorization,
        # changed outputs nor a nonminimal length prefix is acceptable.
        canonical = first.vin[0].scriptSig
        for bad in (b"", b"\x4d" + bytes([len(opening), 0]) + opening + bytes(17)):
            first.vin[0].scriptSig = bad
            assert_raises_jsonrpc(-26, "P2MR", n.sendrawtransaction, first.serialize().hex())
        first.vin[0].scriptSig = canonical
        first.vout[0].nValue -= 1
        assert_raises_jsonrpc(-26, "P2MR signature", n.sendrawtransaction, first.serialize().hex())
        first.vout[0].nValue += 1
        first_id = n.sendrawtransaction(first.serialize().hex())
        block90 = n.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(n.getblock(block90)["tx"][1:], [parent, first_id])
        assert_equal(peer.gettxout(parent, 1)["p2mrenforced"], True)
        assert_equal(peer.gettxout(parent, 1)["scriptPubKey"]["type"], "legacy_p2mr")
        print("Legacy-only activation, same-block parent and child at 90")
        expected = {}
        for i in range(1, len(cases)):
            name, stateful, leaf, path, script = cases[i]
            tx, payload = signed(i)
            good = tx.vin[0].scriptSig
            extended = len(script) == 46
            if extended and name == "P" and not path:
                assert_equal(len(good), 255)
                for bad in (good[:-1], good + bytes(1)):
                    tx.vin[0].scriptSig = bad
                    assert_raises_jsonrpc(-26, "P2MR", n.sendrawtransaction, tx.serialize().hex())
                tx.vin[0].scriptSig = good
                assert_equal(proposal(tx), None)
                tx.vout[0].nValue -= 1
                assert proposal(tx) is not None
                tx.vout[0].nValue += 1
            if extended and "P" in name and len(name) > 1:
                tx.vin[0].scriptSig = envelope(payload[:-1], True)
                assert_raises_jsonrpc(-26, "P2MR", n.sendrawtransaction, tx.serialize().hex())
            if i == 1:
                for bad in (good[:-1], good + b"\x00", envelope(payload + b"\x00"),
                            envelope(b"\x09" + payload[1:]), envelope(payload[:1] + b"\xd3" + payload[2:])):
                    tx.vin[0].scriptSig = bad
                    assert_raises_jsonrpc(-26, "P2MR", n.sendrawtransaction, tx.serialize().hex())
                assert proposal(tx) is not None
            # Change each required signature independently. The S signature
            # is last in suite order for every allowed S policy.
            end = 2 + len(path) * 32 + len(leaf.body)
            for suite in name:
                end = len(payload) if suite == "S" else end + {"K": 97, "P": 199, "F": 3073}[suite]
                # Alter two distinct bytes inside the signature, preserving
                # the indicator and encoded length in both SHRINCS modes.
                for offset in (1, 32):
                    corrupted = bytearray(payload)
                    corrupted[end - offset] ^= 1
                    tx.vin[0].scriptSig = envelope(bytes(corrupted), extended)
                    assert_raises_jsonrpc(-26, "P2MR signature", n.sendrawtransaction, tx.serialize().hex())
            if i == 1:
                assert proposal(tx) is not None
            if path:
                if len(path) == 8:
                    assert_equal(len(good), {"KFS": 9407, "PFS": 9511, "KPFS": 9641}[name])
                tx.vin[0].scriptSig = envelope(payload[:2] + bytes([payload[2] ^ 1]) + payload[3:], extended)
                assert_raises_jsonrpc(-26, "P2MR Merkle", n.sendrawtransaction, tx.serialize().hex())
            tx.vin[0].scriptSig = good
            if i == 1:
                assert_equal(proposal(tx), None)
                # A warm positive cache must never authorize a changed output.
                tx.vout[0].nValue -= 1
                assert proposal(tx) is not None
                tx.vout[0].nValue += 1
                assert_equal(proposal(tx), None)
            txid = n.sendrawtransaction(tx.serialize().hex())
            units = {"K": 50, "P": 500, "F": 125, "S": 200 if stateful else 750}
            expected[txid] = sum(units[k] for k in name)
            print(name, stateful, len(path), len(good), len(tx.serialize()), expected[txid])
        sync_mempools(self.nodes[:2])
        tpl = peer.getblocktemplate({"rules": []})
        assert "legacy_p2mr" in tpl["rules"] and "segwit" not in tpl["rules"]
        assert "default_witness_commitment" not in tpl
        assert_equal({t["txid"]: t["p2mrcost"] for t in tpl["transactions"]}, expected)
        tip = peer.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(set(old.getblock(tip)["tx"][1:]), set(expected))
        assert_equal(n.getblock(tip, False), old.getblock(tip, False))
        n.invalidateblock(block90)
        assert_equal(n.getblockcount(), 89)
        n.reconsiderblock(block90)
        assert_equal(n.getbestblockhash(), tip)
        stop_node(peer, 1)
        invalid = [(["-legacyp2mrheight=89"], b"profile mismatch")]
        if self.voting:
            invalid += [(["-legacyp2mrdeployment=40:100"], b"profile mismatch"),
                        (["-signallegacyp2mr=1"], b"requires a deployment"),
                        (self.node_args + ["-signallegacyp2mr=2"], b"explicit 0 or 1")]
            invalid += [(self.node_args + [arg], b"exclusive regtest") for arg in
                        ("-segwitheight=70", "-p2mrheight=80", "-legacyp2mrheight=90")]
            invalid += [(["-legacyp2mrdeployment=" + v], b"Invalid legacy") for v in
                        ("0:20", "40:40", "40:61", "1:2021", "x:80", "2147483626:2147483646")]
        else:
            invalid.append((self.node_args + ["-segwitheight=70"], b"without witness"))
        for args, error in invalid:
            result = subprocess.run([os.environ["DOGECOIND"], "-datadir=" + os.path.join(self.options.tmpdir, "node1")]
                                    + args, capture_output=True, timeout=15)
            assert result.returncode and error in result.stderr, (args, result.stderr)
        self.nodes[1] = start_node(1, self.options.tmpdir, self.node_args + ["-reindex"])
        connect_nodes(self.nodes[1], 0)
        sync_blocks(self.nodes)
        assert_equal(self.nodes[1].getbestblockhash(), tip)
        if self.voting:
            assert_equal(self.nodes[1].getblockchaininfo()["legacyp2mrdeployment"]["status"], "active")
            self.fork_test(tip, raw)
        print(len(cases), "legacy spends, strict relay, block checks, legacy peer, restart and reindex passed")


if __name__ == "__main__":
    LegacyP2MR().main()
