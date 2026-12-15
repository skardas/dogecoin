#!/usr/bin/env python3
"""Legacy P2MR v1 activation boundary and template isolation (DIP §2.2, §3).

A strict node at fixed height 90 and an unmodified v1.14.9 observer. Hand-built
blocks bypass funding policy, as a third-party miner could.

- A v1 lookalike created before H keeps legacy semantics forever: 19 empty
  pushes spend it after H.
- The same template created at or after H rejects that spend.
- Only the exact 46-byte scriptPubKey selects the verifier. The short 45-byte
  form, the v1 template as a P2SH redeem script and an isolated NOP10 remain
  ordinary Script even when created after H.
"""
import os

from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, COIN
from test_framework.p2mr import K1Key, Leaf
from test_framework.p2mr_legacy import legacy_leaf, envelope, output
from test_framework.script import CScript, OP_0, OP_1, OP_HASH160, OP_EQUAL, OP_NOP10, hash160
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_jsonrpc, start_node, connect_nodes, sync_blocks

H = 90


def missing_drop(root):
    return b"\x20" + root + b"\xb9\x75" + b"\x6d" * 9 + b"\x51"


def p2sh(redeem):
    return bytes(CScript([OP_HASH160, hash160(redeem), OP_EQUAL]))


class P2MRIsolation(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = [start_node(0, self.options.tmpdir, ["-legacyp2mrheight=%d" % H, "-acceptnonstdtxn=0", "-txindex"]),
                      start_node(1, self.options.tmpdir, ["-txindex"], binary=os.environ["DOGECOIND_LEGACY"])]
        connect_nodes(self.nodes[1], 0)
        self.is_network_split = False

    def block(self, txs):
        n = self.nodes[0]
        tpl = n.getblocktemplate({"rules": []})
        block = create_block(int(n.getbestblockhash(), 16), create_coinbase(tpl["height"]), tpl["curtime"])
        block.nBits = int(tpl["bits"], 16)
        for tx in txs:
            tx.rehash()
            block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def submit(self, txs):
        block = self.block(txs)
        assert_equal(self.nodes[0].submitblock(block.serialize().hex()), None)
        sync_blocks(self.nodes)
        assert_equal(self.nodes[0].getbestblockhash(), block.hash)
        assert_equal(self.nodes[1].getbestblockhash(), block.hash)
        return block

    def propose(self, node, txs):
        block = self.block(txs)
        return node.getblocktemplate({"mode": "proposal", "data": block.serialize().hex()})

    @staticmethod
    def fund(prev, n, scripts, value):
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(prev, n), b"", 0xffffffff)]
        tx.vout = [CTxOut(value * COIN, s) for s in scripts]
        tx.rehash()
        return tx

    def spend(self, tx, n, script_sig):
        child = CTransaction()
        child.vin = [CTxIn(COutPoint(tx.sha256, n), script_sig, 0xffffffff)]
        child.vout = [CTxOut((tx.vout[n].nValue // COIN - 1) * COIN, self.dest)]
        child.rehash()
        return child

    def run_test(self):
        n, old = self.nodes
        self.dest = bytes.fromhex(n.validateaddress(n.getnewaddress())["scriptPubKey"])
        empty19 = bytes(CScript([OP_0] * 19))
        empty18 = bytes(CScript([OP_0] * 18))
        # A real K leaf. The forged spend has a canonical envelope and a valid
        # low-S signature over the wrong message, so only the signature check can reject it.
        key = K1Key()
        leaf = Leaf([key])
        leaf.hash = legacy_leaf(leaf.hash)
        root = leaf.hash
        forged = envelope(b"\x00\xd1" + leaf.body + key.pk + key.sign(bytes(32)))
        v1 = output(root)
        assert_equal(len(v1), 46)
        assert_equal(len(missing_drop(root)), 45)

        # DIP §10 and §10.1 published vectors, before activation.
        pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        assert_equal(n.getblockhash(0), "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5")
        vector = n.legacyp2mrpolicy(1, [["50" + pk]])
        assert_equal(vector["scriptPubKey"], "204e7efc1b28fbce76a55a83eaeb0ba04af6699c5081dfe0118600a319f6ed7331"
                                             "b9756d6d6d6d6d6d6d6d6d7551")
        assert_equal(vector["ordered_leaves_hash"], "be6d266d2383785b3576cf0be5217543b8eae25c3a8c89fea3b487aa3d603706")
        assert_equal(vector["challenges"], [["8bfc158f0a704ece6fcfbedee15bdbe2f59cd7dfe790f06391f16ca3ae16ad08"]])
        assert_equal(vector["registered"], False)

        # Leave initial block download, then pay an anyone-can-spend coinbase used for all funding.
        n.generate(1)
        sync_blocks(self.nodes)
        cb = self.submit([]).vtx[0]
        n.generate(60)
        sync_blocks(self.nodes)

        # Before H: a third party mines the exact template.
        early = self.fund(cb.sha256, 0, [v1, CScript([OP_1])], 1000)
        assert_raises_jsonrpc(-26, "p2mr-funding", n.sendrawtransaction, early.serialize().hex())
        self.submit([early])
        created = n.getblockcount()
        assert created < H
        n.generate(H - 1 - created)
        sync_blocks(self.nodes)
        assert_equal(n.getblockchaininfo()["nextblockrules"]["legacy_p2mr"], True)
        out = n.gettxout(early.hash, 0)
        assert_equal((out["p2mrenforced"], out["creationheight"]), (False, created))

        # At H: fund the same template again, and the forms that must stay ordinary Script.
        scripts = [v1, missing_drop(root), p2sh(v1), bytes(CScript([OP_NOP10, OP_1]))]
        late = self.fund(early.sha256, 1, scripts, 100)
        self.submit([late])
        assert_equal(n.getblockcount(), H)
        out = n.gettxout(late.hash, 0)
        assert_equal((out["p2mrenforced"], out["creationheight"]), (True, H))
        for i in range(1, 4):
            assert not n.gettxout(late.hash, i).get("p2mrenforced", False)

        # The covered output rejects the legacy cleanup spend and a forged signature,
        # in the mempool and in a block.
        assert_raises_jsonrpc(-26, "P2MR witness malformed", n.sendrawtransaction,
                              self.spend(late, 0, empty19).serialize().hex())
        assert_equal(self.propose(n, [self.spend(late, 0, empty19)]), "P2MR witness malformed (arity, leaf body or control block)")
        covered = self.spend(late, 0, forged)
        assert_raises_jsonrpc(-26, "P2MR signature", n.sendrawtransaction, covered.serialize().hex())
        reason = self.propose(n, [covered])
        assert reason is not None, "covered output accepted a forged signature"
        print("Covered output at H rejected an unauthorized spend:", reason)
        # An unmodified node accepts the same block. Only upgraded validators protect the coin.
        assert_equal(self.propose(old, [covered]), None)
        tip = n.getbestblockhash()
        assert n.submitblock(self.block([covered]).serialize().hex()) is not None
        assert_equal(n.getbestblockhash(), tip)

        # Everything else keeps ordinary Script semantics after H.
        spends = [
            self.spend(early, 0, forged),                               # lookalike created before H
            self.spend(late, 1, empty18),                               # short 45-byte form
            self.spend(late, 2, empty19 + bytes(CScript([v1]))),        # v1 template inside P2SH
            self.spend(late, 3, b""),                                   # isolated NOP10
        ]
        for tx in spends:
            assert_equal(self.propose(n, [tx]), None)
        self.submit(spends)
        for tx in spends:
            assert_equal(n.getrawtransaction(tx.hash, 1)["confirmations"], 1)
        assert_equal(n.getblock(n.getbestblockhash(), False), old.getblock(old.getbestblockhash(), False))
        assert_equal(n.verifychain(4, 0), True)
        print("Pre-H lookalike, short script, P2SH-wrapped template and isolated NOP10 kept legacy semantics")


if __name__ == "__main__":
    P2MRIsolation().main()
