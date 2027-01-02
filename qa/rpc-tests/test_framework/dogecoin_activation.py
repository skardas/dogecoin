# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Dogecoin regtest fixtures for fixed-height block version transitions."""

import time

from .blocktools import create_block, create_coinbase
from .comptool import TestInstance, TestManager
from .mininode import CTransaction, FromHex, NetworkThread, NODE_NETWORK, NODE_WITNESS
from .test_framework import BitcoinTestFramework, ComparisonTestFramework
from .util import assert_equal, assert_raises_jsonrpc, connect_nodes, start_node, start_nodes

BIP65_HEIGHT = 1351
BIP66_HEIGHT = 1251
CHAIN_ID = 98
VB_PERIOD = 720
VB_THRESHOLD = 540


def block_version(base):
    """Preserve the Dogecoin chain ID, without setting the AuxPoW flag."""
    assert 0 < base < 256
    return (CHAIN_ID << 16) | base


class VersionTransitionTest(BitcoinTestFramework):
    """Mine on either side of the boundary and check all three tips."""

    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = False

    def setup_network(self):
        self.nodes = [start_node(0, self.options.tmpdir, [])]
        for i, version in enumerate((self.version - 1, self.version), 1):
            self.nodes.append(start_node(i, self.options.tmpdir, ["-blockversion=%d" % version]))
            connect_nodes(self.nodes[i], 0)
        self.is_network_split = False
        self.sync_all()

    def mine(self, node, count, version):
        before = node.getblockcount()
        hashes = node.generate(count)
        self.sync_all()
        assert_equal(len(hashes), count)
        for peer in self.nodes:
            assert_equal(peer.getblockcount(), before + count)
            assert_equal(peer.getbestblockhash(), hashes[-1])
        assert_equal(node.getblockheader(hashes[-1])['version'], block_version(version))

    def run_test(self):
        old, new = self.nodes[1:]
        # Preserve the 750, 751 and 949 new-version checkpoints. The actual
        # rejection is determined by height, regardless of signalling history.
        initial = old.getblockcount()
        self.mine(old, self.activation - 1 - initial - 951, self.version - 1)
        for _ in range(15):
            self.mine(new, 50, self.version)
        self.mine(new, 1, self.version)
        for _ in range(2):
            self.mine(new, 99, self.version)
        self.mine(old, 1, self.version - 1)
        self.mine(new, 1, self.version)
        assert_equal(old.getblockcount(), self.activation - 1)
        tip = old.getbestblockhash()
        assert_raises_jsonrpc(-1, "bad-version(0x%08x)" % (self.version - 1), old.generate, 1)
        self.sync_all()
        for peer in self.nodes:
            assert_equal(peer.getbestblockhash(), tip)
            assert_equal(peer.getblockcount(), self.activation - 1)
        self.mine(new, 1, self.version)


class ScriptTransitionTest(ComparisonTestFramework):
    """Exercise an invalid script and an obsolete version independently."""

    def __init__(self):
        super().__init__()
        self.num_nodes = 1

    def setup_network(self):
        args = ['-debug', '-whitelist=127.0.0.1', '-blockversion=%d' % (self.version - 1)]
        self.nodes = start_nodes(1, self.options.tmpdir, extra_args=[args],
                                 binary=[self.options.testbinary])

    def run_test(self):
        test = TestManager(self, self.options.tmpdir)
        test.add_all_connections(self.nodes, NODE_NETWORK | NODE_WITNESS)
        NetworkThread().start()
        test.run()

    def get_tests(self):
        node = self.nodes[0]
        coinbases = node.generate(2)
        tip = int(node.getbestblockhash(), 16)
        height = 3
        timestamp = int(time.time())
        address = node.getnewaddress()

        def spend(index, malformed=True):
            txid = node.getblock(coinbases[index])['tx'][0]
            raw = node.createrawtransaction([{'txid': txid, 'vout': 0}], {address: 1})
            signed = node.signrawtransaction(raw)
            assert signed['complete']
            tx = FromHex(CTransaction(), signed['hex'])
            if malformed:
                self.invalidate(tx)
            tx.rehash()
            return tx

        def candidate(version, tx=None):
            block = create_block(tip, create_coinbase(height), timestamp + height)
            block.nVersion = block_version(version)
            if tx is not None:
                block.vtx.append(tx)
                block.hashMerkleRoot = block.calc_merkle_root()
            block.solve()
            return block

        def accept(version, count=1, tx=None):
            nonlocal height, tip
            blocks = []
            for _ in range(count):
                block = candidate(version, tx)
                blocks.append([block, True])
                tip = block.sha256
                height += 1
            return TestInstance(blocks, sync_every_block=(count == 1))

        old = self.version - 1
        yield accept(old, self.activation - 951 - height)
        yield accept(self.version, 749)
        yield accept(self.version, tx=spend(0))
        yield accept(self.version, 199)
        yield accept(old)
        assert_equal(height, self.activation - 1)
        yield accept(self.version)
        assert_equal(height, self.activation)

        # Each rejection must leave the old tip intact. The same height must
        # then admit an otherwise valid block with the current base version.
        yield TestInstance([[candidate(self.version, spend(1)), False]])
        assert_equal(int(node.getbestblockhash(), 16), tip)
        yield TestInstance([[candidate(old), False]])
        assert_equal(int(node.getbestblockhash(), 16), tip)
        yield accept(self.version, tx=spend(1, malformed=False))
        assert_equal(node.getblockcount(), self.activation)
