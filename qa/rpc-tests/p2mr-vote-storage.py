#!/usr/bin/env python3
"""Legacy P2MR vote storage and the upward activation boundary (DIP §2.1, §7).

One signaling node with manual pruning, fed by a P2P test peer and hand-built blocks.

1. Headers first. The node learns the headers of 20 voting blocks before their
   bodies. Only connected full blocks count. Votes recorded on header-first
   index entries lock in once the bodies arrive.
2. Upward boundary. With nonstandard mempool settings, pre-activation spends
   of an unconfirmed v1 output and of an unconfirmed P2SH output are evicted when
   the next block becomes the first covered height. An ordinary child stays.
   The v1 spend cannot re-enter or be mined. The P2SH spend can re-enter.
3. Pruning. After the voting blocks are pruned from disk, the deployment state
   and H are unchanged, including after a restart.
"""
import time

from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import (CBlockHeader, CTransaction, CTxIn, CTxOut, COutPoint, COIN,
                                     NodeConn, NodeConnCB, NetworkThread, msg_block, msg_headers,
                                     msg_ping, msg_pong, mininode_lock)
from test_framework.p2mr_legacy import output
from test_framework.script import CScript, OP_0, OP_TRUE, OP_RETURN, OP_HASH160, OP_EQUAL, hash160
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, assert_raises_jsonrpc, p2p_port, start_node, stop_node)

VOTE = bytes.fromhex("6a09446f67654d522f7631")
ARGS = ["-legacyp2mrdeployment=40:80", "-prune=1", "-promiscuousmempoolflags=1"]
MIN_BLOCKS_TO_KEEP = 1440


class Peer(NodeConnCB):
    def __init__(self):
        super().__init__()
        self.ping = 1
        self.last_pong = msg_pong()

    def add_connection(self, conn):
        self.connection = conn

    def on_pong(self, conn, message):
        self.last_pong = message

    def wait_for_verack(self):
        while True:
            with mininode_lock:
                if self.verack_received:
                    return
            time.sleep(0.05)

    def sync(self, timeout=60):
        self.connection.send_message(msg_ping(nonce=self.ping))
        deadline = time.time() + timeout
        while time.time() < deadline:
            with mininode_lock:
                if self.last_pong.nonce == self.ping:
                    self.ping += 1
                    return
            time.sleep(0.05)
        raise AssertionError("no pong")


class P2MRVoteStorage(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = [start_node(0, self.options.tmpdir, ARGS)]
        self.is_network_split = False

    def deployment(self):
        return self.nodes[0].getblockchaininfo()["legacyp2mrdeployment"]

    def make(self, prev_hash, height, prev_time, txs=(), extra=()):
        cb = create_coinbase(height)
        cb.vout += list(extra)
        cb.rehash()
        block = create_block(int(prev_hash, 16), cb, prev_time + 1)
        for tx in txs:
            tx.rehash()
            block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return block

    def next_block(self, txs=(), extra=()):
        n = self.nodes[0]
        tip = n.getblockheader(n.getbestblockhash())
        return self.make(tip["hash"], tip["height"] + 1, tip["time"], txs, extra)

    def submit(self, block):
        assert_equal(self.nodes[0].submitblock(block.serialize().hex()), None)
        assert_equal(self.nodes[0].getbestblockhash(), block.hash)

    @staticmethod
    def tx(prev, n, script_sig, outputs):
        t = CTransaction()
        t.vin = [CTxIn(COutPoint(prev.sha256, n), script_sig, 0xffffffff)]
        t.vout = [CTxOut(v * COIN, s) for v, s in outputs]
        t.rehash()
        return t

    def headers_first(self):
        n = self.nodes[0]
        peer = Peer()
        peer.add_connection(NodeConn("127.0.0.1", p2p_port(0), n, peer))
        NetworkThread().start()
        peer.wait_for_verack()

        tip = n.getblockheader(n.getbestblockhash())
        assert_equal(tip["height"], 39)
        blocks, prev, t = [], tip["hash"], tip["time"]
        for height in range(40, 60):
            block = self.make(prev, height, t, extra=[CTxOut(0, VOTE)])
            blocks.append(block)
            prev, t = block.hash, block.nTime
        headers = msg_headers()
        headers.headers = [CBlockHeader(b) for b in blocks]
        peer.connection.send_message(headers)
        peer.sync()
        assert_equal(n.getblockcount(), 39)
        assert {"height": 59, "hash": blocks[-1].hash, "branchlen": 20, "status": "headers-only"} in n.getchaintips()
        state = self.deployment()
        assert_equal((state["status"], state["candidateheight"], state["votes"]), ("started", 40, 0))

        # Bodies 40-53 arrive. The 14 connected votes count, the six header-only ones do not.
        for block in blocks[:14]:
            peer.connection.send_message(msg_block(block))
        peer.sync()
        assert_equal(n.getblockcount(), 53)
        state = self.deployment()
        assert_equal((state["status"], state["candidateheight"], state["votes"]), ("started", 54, 14))
        for block in blocks[14:]:
            peer.connection.send_message(msg_block(block))
        peer.sync()
        assert_equal(n.getbestblockhash(), blocks[-1].hash)
        state = self.deployment()
        assert_equal((state["status"], state["votes"], state["activationheight"]), ("locked_in", 20, 70))
        print("Header-first votes counted only after their blocks connected; lock-in at 60 for H=70")
        return blocks

    def upward_boundary(self, funding):
        n = self.nodes[0]
        n.generate(68 - n.getblockcount())
        assert_equal(self.deployment()["status"], "locked_in")
        assert_equal(n.getblockchaininfo()["nextblockrules"]["legacy_p2mr"], False)
        redeem = bytes(CScript([OP_TRUE]))
        parent = self.tx(funding, 0, b"", [
            (10, output(bytes([9]) * 32)),
            (10, bytes(CScript([OP_HASH160, hash160(redeem), OP_EQUAL]))),
            (10, bytes(CScript([OP_TRUE]))),
            (funding.vout[0].nValue // COIN - 31, bytes(CScript([OP_TRUE]))),
        ])
        legacy_v1 = self.tx(parent, 0, bytes(CScript([OP_0] * 19)), [(9, bytes(CScript([OP_TRUE])))])
        p2sh = self.tx(parent, 1, bytes(CScript([redeem])), [(9, bytes(CScript([OP_TRUE])))])
        ordinary = self.tx(parent, 2, b"", [(9, bytes(CScript([OP_TRUE])))])
        for t in (parent, legacy_v1, p2sh, ordinary):
            n.sendrawtransaction(t.serialize().hex(), True)
        assert_equal(set(n.getrawmempool()), {parent.hash, legacy_v1.hash, p2sh.hash, ordinary.hash})

        # An empty block at 69 makes 70 the first covered candidate.
        self.submit(self.next_block())
        assert_equal(n.getblockchaininfo()["nextblockrules"]["legacy_p2mr"], True)
        assert_equal(set(n.getrawmempool()), {parent.hash, ordinary.hash})
        assert_raises_jsonrpc(-26, "P2MR", n.sendrawtransaction, legacy_v1.serialize().hex(), True)
        n.sendrawtransaction(p2sh.serialize().hex(), True)
        block70 = n.generate(1)[0]
        assert_equal(set(n.getblock(block70)["tx"][1:]), {parent.hash, p2sh.hash, ordinary.hash})
        out = n.gettxout(parent.hash, 0)
        assert_equal((out["p2mrenforced"], out["creationheight"]), (True, 70))
        assert n.submitblock(self.next_block([legacy_v1]).serialize().hex()) is not None
        assert_equal(n.getbestblockhash(), block70)
        print("Crossing into H evicted the v1 and P2SH spends, kept the ordinary child and covered the parent at 70")

    def prune(self, votes):
        n = self.nodes[0]
        # About 140 blocks near 1,000,000 bytes close blk00000.dat (128 MiB).
        filler = [CTxOut(0, bytes(CScript([OP_RETURN, bytes(9990)]))) for _ in range(98)]
        for _ in range(140):
            self.submit(self.next_block(extra=filler))
        assert n.getblock(n.getbestblockhash())["size"] > 980000
        last_large = n.getblockcount()
        n.generate(MIN_BLOCKS_TO_KEEP + 20)
        pruned = n.pruneblockchain(last_large)
        info = n.getblockchaininfo()
        assert info["pruned"] and info["pruneheight"] > 59 and pruned > 59, (pruned, info.get("pruneheight"))
        for block in (votes[0], votes[-1]):
            assert_raises_jsonrpc(-1, "pruned", n.getblock, block.hash)
        expected = ("active", 20, 70, 40)
        for restart in (False, True):
            if restart:
                stop_node(n, 0)
                n = self.nodes[0] = start_node(0, self.options.tmpdir, ARGS)
                assert n.getblockchaininfo()["pruneheight"] > 59
            state = self.deployment()
            assert_equal((state["status"], state["votes"], state["activationheight"], state["windowstart"]), expected)
            assert_equal(n.getblockchaininfo()["nextblockrules"]["legacy_p2mr"], True)
        print("Pruned to height %d. Votes, H and status survived pruning and restart" % pruned)

    def run_test(self):
        n = self.nodes[0]
        n.generate(1)
        funding = self.next_block()  # anyone-can-spend coinbase at height 2
        self.submit(funding)
        n.generate(39 - n.getblockcount())
        votes = self.headers_first()
        self.upward_boundary(funding.vtx[0])
        self.prune(votes)


if __name__ == "__main__":
    P2MRVoteStorage().main()
