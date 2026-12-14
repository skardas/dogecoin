#!/usr/bin/env python3
"""Exercise the fixed-height PQ work limits with valid regtest signatures."""
import os
import struct

from test_framework.blocktools import create_block, create_coinbase, add_witness_commitment
from test_framework.mininode import CTransaction, CTxIn, CTxInWitness, CTxOut, COutPoint, COIN, FromHex
from test_framework.p2mr import K1Key, Leaf, p2mr_script, witness_for, T, V, compact_size
from test_framework.test_framework import BitcoinTestFramework
from test_framework.p2mr_legacy import envelope, output
from test_framework.util import (assert_equal, assert_raises_jsonrpc, start_node, connect_nodes, sync_blocks)


class BudgetTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.legacy = os.getenv("P2MR_LEGACY_BUDGET") == "1"
        # A 4,000-input legacy block exceeds default mining policy (750 kB).
        # Leave room for the extra input so the PQ counter is the binding limit.
        args = (["-legacyp2mrheight=80", "-acceptnonstdtxn=0", "-blockmaxsize=990000", "-blockprioritysize=0"]
                if self.legacy else ["-segwitheight=70", "-p2mrheight=80"])
        peer_args = args + (["-maxsigcachesize=0"] if self.legacy else [])
        self.nodes = [start_node(0, self.options.tmpdir, args),
                      start_node(1, self.options.tmpdir, peer_args, binary=os.getenv("DOGECOIND_ALT", os.environ["DOGECOIND"]))]
        connect_nodes(self.nodes[1], 0)
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(79)
        sync_blocks(self.nodes)
        leaf = Leaf([K1Key()])
        if self.legacy:
            leaf.hash = T("DogePQ/LegacyLeaf/v2", leaf.hash)
        script = output(leaf.hash) if self.legacy else p2mr_script(leaf.hash)
        genesis = bytes.fromhex(node.getblockhash(0))[::-1]
        dest = bytes.fromhex(node.validateaddress(node.getnewaddress())["scriptPubKey"])
        batches = []
        parents = []
        for count in [400] * 10 + [1]:
            utxo = next(u for u in node.listunspent() if u["spendable"] and u["amount"] > 500)
            fund = CTransaction()
            fund.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), b"", 0xffffffff)]
            fund.vout = [CTxOut(COIN, script) for _ in range(count)]
            fund.vout.append(CTxOut(int(utxo["amount"] * COIN) - (count + 1) * COIN, dest))
            parents.append(node.signrawtransaction(fund.serialize().hex())["hex"])
            txid = node.sendrawtransaction(parents[-1])
            batches.append([(int(txid, 16), i) for i in range(count)])

        def signed(coins):
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(h, i), b"", 0xffffffff) for h, i in coins]
            # The 77 kB legacy spends must also clear the miner fee floor.
            # Give the one-input overflow transaction a lower fee rate.
            fee = COIN // 2
            if self.legacy:
                fee = COIN if len(coins) >= 400 else COIN // 400
            tx.vout = [CTxOut(len(coins) * COIN - fee, dest)]
            base = genesis + struct.pack("<I", tx.nVersion) + compact_size(len(coins))
            base += b"".join(i.prevout.serialize() + struct.pack("<Q", COIN) + V(script)
                             + struct.pack("<I", i.nSequence) for i in tx.vin)
            base += b"\x01" + tx.vout[0].serialize() + struct.pack("<I", tx.nLockTime)
            for index in range(len(coins)):
                d = T("DogePQ/Spend/v1", base + struct.pack("<I", index) + leaf.hash * 2 + b"\x01")
                if self.legacy:
                    stack = witness_for(leaf, [], T("DogePQ/LegacySpend/v2", d))
                    payload = bytes([0]) + stack[-1] + stack[-2] + b"".join(stack[:-2])
                    tx.vin[index].scriptSig = envelope(payload)
                    continue
                witness = CTxInWitness()
                witness.scriptWitness.stack = witness_for(leaf, [], d)
                tx.wit.vtxinwit.append(witness)
            tx.rehash()
            return tx

        # Cross the activation boundary with a still-unconfirmed P2MR parent.
        # Evict funding and descendants when the candidate height falls below H.
        boundary = node.getbestblockhash()
        child = node.sendrawtransaction(signed(batches[-1]).serialize_with_witness().hex())
        assert_equal(child in node.getrawmempool(), True)
        node.invalidateblock(boundary)
        assert_equal(child in node.getrawmempool(), False)
        assert_equal(node.getrawmempool(), [])
        node.reconsiderblock(boundary)
        assert_equal(node.getbestblockhash(), boundary)
        for raw in parents:
            node.sendrawtransaction(raw)
        assert_equal(len(node.getrawmempool()), 11)
        node.generate(1)
        sync_blocks(self.nodes)

        over = signed(batches[0] + batches[-1])
        assert_raises_jsonrpc(-26, "bad-txns-p2mr-cost", node.sendrawtransaction,
                              over.serialize_with_witness().hex())
        txs = [signed(batch) for batch in batches]
        for tx in txs:
            node.sendrawtransaction(tx.serialize_with_witness().hex())
        # A real legacy payment must fit alongside the full PQ allowance.
        legacy_id = node.sendtoaddress(node.getnewaddress(), 5)
        legacy = FromHex(CTransaction(), node.getrawtransaction(legacy_id))
        template = node.getblocktemplate({"rules": [] if self.legacy else ["segwit", "p2mr"]})
        assert_equal(template["p2mrtxcostlimit"], 20000)
        assert_equal(template["p2mrcostlimit"], 200000)
        assert_equal("legacy_p2mr" in template["rules"], self.legacy)
        costs = [t["p2mrcost"] for t in template["transactions"] if t["txid"] != legacy_id]
        assert_equal([t["p2mrcost"] for t in template["transactions"] if t["txid"] == legacy_id], [0])
        assert_equal(sum(costs) <= 200000, True)
        assert_equal(len(costs), 10)
        if self.legacy:
            assert_equal(costs, [20000] * 10)

        def proposal(items):
            block = create_block(int(node.getbestblockhash(), 16), create_coinbase(template["height"]),
                                 template["curtime"])
            block.nBits = int(template["bits"], 16)
            block.vtx.append(legacy)
            block.vtx.extend(items)
            if self.legacy:
                block.hashMerkleRoot = block.calc_merkle_root()
                block.rehash()
                assert len(block.serialize()) < 990000
            else:
                add_witness_commitment(block)
            return node.getblocktemplate({"mode": "proposal", "data": block.serialize(True).hex()})

        assert_equal(proposal([over]), "bad-txns-p2mr-cost")
        assert_equal(proposal(txs[:-1]), None)
        assert_equal(proposal(txs), "bad-blk-p2mr-cost")
        if self.legacy:
            # Repeat the boundary checks after validating the same signatures.
            assert_equal(proposal(txs[:-1]), None)
            assert_equal(proposal(txs), "bad-blk-p2mr-cost")
        node.generate(1)
        assert_equal(len(node.getrawmempool()), 1)
        if self.legacy:
            assert_equal(node.getrawmempool(), [txs[-1].hash])
        node.generate(1)
        sync_blocks(self.nodes)
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getbestblockhash(), self.nodes[1].getbestblockhash())
        print("Accepted 20000/200000, rejected 20050/200050, mined overflow in next block")


if __name__ == "__main__":
    BudgetTest().main()
