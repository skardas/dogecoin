#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end regtest P2P, budget, and activation edge test for SegWit Witness P2MR:
   - Fixed-height activation (-segwitp2mrheight=25)
   - SegWit v0 (OP_0) consensus spend rejection under -acceptnonstdtxn=1
   - Tx P2MR cost limit (40,000) & Block P2MR cost limit (400,000)
   - > 1 MB serialized SegWit block (> 1 MB base size cap bypass via 4 MB weight) mined & relayed across 2 peers
   - Deployment expiry 'failed' state when threshold not met
"""

import hashlib
import struct

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    connect_nodes_bi,
    hex_str_to_bytes,
    bytes_to_hex_str,
    start_node,
    sync_blocks,
)


def tagged_hash(tag, data):
    th = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(th + th + data).digest()


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def vbytes(b):
    return compact_size(len(b)) + b


def key_commitment(suite, pk):
    return tagged_hash("DogePQ/SegWitKey/v1", bytes([suite]) + vbytes(pk))


def leaf_hash(body, leaf_ver=0xD2):
    return tagged_hash("TapLeaf", bytes([leaf_ver]) + vbytes(body))


def serialize_segwit_tx(ver, ins, outs, locktime, witnesses):
    buf = bytearray()
    buf += struct.pack("<I", ver)
    buf += b"\x00\x01"
    buf += compact_size(len(ins))
    for prev_txid, prev_idx, seq in ins:
        buf += prev_txid + struct.pack("<I", prev_idx) + b"\x00" + struct.pack("<I", seq)
    buf += compact_size(len(outs))
    for val, spk in outs:
        buf += struct.pack("<Q", val) + vbytes(spk)
    for wit in witnesses:
        buf += compact_size(len(wit))
        for item in wit:
            buf += vbytes(item)
    buf += struct.pack("<I", locktime)
    return bytes_to_hex_str(bytes(buf))


def build_legacy_multi_out_tx(node, utxo, outputs_val_spk_hex):
    """Build & sign a legacy P2PKH->custom-scriptPubKey tx with multiple outputs using signrawtransaction."""
    dummy_outs = {node.getnewaddress(): 1.0}
    raw_leg = node.createrawtransaction([{"txid": utxo["txid"], "vout": utxo["vout"]}], dummy_outs)
    b = hex_str_to_bytes(raw_leg)
    ver = b[:4]
    # 1 input starting at byte 5: prev_txid(32) + vout(4) + scriptSig_len(1=0) + seq(4) = 41 bytes
    in_section = b[4:4 + 1 + 41]
    lt = b[-4:]
    new_raw = bytearray(ver + in_section + compact_size(len(outputs_val_spk_hex)))
    for val, spk_hex in outputs_val_spk_hex:
        new_raw += struct.pack("<Q", val) + vbytes(hex_str_to_bytes(spk_hex))
    new_raw += lt
    sf = node.signrawtransaction(bytes_to_hex_str(bytes(new_raw)))
    assert_equal(sf["complete"], True)
    return sf["hex"]


def make_reserved_leaf(k, n, seed_base=0):
    pairs = []
    for j in range(n):
        pk = bytes([(seed_base + j) & 0xFF, ((seed_base + j) >> 8) & 0xFF or 1])
        pairs.append((key_commitment(0x80, pk), pk))
    pairs.sort(key=lambda x: x[0])
    body = bytes([0x00, 0x01, 0x80, k, n]) + b"".join(c for c, _ in pairs)
    lh = leaf_hash(body)
    return body, lh, pairs


def make_reserved_witness(body, pairs, k, sig_len=4):
    wit = [b""]
    sig = b"\xab" * sig_len
    for idx in range(k):
        pk = pairs[idx][1]
        wit.append(bytes([idx]) + vbytes(pk) + vbytes(sig))
    wit.append(body)
    wit.append(bytes([0xD3]))
    return wit


class SegWitP2MRP2PLimitsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = [
            start_node(0, self.options.tmpdir, ["-segwitp2mrheight=25", "-acceptnonstdtxn=1"]),
            start_node(1, self.options.tmpdir, ["-segwitp2mrheight=25", "-acceptnonstdtxn=1"]),
            start_node(2, self.options.tmpdir, ["-segwitp2mrdeployment=20:40", "-signalsegwitp2mr=0"]),
        ]
        connect_nodes_bi(self.nodes, 0, 1)

    def run_test(self):
        n0, n1, n2 = self.nodes

        # 1. Verify fixed-height activation & expiry 'failed' state on isolated node 2
        n2.generate(40)
        assert_equal(n2.getblockchaininfo()["segwitp2mr"]["status"], "failed")

        n0.generate(23)
        sync_blocks([n0, n1])
        assert_equal(n0.getblockchaininfo()["segwitp2mr"]["status"], "defined")
        n0.generate(1)  # height 24 -> next = 25 (active)
        sync_blocks([n0, n1])
        assert_equal(n0.getblockchaininfo()["segwitp2mr"]["status"], "active")
        assert_equal(n1.getblockchaininfo()["segwitp2mr"]["status"], "active")

        n0.generate(60)  # mature coins
        sync_blocks([n0, n1])

        dest_spk = node_spk = n0.validateaddress(n0.getnewaddress())["scriptPubKey"]

        # 2. SegWit v0 consensus spend MUST FAIL even when -acceptnonstdtxn=1 allowed funding OP_0
        u_v0 = n0.listunspent()[0]
        u_v0_total = int(u_v0["amount"] * 100000000)
        v0_spk = "0014" + "22" * 20
        v0_val = 200000000
        v0_fund_hex = build_legacy_multi_out_tx(
            n0, u_v0, [(v0_val, v0_spk), (u_v0_total - v0_val - 1000000, dest_spk)]
        )
        v0_fund_txid = n0.sendrawtransaction(v0_fund_hex)
        n0.generate(1)
        sync_blocks([n0, n1])

        v0_spend_raw = serialize_segwit_tx(
            2,
            [(hex_str_to_bytes(v0_fund_txid)[::-1], 0, 0xFFFFFFFD)],
            [(v0_val - 1000000, hex_str_to_bytes(dest_spk))],
            0,
            [[b"\x30" * 71, b"\x02" * 33]],
        )
        try:
            n0.sendrawtransaction(v0_spend_raw)
            raise AssertionError("SegWit v0 spend unexpectedly accepted at consensus")
        except JSONRPCException as e:
            assert "SegWit v0" in str(e) or "disabled" in str(e) or "mandatory" in str(e)

        # 3. Tx cost budget (MAX_SEGWIT_P2MR_TX_COST = 40,000) & Block cost budget (400,000)
        body16, lh16, pairs16 = make_reserved_leaf(16, 16, seed_base=1)
        spk16 = "5220" + bytes_to_hex_str(lh16)
        wit16 = make_reserved_witness(body16, pairs16, 16, sig_len=4)

        # Fund 30 UTXOs of spk16 (each worth 2.0 DOGE) from 1 mature coinbase
        utxos = n0.listunspent()
        u_budget = utxos[0]
        total_sat = int(u_budget["amount"] * 100000000)
        per_out = 200000000
        outs_spec = [(per_out, spk16) for _ in range(30)]
        outs_spec.append((total_sat - 30 * per_out - 2000000, dest_spk))
        fund_budget_txid = n0.sendrawtransaction(build_legacy_multi_out_tx(n0, u_budget, outs_spec))
        n0.generate(1)
        sync_blocks([n0, n1])

        fb_bytes = hex_str_to_bytes(fund_budget_txid)[::-1]
        # 3 inputs * 16,000 = 48,000 > 40,000 -> MUST FAIL
        raw_over_tx = serialize_segwit_tx(
            2,
            [(fb_bytes, 0, 0xFFFFFFFD), (fb_bytes, 1, 0xFFFFFFFD), (fb_bytes, 2, 0xFFFFFFFD)],
            [(3 * per_out - 1000000, hex_str_to_bytes(dest_spk))],
            0,
            [wit16, wit16, wit16],
        )
        try:
            n0.sendrawtransaction(raw_over_tx)
            raise AssertionError("Over-budget tx (>40,000) unexpectedly accepted")
        except JSONRPCException as e:
            assert "cost" in str(e).lower()

        # Submit 14 valid 2-input txs (each 32,000 cost; 14 * 32,000 = 448,000 > 400,000 block limit)
        # First 12 fit (384,000 <= 400,000); 13th would be 416,000 > 400,000.
        budget_txids = []
        for idx in range(14):
            i0 = idx * 2
            i1 = idx * 2 + 1
            raw_tx = serialize_segwit_tx(
                2,
                [(fb_bytes, i0, 0xFFFFFFFD), (fb_bytes, i1, 0xFFFFFFFD)],
                [(2 * per_out - 1000000, hex_str_to_bytes(dest_spk))],
                0,
                [wit16, wit16],
            )
            budget_txids.append(n0.sendrawtransaction(raw_tx))

        blk_cost_1 = n0.generate(1)[0]
        sync_blocks([n0, n1])
        blk1_txs = n0.getblock(blk_cost_1, True)["tx"]
        included_1 = sum(1 for tid in budget_txids if tid in blk1_txs)
        assert_equal(included_1, 12)
        assert_equal(len(n0.getrawmempool()), 2)
        blk_cost_2 = n0.generate(1)[0]
        sync_blocks([n0, n1])
        blk2_txs = n0.getblock(blk_cost_2, True)["tx"]
        included_2 = sum(1 for tid in budget_txids if tid in blk2_txs)
        assert_equal(included_2, 2)
        assert_equal(len(n0.getrawmempool()), 0)

        # 4. > 1 MB Serialized SegWit block (4 MB block weight model) & P2P relay across 2 peers
        body1, lh1, pairs1 = make_reserved_leaf(1, 1, seed_base=99)
        spk1 = "5220" + bytes_to_hex_str(lh1)
        # 7,800-byte sig -> witness item ~7,807 bytes (<= 8,192), cost 1,000/input
        wit_big = make_reserved_witness(body1, pairs1, 1, sig_len=7800)

        # Fund 160 outputs (16 txs * 10 inputs * ~78 KB witness = ~1.26 MB serialized block!)
        # 160 * 1,000 = 160,000 <= 400,000 block cost; base size ~9 KB << 1 MB; weight ~1.29 MB <= 3 MB
        u_big = [u for u in n0.listunspent() if u["amount"] >= 400][0]
        big_total = int(u_big["amount"] * 100000000)
        big_per_out = 100000000
        big_outs = [(big_per_out, spk1) for _ in range(160)]
        big_outs.append((big_total - 160 * big_per_out - 5000000, dest_spk))
        big_fund_txid = n0.sendrawtransaction(build_legacy_multi_out_tx(n0, u_big, big_outs))
        n0.generate(1)
        sync_blocks([n0, n1])

        bf_bytes = hex_str_to_bytes(big_fund_txid)[::-1]
        big_txids = []
        for t in range(16):
            ins = [(bf_bytes, t * 10 + j, 0xFFFFFFFD) for j in range(10)]
            wits = [wit_big for _ in range(10)]
            raw_big = serialize_segwit_tx(
                2,
                ins,
                [(10 * big_per_out - 25000000, hex_str_to_bytes(dest_spk))],
                0,
                wits,
            )
            big_txids.append(n0.sendrawtransaction(raw_big))

        big_block_hash = n0.generate(1)[0]
        raw_blk_hex = n0.getblock(big_block_hash, False)
        blk_bytes = len(raw_blk_hex) // 2
        blk_info = n0.getblock(big_block_hash, True)
        assert blk_bytes > 1050000, f"Expected > 1 MB SegWit block, got {blk_bytes} bytes"
        assert all(tid in blk_info["tx"] for tid in big_txids)

        sync_blocks([n0, n1])
        assert_equal(n1.getbestblockhash(), big_block_hash)
        assert_equal(len(n1.getblock(big_block_hash, False)), len(raw_blk_hex))

        print(f"ALL SEGWIT P2MR P2P/LIMITS CHECKS PASSED (max_block_bytes={blk_bytes})")


if __name__ == "__main__":
    SegWitP2MRP2PLimitsTest().main()
