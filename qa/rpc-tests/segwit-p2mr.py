#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end regtest RPC test for SegWit Witness P2MR v1:
   - nVersion bit 9 signaling & AuxPoW mining with witness commitment
   - Bech32m rdoge1z... address RPC
   - Funding & spending M (BIP 340 Schnorr / MuSig2), 2-of-3 multisig,
     hybrid AND, Merkle OR, CLTV/CSV timelocks
   - SegWit v0 fail-closed & premature witness rejection
"""

import hashlib
import os
import struct
import sys

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    connect_nodes_bi,
    hex_str_to_bytes,
    bytes_to_hex_str,
    start_node,
    stop_node,
    sync_blocks,
    sync_mempools,
)
from test_framework.shrincs_reference import (
    shrincs_keygen,
    shrincs_sign,
)


def tagged_hash(tag, data):
    th = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(th + th + data).digest()


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def vbytes(b):
    return compact_size(len(b)) + b


def key_commitment(suite, pk):
    return tagged_hash("DogePQ/SegWitKey/v1", bytes([suite]) + vbytes(pk))


def leaf_hash(body, leaf_ver=0xD2):
    return tagged_hash("TapLeaf", bytes([leaf_ver]) + vbytes(body))


def branch_hash(a, b):
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


# Minimal BIP 340 Schnorr signer in pure Python for regtest RPC fixture
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(p, k):
    res = None
    add = p
    while k:
        if k & 1:
            res = point_add(res, add)
        add = point_add(add, add)
        k >>= 1
    return res


def schnorr_pk(sk_int):
    pt = point_mul(G, sk_int)
    return pt[0].to_bytes(32, "big")


def schnorr_sign(sk_int, msg32):
    pt = point_mul(G, sk_int)
    d = sk_int if (pt[1] % 2 == 0) else (N - sk_int)
    pk_b = pt[0].to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", d.to_bytes(32, "big") + pk_b + msg32), "big") % N
    R = point_mul(G, k0)
    k = k0 if (R[1] % 2 == 0) else (N - k0)
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pk_b + msg32), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def decode_tx_inputs_outputs(raw_hex):
    b = hex_str_to_bytes(raw_hex)
    pos = 0
    ver = struct.unpack_from("<I", b, pos)[0]; pos += 4
    def read_cs():
        nonlocal pos
        v = b[pos]; pos += 1
        if v < 253: return v
        if v == 253: r = struct.unpack_from("<H", b, pos)[0]; pos += 2; return r
        raise ValueError("unexpected cs")
    nin = read_cs()
    ins = []
    for _ in range(nin):
        prev_txid = b[pos:pos + 32]; pos += 32
        prev_idx = struct.unpack_from("<I", b, pos)[0]; pos += 4
        slen = read_cs(); pos += slen
        seq = struct.unpack_from("<I", b, pos)[0]; pos += 4
        ins.append((prev_txid, prev_idx, seq))
    nout = read_cs()
    outs = []
    for _ in range(nout):
        val = struct.unpack_from("<Q", b, pos)[0]; pos += 8
        slen = read_cs()
        spk = b[pos:pos + slen]; pos += slen
        outs.append((val, spk))
    locktime = struct.unpack_from("<I", b, pos)[0]
    return ver, ins, outs, locktime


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


def compute_spend_digest(genesis_wire, ver, ins, spent_outs, outs, locktime, n_in, lh, root, ht=0x00):
    sha_prev = hashlib.sha256(b"".join(txid + struct.pack("<I", idx) for txid, idx, _ in ins)).digest()
    sha_amt = hashlib.sha256(b"".join(struct.pack("<Q", v) for v, _ in spent_outs)).digest()
    sha_spk = hashlib.sha256(b"".join(vbytes(s) for _, s in spent_outs)).digest()
    sha_seq = hashlib.sha256(b"".join(struct.pack("<I", seq) for _, _, seq in ins)).digest()
    sha_out = hashlib.sha256(b"".join(struct.pack("<Q", v) + vbytes(s) for v, s in outs)).digest()
    sig_msg = (
        b"\x00" + genesis_wire + bytes([ht]) +
        struct.pack("<II", ver, locktime) +
        sha_prev + sha_amt + sha_spk + sha_seq + sha_out +
        bytes([0x02]) + struct.pack("<I", n_in) +
        lh + b"\x00\xff\xff\xff\xff"
    )
    return tagged_hash("DogePQ/SegWitSpend/v1", sig_msg + root)


class SegWitP2MRTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        args = [
            "-segwitp2mrdeployment=40:80",
            "-signalsegwitp2mr=1",
            "-acceptnonstdtxn=0",
        ]
        self.nodes = [
            start_node(0, self.options.tmpdir, list(args)),
            start_node(1, self.options.tmpdir, list(args)),
        ]
        connect_nodes_bi(self.nodes, 0, 1)

    def run_test(self):
        node = self.nodes[0]
        peer = self.nodes[1]
        genesis_wire = hex_str_to_bytes(node.getblockhash(0))[::-1]

        # 1. Verify bit 9 activation via AuxPoW blocks: defined -> started -> locked_in -> active
        node.generate(20) # heights 1..20 (legacy before auxpow effective height)
        node.generate(18)  # heights 21..38
        info = node.getblockchaininfo()["segwitp2mr"]
        assert_equal(info["status"], "defined")

        node.generate(1)  # height 39 -> next=40 (started)
        assert_equal(node.getblockchaininfo()["segwitp2mr"]["status"], "started")

        # 1b. Premature witness tx MUST be rejected before activation height 70
        sync_blocks(self.nodes)
        mature_pre = node.listunspent()
        if not mature_pre:
            node.generate(10)
            sync_blocks(self.nodes)
        # Try sending a dummy witness tx before height 70 -> no-witness-yet
        pre_u = node.listunspent()[0] if node.listunspent() else None
        if pre_u:
            try:
                raw_pre = serialize_segwit_tx(
                    2,
                    [(hex_str_to_bytes(pre_u["txid"])[::-1], pre_u["vout"], 0xFFFFFFFD)],
                    [(int(pre_u["amount"] * 100000000) - 1000000, hex_str_to_bytes(node.validateaddress(node.getnewaddress())["scriptPubKey"]))],
                    0,
                    [[b"\x01"]],
                )
                node.sendrawtransaction(raw_pre)
                raise AssertionError("Premature witness tx unexpectedly accepted")
            except JSONRPCException:
                pass

        # Mine 20 signaling AuxPoW blocks [40..59]
        while node.getblockcount() < 59:
            node.generate(1)
        info = node.getblockchaininfo()["segwitp2mr"]
        assert_equal(info["status"], "locked_in")
        assert_equal(info["votes"], 20)
        assert_equal(info["activationheight"], 70)

        # Mine 10 delay blocks [60..69]
        node.generate(10)  # height 69 -> next=70 (active)
        sync_blocks(self.nodes)
        assert_equal(node.getblockchaininfo()["segwitp2mr"]["status"], "active")
        assert_equal(peer.getblockchaininfo()["segwitp2mr"]["status"], "active")

        # Mature coinbase coins
        node.generate(40)
        sync_blocks(self.nodes)

        # 2. Test segwitp2mraddress RPC
        sk1, sk2, sk3 = 0x1111, 0x2222, 0x3333
        pk1, pk2, pk3 = schnorr_pk(sk1), schnorr_pk(sk2), schnorr_pk(sk3)
        commits = sorted([(key_commitment(0x01, pk), i, pk) for i, pk in enumerate([pk1, pk2, pk3])], key=lambda x: x[0])
        leaf_multisig = bytes([0x00, 0x01, 0x01, 0x02, 0x03]) + b"".join(c for c, _, _ in commits)
        lh_ms = leaf_hash(leaf_multisig)

        # Hybrid second leaf: Schnorr AND SHRINCS stateful
        seed = b"\x33" * 48
        sf_sk, sf_pk_48 = shrincs_keygen(seed, b"\x00\x08")
        c_sch = key_commitment(0x01, pk1)
        c_shr = key_commitment(0x04, sf_pk_48)
        leaf_hyb = bytes([0x00, 0x02, 0x01, 0x01, 0x01]) + c_sch + bytes([0x04, 0x01, 0x01]) + c_shr
        lh_hyb = leaf_hash(leaf_hyb)

        root = branch_hash(lh_ms, lh_hyb)
        enc = node.segwitp2mraddress(bytes_to_hex_str(root))
        assert_equal(enc["valid"], True)
        assert_equal(enc["hrp"], "rdoge")
        assert_equal(enc["witness_version"], 2)
        dec = node.segwitp2mraddress(enc["address"])
        assert_equal(dec["valid"], True)
        assert_equal(dec["root"], bytes_to_hex_str(root))

        # 3. Reject SegWit v0 output and zero-root OP_2 output via standardness
        utxos = node.listunspent()
        u0 = utxos[0]
        v0_spk = "0014" + "11" * 20
        zero_root_spk = "5220" + "00" * 32
        v2_spk = enc["scriptPubKey"]

        def build_signed_fund(utxo, out_spk_hex):
            raw_leg = node.createrawtransaction(
                [{"txid": utxo["txid"], "vout": utxo["vout"]}],
                {node.getnewaddress(): float(utxo["amount"]) - 1.0},
            )
            ver_f, ins_f, outs_f, lt_f = decode_tx_inputs_outputs(raw_leg)
            outs_f[0] = (outs_f[0][0], hex_str_to_bytes(out_spk_hex))
            raw_u = bytes_to_hex_str(
                struct.pack("<I", ver_f) + b"\x01" + ins_f[0][0] + struct.pack("<I", ins_f[0][1]) + b"\x00" +
                struct.pack("<I", ins_f[0][2]) + b"\x01" + struct.pack("<Q", outs_f[0][0]) + vbytes(outs_f[0][1]) +
                struct.pack("<I", lt_f)
            )
            sf = node.signrawtransaction(raw_u)
            assert_equal(sf["complete"], True)
            return sf["hex"], outs_f[0][0]

        v0_fund_hex, _ = build_signed_fund(u0, v0_spk)
        try:
            node.sendrawtransaction(v0_fund_hex)
            raise AssertionError("SegWit v0 output unexpectedly accepted")
        except JSONRPCException:
            pass

        zr_fund_hex, _ = build_signed_fund(u0, zero_root_spk)
        try:
            node.sendrawtransaction(zr_fund_hex)
            raise AssertionError("Zero-root OP_2 output unexpectedly accepted")
        except JSONRPCException:
            pass

        # Fund valid v2 P2MR output
        v2_fund_hex, v2_val = build_signed_fund(u0, v2_spk)
        fund_txid = node.sendrawtransaction(v2_fund_hex)
        node.generate(1)

        # 4. Spend through leaf_multisig (2-of-3 Schnorr) with witness commitment in AuxPoW block!
        spent_outs = [(v2_val, hex_str_to_bytes(v2_spk))]
        dest_spk = hex_str_to_bytes(node.validateaddress(node.getnewaddress())["scriptPubKey"])
        spend_outs = [(v2_val - 1000000, dest_spk)]
        spend_ins = [(hex_str_to_bytes(fund_txid)[::-1], 0, 0xFFFFFFFD)]
        d_spend = compute_spend_digest(genesis_wire, 2, spend_ins, spent_outs, spend_outs, 0, 0, lh_ms, root)

        wit_items = [b""]
        for idx_c, (c_bytes, orig_i, pk_bytes) in enumerate(commits[:2]):
            sk_use = [sk1, sk2, sk3][orig_i]
            m_sign = tagged_hash("DogePQ/SegWitSign/v1", bytes([0x01, 0x00]) + c_bytes + d_spend)
            sig = schnorr_sign(sk_use, m_sign)
            wit_items.append(bytes([idx_c]) + pk_bytes + sig)
        wit_items.append(leaf_multisig)
        wit_items.append(bytes([0xD3]) + lh_hyb)

        raw_spend = serialize_segwit_tx(2, spend_ins, spend_outs, 0, [wit_items])
        spend_txid = node.sendrawtransaction(raw_spend)
        sync_mempools(self.nodes)
        assert spend_txid in peer.getrawmempool()

        # Mine AuxPoW block via peer (node 1) to verify P2P witness relay + mining + witness commitment!
        aux = node.createauxblock(node.getnewaddress())
        assert "segwitp2mr" in aux
        assert_equal(aux["segwitp2mr"]["status"], "active")
        bhash = peer.generate(1)[0]
        sync_blocks(self.nodes)
        blk = node.getblock(bhash, True)
        assert spend_txid in blk["tx"]
        cb_tx = node.getrawtransaction(blk["tx"][0], True)
        assert any(o["scriptPubKey"]["hex"].startswith("6a24aa21a9ed") for o in cb_tx["vout"])

        # 5. Also verify hybrid leaf (Schnorr AND SHRINCS stateful) spend on a fresh P2MR output!
        u1 = node.listunspent()[0]
        raw_l2 = node.createrawtransaction([{"txid": u1["txid"], "vout": u1["vout"]}], {node.getnewaddress(): float(u1["amount"]) - 1.0})
        ver2, ins2, outs2, lt2 = decode_tx_inputs_outputs(raw_l2)
        outs2[0] = (outs2[0][0], hex_str_to_bytes(v2_spk))
        raw_u2 = bytes_to_hex_str(
            struct.pack("<I", ver2) + b"\x01" + ins2[0][0] + struct.pack("<I", ins2[0][1]) + b"\x00" +
            struct.pack("<I", ins2[0][2]) + b"\x01" + struct.pack("<Q", outs2[0][0]) + vbytes(outs2[0][1]) +
            struct.pack("<I", lt2)
        )
        sf2 = node.signrawtransaction(raw_u2)
        txid_f2 = node.sendrawtransaction(sf2["hex"])
        node.generate(1)

        spent_outs2 = [(outs2[0][0], hex_str_to_bytes(v2_spk))]
        spend_outs2 = [(outs2[0][0] - 1000000, dest_spk)]
        spend_ins2 = [(hex_str_to_bytes(txid_f2)[::-1], 0, 0xFFFFFFFD)]
        d_spend2 = compute_spend_digest(genesis_wire, 2, spend_ins2, spent_outs2, spend_outs2, 0, 0, lh_hyb, root)
        m_sch = tagged_hash("DogePQ/SegWitSign/v1", bytes([0x01, 0x00]) + c_sch + d_spend2)
        m_shr = tagged_hash("DogePQ/SegWitSign/v1", bytes([0x04, 0x01]) + c_shr + d_spend2)
        sig_sch = schnorr_sign(sk1, m_sch)
        sig_shr = shrincs_sign(m_shr, b"dogecoin/segwit-p2mr/v1", sf_sk, 0, None)
        wit2 = [b"", bytes([0]) + pk1 + sig_sch, bytes([0]) + sf_pk_48 + sig_shr, leaf_hyb, bytes([0xD3]) + lh_ms]
        raw_spend2 = serialize_segwit_tx(2, spend_ins2, spend_outs2, 0, [wit2])
        spend_txid2 = node.sendrawtransaction(raw_spend2)
        bhash2 = node.generate(1)[0]
        assert spend_txid2 in node.getblock(bhash2, True)["tx"]

        # 6. CLTV timelock enforcement via regtest RPC
        u2 = node.listunspent()[0]
        unlock_h = node.getblockcount() + 4
        leaf_cltv = bytes([0x01]) + struct.pack("<I", unlock_h) + bytes([0x01, 0x01, 0x01, 0x01]) + c_sch
        lh_cltv = leaf_hash(leaf_cltv)
        cltv_spk = "5220" + bytes_to_hex_str(lh_cltv)
        cltv_fund_hex, cltv_val = build_signed_fund(u2, cltv_spk)
        cltv_fund_txid = node.sendrawtransaction(cltv_fund_hex)
        node.generate(1)

        cltv_spent = [(cltv_val, hex_str_to_bytes(cltv_spk))]
        cltv_outs = [(cltv_val - 1000000, dest_spk)]
        cltv_ins = [(hex_str_to_bytes(cltv_fund_txid)[::-1], 0, 0xFFFFFFFD)]

        # Early spend with nLockTime < unlock_h must fail CLTV even though tx itself is final
        early_lt = unlock_h - 1
        d_early = compute_spend_digest(genesis_wire, 2, cltv_ins, cltv_spent, cltv_outs, early_lt, 0, lh_cltv, lh_cltv)
        sig_early = schnorr_sign(sk1, tagged_hash("DogePQ/SegWitSign/v1", bytes([0x01, 0x00]) + c_sch + d_early))
        wit_early = [b"", bytes([0]) + pk1 + sig_early, leaf_cltv, bytes([0xD3])]
        try:
            node.sendrawtransaction(serialize_segwit_tx(2, cltv_ins, cltv_outs, early_lt, [wit_early]))
            raise AssertionError("Unsatisfied CLTV spend unexpectedly accepted")
        except JSONRPCException:
            pass

        # Mature to unlock_h and spend with nLockTime = unlock_h
        node.generate(4)
        d_cltv = compute_spend_digest(genesis_wire, 2, cltv_ins, cltv_spent, cltv_outs, unlock_h, 0, lh_cltv, lh_cltv)
        sig_cltv = schnorr_sign(sk1, tagged_hash("DogePQ/SegWitSign/v1", bytes([0x01, 0x00]) + c_sch + d_cltv))
        wit_cltv = [b"", bytes([0]) + pk1 + sig_cltv, leaf_cltv, bytes([0xD3])]
        cltv_spend_txid = node.sendrawtransaction(serialize_segwit_tx(2, cltv_ins, cltv_outs, unlock_h, [wit_cltv]))
        bhash3 = node.generate(1)[0]
        assert cltv_spend_txid in node.getblock(bhash3, True)["tx"]
        sync_blocks(self.nodes)

        # 7. BIP 68/112 CSV relative timelock (csv = 3 blocks) across 2 peers
        u3 = node.listunspent()[0]
        leaf_csv = bytes([0x02]) + struct.pack("<I", 3) + bytes([0x01, 0x01, 0x01, 0x01]) + c_sch
        lh_csv = leaf_hash(leaf_csv)
        csv_spk = "5220" + bytes_to_hex_str(lh_csv)
        csv_fund_hex, csv_val = build_signed_fund(u3, csv_spk)
        csv_fund_txid = node.sendrawtransaction(csv_fund_hex)
        node.generate(1) # 1 confirmation (< 3)
        sync_blocks(self.nodes)

        csv_spent = [(csv_val, hex_str_to_bytes(csv_spk))]
        csv_outs = [(csv_val - 1000000, dest_spk)]
        csv_ins = [(hex_str_to_bytes(csv_fund_txid)[::-1], 0, 3)]
        d_csv = compute_spend_digest(genesis_wire, 2, csv_ins, csv_spent, csv_outs, 0, 0, lh_csv, lh_csv)
        sig_csv = schnorr_sign(sk1, tagged_hash("DogePQ/SegWitSign/v1", bytes([0x01, 0x00]) + c_sch + d_csv))
        wit_csv = [b"", bytes([0]) + pk1 + sig_csv, leaf_csv, bytes([0xD3])]
        csv_spend_raw = serialize_segwit_tx(2, csv_ins, csv_outs, 0, [wit_csv])
        try:
            node.sendrawtransaction(csv_spend_raw)
            raise AssertionError("Unsatisfied CSV spend unexpectedly accepted at 1 conf")
        except JSONRPCException:
            pass

        node.generate(2) # 3 confirmations (>= 3)
        sync_blocks(self.nodes)
        csv_spend_txid = node.sendrawtransaction(csv_spend_raw)
        sync_mempools(self.nodes)
        assert csv_spend_txid in peer.getrawmempool()
        bhash4 = peer.generate(1)[0]
        sync_blocks(self.nodes)
        assert csv_spend_txid in node.getblock(bhash4, True)["tx"]

        # 8. SHRINCS Stateless (indicator = 255, 5777B) P2P relay & mining
        u4 = node.listunspent()[0]
        sl_seed = b"\x66" * 48
        sl_sk, sl_pk_48 = shrincs_keygen(sl_seed, b"\x00\x08")
        c_sl = key_commitment(0x04, sl_pk_48)
        leaf_sl = bytes([0x00, 0x01, 0x04, 0x01, 0x01]) + c_sl
        lh_sl = leaf_hash(leaf_sl)
        sl_spk = "5220" + bytes_to_hex_str(lh_sl)
        sl_fund_hex, sl_val = build_signed_fund(u4, sl_spk)
        sl_fund_txid = node.sendrawtransaction(sl_fund_hex)
        node.generate(1)
        sync_blocks(self.nodes)

        sl_spent = [(sl_val, hex_str_to_bytes(sl_spk))]
        sl_outs = [(sl_val - 1000000, dest_spk)]
        sl_ins = [(hex_str_to_bytes(sl_fund_txid)[::-1], 0, 0xFFFFFFFD)]
        d_sl = compute_spend_digest(genesis_wire, 2, sl_ins, sl_spent, sl_outs, 0, 0, lh_sl, lh_sl)
        m_sl = tagged_hash("DogePQ/SegWitSign/v1", bytes([0x04, 0x00]) + c_sl + d_sl)
        sig_sl = shrincs_sign(m_sl, b"dogecoin/segwit-p2mr/v1", sl_sk, None, None)
        assert_equal(len(sig_sl), 5777)
        wit_sl = [b"", bytes([0]) + sl_pk_48 + sig_sl, leaf_sl, bytes([0xD3])]
        sl_spend_txid = node.sendrawtransaction(serialize_segwit_tx(2, sl_ins, sl_outs, 0, [wit_sl]))
        sync_mempools(self.nodes)
        assert sl_spend_txid in peer.getrawmempool()
        bhash5 = peer.generate(1)[0]
        sync_blocks(self.nodes)
        assert sl_spend_txid in node.getblock(bhash5, True)["tx"]

        # 9. Reorg test with SegWit P2MR spend across node 0 and node 1
        u5 = node.listunspent()[0]
        leaf_r = bytes([0x00, 0x01, 0x01, 0x01, 0x01]) + c_sch
        lh_r = leaf_hash(leaf_r)
        r_spk = "5220" + bytes_to_hex_str(lh_r)
        r_fund_hex, r_val = build_signed_fund(u5, r_spk)
        r_fund_txid = node.sendrawtransaction(r_fund_hex)
        node.generate(1)
        sync_blocks(self.nodes)

        r_spent = [(r_val, hex_str_to_bytes(r_spk))]
        r_outs = [(r_val - 1000000, dest_spk)]
        r_ins = [(hex_str_to_bytes(r_fund_txid)[::-1], 0, 0xFFFFFFFD)]
        d_r = compute_spend_digest(genesis_wire, 2, r_ins, r_spent, r_outs, 0, 0, lh_r, lh_r)
        sig_r = schnorr_sign(sk1, tagged_hash("DogePQ/SegWitSign/v1", bytes([0x01, 0x00]) + c_sch + d_r))
        r_spend_raw = serialize_segwit_tx(2, r_ins, r_outs, 0, [[b"", bytes([0]) + pk1 + sig_r, leaf_r, bytes([0xD3])]])

        stop_node(peer, 1)
        r_spend_txid = node.sendrawtransaction(r_spend_raw)
        fork_b0 = node.generate(1)[0]
        assert r_spend_txid in node.getblock(fork_b0, True)["tx"]

        args = ["-segwitp2mrdeployment=40:80", "-signalsegwitp2mr=1", "-acceptnonstdtxn=0"]
        stop_node(node, 0)
        self.nodes[1] = start_node(1, self.options.tmpdir, list(args))
        peer = self.nodes[1]
        peer.generate(2) # longer branch without r_spend_txid

        self.nodes[0] = start_node(0, self.options.tmpdir, list(args))
        node = self.nodes[0]
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert_equal(node.getbestblockhash(), peer.getbestblockhash())
        # DisconnectBlock returns the reorged witness spend safely back into node's mempool
        assert r_spend_txid in node.getrawmempool()
        remined = node.generate(1)[0]
        sync_blocks(self.nodes)
        assert r_spend_txid in peer.getblock(remined, True)["tx"]

        print("ALL SEGWIT P2MR 2-NODE REGTEST RPC CHECKS PASSED")


if __name__ == "__main__":
    SegWitP2MRTest().main()
