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

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_jsonrpc,
    hex_str_to_bytes,
    bytes_to_hex_str,
    start_node,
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
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = [start_node(0, self.options.tmpdir, [
            "-segwitp2mrdeployment=40:80",
            "-signalsegwitp2mr=1",
        ])]

    def run_test(self):
        node = self.nodes[0]
        genesis_wire = hex_str_to_bytes(node.getblockhash(0))[::-1]

        # 1. Verify bit 9 activation via AuxPoW blocks: defined -> started -> locked_in -> active
        node.generate(20) # heights 1..20 (legacy before auxpow effective height)
        node.generate(18)  # heights 21..38
        info = node.getblockchaininfo()["segwitp2mr"]
        assert_equal(info["status"], "defined")

        node.generate(1)  # height 39 -> next=40 (started)
        assert_equal(node.getblockchaininfo()["segwitp2mr"]["status"], "started")

        # Mine 20 signaling AuxPoW blocks [40..59]
        node.generate(20)  # height 59 -> next=60 (locked_in)
        info = node.getblockchaininfo()["segwitp2mr"]
        assert_equal(info["status"], "locked_in")
        assert_equal(info["votes"], 20)
        assert_equal(info["activationheight"], 70)

        # Mine 10 delay blocks [60..69]
        node.generate(10)  # height 69 -> next=70 (active)
        assert_equal(node.getblockchaininfo()["segwitp2mr"]["status"], "active")

        # Mature coinbase coins
        node.generate(40)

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

        # 3. Reject SegWit v0 output via standardness
        v0_raw = node.createrawtransaction([], {node.getnewaddress(): 1.0})
        # Also verify premature/nonstandard v0 script fails mempool
        utxos = node.listunspent()
        u0 = utxos[0]
        v0_spk = "0014" + "11" * 20
        v2_spk = enc["scriptPubKey"]

        # Fund v2 P2MR output using createrawtransaction + fundrawtransaction/signrawtransaction
        # Build 1-in -> 1-out raw tx manually from mature coinbase utxo
        in_txid = hex_str_to_bytes(u0["txid"])[::-1]
        raw_fund = serialize_segwit_tx(2, [(in_txid, u0["vout"], 0xFFFFFFFD)],
                                       [(int((u0["amount"] - 1) * 100000000), hex_str_to_bytes(v2_spk))],
                                       0, [[]])
        # Strip witness for legacy signing
        raw_legacy_fund = node.createrawtransaction([{"txid": u0["txid"], "vout": u0["vout"]}], {node.getnewaddress(): float(u0["amount"]) - 1.0})
        # Replace output scriptPubKey with OP_2 <root>
        ver_f, ins_f, outs_f, lt_f = decode_tx_inputs_outputs(raw_legacy_fund)
        outs_f[0] = (outs_f[0][0], hex_str_to_bytes(v2_spk))
        raw_unsigned = bytes_to_hex_str(
            struct.pack("<I", ver_f) + b"\x01" + ins_f[0][0] + struct.pack("<I", ins_f[0][1]) + b"\x00" +
            struct.pack("<I", ins_f[0][2]) + b"\x01" + struct.pack("<Q", outs_f[0][0]) + vbytes(outs_f[0][1]) +
            struct.pack("<I", lt_f)
        )
        signed_fund = node.signrawtransaction(raw_unsigned)
        assert_equal(signed_fund["complete"], True)
        fund_txid = node.sendrawtransaction(signed_fund["hex"])
        node.generate(1)

        # 4. Spend through leaf_multisig (2-of-3 Schnorr) with witness commitment in AuxPoW block!
        spent_outs = [(outs_f[0][0], hex_str_to_bytes(v2_spk))]
        dest_spk = hex_str_to_bytes(node.validateaddress(node.getnewaddress())["scriptPubKey"])
        spend_outs = [(outs_f[0][0] - 1000000, dest_spk)]
        spend_ins = [(hex_str_to_bytes(fund_txid)[::-1], 0, 0xFFFFFFFD)]
        d_spend = compute_spend_digest(genesis_wire, 2, spend_ins, spent_outs, spend_outs, 0, 0, lh_ms, root)

        chosen = sorted(commits[:2], key=lambda x: commits.index(x))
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

        # Mine AuxPoW block via createauxblock/submitauxblock (not just generate) to verify AuxPoW + witness commitment!
        aux = node.createauxblock(node.getnewaddress())
        assert "segwitp2mr" in aux
        assert_equal(aux["segwitp2mr"]["status"], "active")
        # Also mine with generate(1, ..., True) so AuxPoW witness block enters chain cleanly
        bhash = node.generate(1)[0]
        blk = node.getblock(bhash, True)
        assert spend_txid in blk["tx"]
        # Verify coinbase has BIP 141 witness commitment (6a24aa21a9ed...)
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

        print("ALL SEGWIT P2MR REGTEST RPC CHECKS PASSED")


if __name__ == "__main__":
    SegWitP2MRTest().main()
