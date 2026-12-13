#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Independent Python model of the DogePQ P2MR rules (DIP sections 3.3, 3.4).

This module does not share code with the C++ verifier. It is used by the
functional tests to build and sign real regtest transactions.

Suites (private test fixtures, never mainnet identifiers):
  K = 0x50  ECDSA secp256k1, 64-byte compact r||s, low-S, signs SpendMsg  (python3-cryptography)
  P = 0x52  ECDSA secp521r1 (extended legacy only, see p2mr_legacy.py)
  F = 0x53  Falcon-padded-1024                        (liboqs via ctypes)
  S = 0x54  SHRINCS 0.2.0 (test-only reference signer)
  H = 0x55  SPHINCS+-SHA2-128s-simple: regtest stand-in for a hash-based suite
"""

import ctypes
import hashlib
import struct

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

SUITE_K, SUITE_F, SUITE_S, SUITE_H = 0x50, 0x53, 0x54, 0x55
SUITE_NAMES = {SUITE_K: "K", 0x52: "P", SUITE_F: "F", SUITE_S: "S", SUITE_H: "H"}
LEAF_VERSION = 0xd0
CONTROL_BYTE = 0xd1
SPEND_CONTEXT = b"dogecoin/p2mr/v1"
POP_CONTEXT = b"dogecoin/migration-pop/v1"


def sha256(x):
    return hashlib.sha256(x).digest()


def T(tag, x):
    th = sha256(tag.encode())
    return sha256(th + th + x)


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def V(x):
    return compact_size(len(x)) + x


def key_commitment(suite, pk):
    return T("DogePQ/Key/v1", bytes([suite]) + V(pk))


def leaf_body(keys):
    """keys: list of (suite, pk), any order; encoded in increasing suite order."""
    keys = sorted(keys, key=lambda k: k[0])
    return bytes([len(keys)]) + b"".join(bytes([s]) + key_commitment(s, pk) for s, pk in keys)


def leaf_hash(body):
    return T("TapLeaf", bytes([LEAF_VERSION]) + V(body))


def branch(a, b):
    return T("TapBranch", min(a, b) + max(a, b))


def merkle_root(leaves):
    """Balanced-ish tree used by the tests: returns (root, [path for each leaf])."""
    if len(leaves) == 1:
        return leaves[0], [[]]
    mid = (len(leaves) + 1) // 2
    lroot, lpaths = merkle_root(leaves[:mid])
    rroot, rpaths = merkle_root(leaves[mid:])
    return branch(lroot, rroot), [p + [rroot] for p in lpaths] + [p + [lroot] for p in rpaths]


def p2mr_script(root):
    return b"\x52\x20" + root


def spend_digest(genesis_wire, tx, spent, input_index, root, leaf):
    """D = T("DogePQ/Spend/v1", base || input_index_u32 || root || L || 0x01).
    spent: list of (value, scriptPubKey bytes) for every input, in order."""
    base = genesis_wire + struct.pack("<I", tx.nVersion & 0xffffffff)
    base += compact_size(len(tx.vin))
    for txin, (value, spk) in zip(tx.vin, spent):
        base += txin.prevout.hash.to_bytes(32, "little") + struct.pack("<I", txin.prevout.n)
        base += struct.pack("<Q", value) + V(spk) + struct.pack("<I", txin.nSequence)
    base += compact_size(len(tx.vout))
    for out in tx.vout:
        base += struct.pack("<Q", out.nValue) + V(out.scriptPubKey)
    base += struct.pack("<I", tx.nLockTime)
    return T("DogePQ/Spend/v1", base + struct.pack("<I", input_index) + root + leaf + b"\x01")


def sign_message(suite, commit, digest):
    return T("DogePQ/Sign/v1", bytes([suite]) + commit + digest)


# --------------------------------------------------------------------------
# Signers
# --------------------------------------------------------------------------

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


class K1Key:
    """Suite K: secp256k1 ECDSA over the 32-byte SpendMsg itself (no extra hash)."""
    suite = SUITE_K

    def __init__(self):
        self.sk = ec.generate_private_key(ec.SECP256K1(), default_backend())
        self.pk = self.sk.public_key().public_bytes(serialization.Encoding.X962,
                                                    serialization.PublicFormat.CompressedPoint)
        assert len(self.pk) == 33

    def sign(self, msg, high_s=False):
        assert len(msg) == 32
        der = self.sk.sign(msg, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der)
        if s > SECP256K1_N // 2:
            s = SECP256K1_N - s
        if high_s:
            s = SECP256K1_N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


_oqs = ctypes.CDLL("liboqs.so")


class _OQSKey:
    def __init__(self):
        pk = ctypes.create_string_buffer(self.pklen)
        sk = ctypes.create_string_buffer(self.sklen)
        if getattr(_oqs, "OQS_SIG_%s_keypair" % self.alg)(pk, sk) != 0:
            raise RuntimeError("Key generation failed for " + self.alg)
        self.pk, self._sk = pk.raw, sk

    def sign(self, msg):
        sig = ctypes.create_string_buffer(self.siglen)
        n = ctypes.c_size_t(0)
        sign = getattr(_oqs, "OQS_SIG_%s_sign" % self.alg)
        if sign(sig, ctypes.byref(n), msg, ctypes.c_size_t(len(msg)), self._sk) != 0 or n.value != self.siglen:
            raise RuntimeError("Signing failed or returned a noncanonical length for " + self.alg)
        return sig.raw[:n.value]


class FalconKey(_OQSKey):
    suite, alg, pklen, sklen, siglen = SUITE_F, "falcon_padded_1024", 1793, 2305, 1280


class SphincsKey(_OQSKey):
    suite, alg, pklen, sklen, siglen = SUITE_H, "sphincs_sha2_128s_simple", 32, 64, 7856


class ShrincsKey:
    """Disposable regtest key. Never persist or restore signer state here."""
    suite = SUITE_S

    def __init__(self, stateful=False):
        import os
        from .shrincs_reference import shrincs_keygen
        self.sk, self.pk = shrincs_keygen(os.urandom(48), bytes([0, 8]))
        self.counter = 0 if stateful else None

    def sign(self, msg):
        from .shrincs_reference import shrincs_sign, shrincs_verify
        index = self.counter
        if index is not None:
            if index > 8:
                raise ValueError("disposable test tree exhausted")
            self.counter += 1
        sig = shrincs_sign(msg, SPEND_CONTEXT, self.sk, index, None)
        if not isinstance(sig, bytes) or not shrincs_verify(msg, sig, SPEND_CONTEXT, self.pk):
            raise RuntimeError("reference SHRINCS signing failed")
        if (sig[0] == 255) != (index is None):
            raise RuntimeError("unexpected signature mode")
        return sig


class Leaf:
    """One AND leaf: every listed key must sign."""

    def __init__(self, signers):
        self.signers = sorted(signers, key=lambda k: k.suite)
        self.body = leaf_body([(k.suite, k.pk) for k in self.signers])
        self.hash = leaf_hash(self.body)

    @property
    def name(self):
        return "".join(SUITE_NAMES[k.suite] for k in self.signers)


def witness_for(leaf, path, digest, tamper=None):
    """Return the witness stack [pk1, sig1, ..., body, control]."""
    items = []
    for k in leaf.signers:
        msg = sign_message(k.suite, key_commitment(k.suite, k.pk), digest)
        sig = k.sign(msg, high_s=True) if (tamper == "high_s" and k.suite == SUITE_K) else k.sign(msg)
        items += [k.pk, sig]
    return items + [leaf.body, bytes([CONTROL_BYTE]) + b"".join(path)]
