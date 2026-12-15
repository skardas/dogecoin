#!/usr/bin/env python3
"""Offline check of a legacy regtest listlegacyp2mr export. Never reads secret keys."""
import argparse
import hashlib
import hmac
import json
from pathlib import Path


def require(condition):
    if not condition:
        raise ValueError("inconsistent regtest policy or backup")


def digest(data):
    return hashlib.sha256(data).digest()


def tagged(name, data):
    return digest(digest(name) * 2 + data)


def address(root, network=2, version=1):
    payload = b"DMR" + bytes((version, network)) + root
    n = int.from_bytes(payload + digest(digest(payload))[:4], "big")
    result = ""
    while n:
        n, digit = divmod(n, 58)
        result = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[digit] + result
    return "p2mr1:" + result


def tree(nodes):
    if len(nodes) == 1:
        return nodes[0]
    mid = (len(nodes) + 1) // 2
    a, b = sorted((tree(nodes[:mid]), tree(nodes[mid:])))
    return tagged(b"TapBranch", a + b)


def check_policy(item):
    require(type(item["version"]) is int and item["version"] == 1)
    rows = item["leaves"]
    require(isinstance(rows, list) and 1 <= len(rows) <= 16)
    leaves, bypass = [], []
    for index, row in enumerate(rows):
        require(isinstance(row, list) and 1 <= len(row) <= 4)
        body = bytes([len(row)])
        previous = 0
        for key in row:
            require(isinstance(key, str) and 2 <= len(key) <= 3588)
            raw = bytes.fromhex(key)
            require(raw and raw.hex() == key)
            suite, pk = raw[0], raw[1:]
            require(suite > previous and len(pk) == {80: 33, 82: 67, 83: 1793, 84: 48}.get(suite))
            previous = suite
            size = bytes([len(pk)]) if len(pk) < 253 else bytes([253]) + len(pk).to_bytes(2, "little")
            body += raw[:1] + tagged(b"DogePQ/Key/v1", raw[:1] + size + pk)
        if previous < 83:
            bypass.append(index)
        inner = tagged(b"TapLeaf", bytes([208, len(body)]) + body)
        domain = bytes.fromhex("c0e750b5839b603d85264180f09327651b553283867f9cd80b4f5a3fee0e71d5")
        leaves.append(digest(domain * 2 + inner))
    require(len(set(leaves)) == len(leaves))
    root = tree(leaves)
    script = "20" + root.hex() + "b975" + "6d" * 9 + "7551"
    require(any(root) and script == item["scriptPubKey"])
    require(item["requires_pq"] is (not bypass) and item["classical_only_leaves"] == bypass)
    require(type(item["active"]) is bool)
    if item["active"]:
        require(item["regtest_address"] == address(root))
    else:
        require("regtest_address" not in item)
    order = digest(b"".join(leaves))
    require(order.hex() == item["ordered_leaves_hash"])
    return root, order


def fingerprint(items):
    # Ignore wallet enumeration order and changing activation status, never leaf order.
    require(isinstance(items, list) and items)
    entries = sorted(check_policy(item) for item in items)
    require(len(set(root for root, _ in entries)) == len(entries))
    return digest(b"DogePQ/RegtestBackup/v1" + b"".join(root + order for root, order in entries)).hex()


def unique(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("--expect", help="previous fingerprint from trusted offline storage")
    args = parser.parse_args()
    try:
        value = fingerprint(json.loads(args.export.read_text(encoding="utf-8"), object_pairs_hook=unique))
        if args.expect is not None:
            require(hmac.compare_digest(value, args.expect))
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        parser.error("invalid export or fingerprint mismatch")
    print(value)
