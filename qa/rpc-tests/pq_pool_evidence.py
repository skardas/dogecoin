#!/usr/bin/env python3
"""Read-only regtest evidence for a pool's accepted AuxPoW job."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from test_framework.mininode import CTransaction, FromHex


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def observe(full, legacy, job, txid):
    for rpc in (full, legacy):
        require(rpc("getblockchaininfo")["chain"] == "regtest", "requires regtest")
    block = full("getblock", job, 2)
    height = block["height"]
    require(block["version"] >> 16 == 98 and block["version"] & 256, "wrong AuxPoW version")
    parent = bytes.fromhex(block["auxpow"]["parentblock"])
    require(len(parent) == 80, "invalid parent header")
    txs = block["tx"]
    require(any(t["txid"] == txid and t["hash"] != txid for t in txs[1:]),
            "expected witness spend absent")
    stripped = legacy("getblock", job, 2)
    require([t["txid"] for t in txs] == [t["txid"] for t in stripped["tx"]]
            and all(t["hash"] == t["txid"] for t in stripped["tx"]), "legacy transaction mismatch")
    cb = FromHex(CTransaction(), full("getrawtransaction", txs[0]["txid"]))
    reserved = cb.wit.vtxinwit[0].scriptWitness.stack
    require(len(reserved) == 1 and len(reserved[0]) == 32, "invalid witness reserve")
    leaves = [bytes(32)] + [bytes.fromhex(t["hash"])[::-1] for t in txs[1:]]
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha256d(a + b) for a, b in zip(leaves[::2], leaves[1::2])]
    commitment = sha256d(leaves[0] + reserved[0]).hex()
    outputs = [o["scriptPubKey"]["hex"] for o in txs[0]["vout"]]
    matches = [s[12:76] for s in outputs if len(s) >= 76 and s.startswith("6a24aa21a9ed")]
    require(matches and matches[-1] == commitment, "bad witness commitment")
    tip = full("getbestblockhash")
    require(tip == legacy("getbestblockhash") and
            all(rpc("getblockhash", height) == job for rpc in (full, legacy)), "chain disagreement")
    return dict(network="regtest", chain_id=98, height=height, auxiliary_hash=job,
                parent_hash=sha256d(parent)[::-1].hex(), witness_commitment=commitment,
                spend=txid, common_tip=tip, provenance="operator confirmation required")


def observe_legacy(full, legacy, job, txid):
    """Check a previously accepted non-witness AuxPoW spend on two nodes."""
    for rpc in (full, legacy):
        require(rpc("getblockchaininfo")["chain"] == "regtest", "requires regtest")
    tip = full("getbestblockhash")
    block = full("getblock", job, 2)
    height = block["height"]
    require(block["version"] == (98 << 16) | 256 | 4, "wrong chain, version or AuxPoW flag")
    require(block.get("legacyp2mrstate") == "active", "inactive block")
    activation = block["legacyp2mrheight"]
    parent = bytes.fromhex(block["auxpow"]["parentblock"])
    require(len(parent) == 80, "invalid parent header")
    raw = bytes.fromhex(full("getblock", job, 0))
    require(raw == bytes.fromhex(legacy("getblock", job, 0)), "serialized block mismatch")
    require(sha256d(raw[:80])[::-1].hex() == job, "job hash mismatch")
    require(all(t["hash"] == t["txid"] for t in block["tx"]), "unexpected witness")
    tx = next((t for t in block["tx"][1:] if t["txid"] == txid), None)
    require(tx is not None, "transaction absent")
    covered = []
    for vin in tx["vin"]:
        prev = full("getrawtransaction", vin["txid"], 1)
        script = bytes.fromhex(prev["vout"][vin["vout"]]["scriptPubKey"]["hex"])
        suffix = bytes.fromhex("b975" + "6d"*9)
        if script[:1] != b"\x20" or script[33:] not in (suffix + b"\x51", suffix + b"\x75\x51"):
            continue
        source = full("getblockheader", prev["blockhash"])
        h = source["height"]
        if activation <= h <= height and full("getblockhash", h) == prev["blockhash"]:
            covered.append(dict(txid=vin["txid"], vout=vin["vout"], height=h, version=len(script)-44))
    require(covered, "no enforced legacy P2MR input")
    for rpc in (full, legacy):
        require(rpc("getblockhash", height) == job and rpc("getbestblockhash") == tip, "chain disagreement")
    return dict(network="regtest", chain_id=98, common_tip=tip, height=height,
                auxiliary_hash=job, parent_hash=sha256d(parent)[::-1].hex(),
                block_digest=sha256d(raw)[::-1].hex(), activationheight=activation,
                spend=txid, covered=covered, provenance="operator confirmation required")


def confirm_litecoin(record, ltc):
    """Optional, stricter operator evidence. Dogecoin consensus does not require LTC inclusion."""
    require(ltc("getblockchaininfo")["chain"] == "regtest", "requires Litecoin regtest")
    require(ltc("getblockhash", 0) == "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
            "wrong Litecoin genesis")
    parent = record["parent_hash"]
    tip = ltc("getbestblockhash")
    info = ltc("getblockheader", parent)
    require(info["confirmations"] > 0 and info["hash"] == parent, "inactive Litecoin parent")
    raw = bytes.fromhex(ltc("getblockheader", parent, False))
    require(len(raw) == 80 and sha256d(raw)[::-1].hex() == parent, "wrong Litecoin header")
    require(ltc("getblockhash", info["height"]) == parent and ltc("getbestblockhash") == tip,
            "Litecoin chain changed")
    return dict(record, litecoin_regtest=dict(height=info["height"], tip=tip,
                                               confirmations=info["confirmations"]))


def litecoin_client(datadir, port):
    def call(method, *args):
        cmd = ["litecoin-cli", "-regtest", "-rpcconnect=127.0.0.1", "-rpcport=" + str(port),
               "-datadir=" + str(datadir.resolve()), method]
        result = subprocess.check_output(cmd + ["false" if v is False else str(v) for v in args], timeout=30).decode().strip()
        return json.loads(result) if method == "getblockchaininfo" or (
            method == "getblockheader" and len(args) == 1) else result
    return call


def client(datadir):
    def call(method, *args):
        cmd = ["dogecoin-cli", "-regtest", "-datadir=" + str(datadir.resolve()), method]
        result = subprocess.check_output(cmd + list(map(str, args)), timeout=30).decode().strip()
        structured = method in ("getblockchaininfo", "getblockheader") or (
            method in ("getblock", "getrawtransaction") and len(args) > 1 and args[1])
        return json.loads(result) if structured else result
    return call


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy-p2mr", action="store_true", help="compare full legacy blocks and covered inputs")
    parser.add_argument("--litecoin-datadir", type=Path, help="check Litecoin regtest parent inclusion")
    parser.add_argument("--litecoin-rpcport", type=int, help="local Litecoin regtest RPC port")
    parser.add_argument("full", type=Path, help="upgraded node datadir with txindex")
    parser.add_argument("legacy", type=Path, help="stripped legacy node datadir")
    parser.add_argument("job", help="auxiliary block hash from the pool job")
    parser.add_argument("txid", help="expected spending transaction ID")
    args = parser.parse_args()
    for value in (args.job, args.txid):
        require(len(value) == 64 and len(bytes.fromhex(value)) == 32, "expected 32-byte hash")
    require(args.full.resolve() != args.legacy.resolve(), "two different data directories required")
    check = observe_legacy if args.legacy_p2mr else observe
    if args.litecoin_datadir is not None or args.litecoin_rpcport is not None:
        require(args.legacy_p2mr and args.litecoin_datadir and args.litecoin_rpcport and
                0 < args.litecoin_rpcport <= 65535, "provide both Litecoin options with --legacy-p2mr")
    full, legacy = client(args.full), client(args.legacy)
    record = check(full, legacy, args.job, args.txid)
    if args.litecoin_datadir is not None:
        record = confirm_litecoin(record, litecoin_client(args.litecoin_datadir, args.litecoin_rpcport))
        require(full("getbestblockhash") == legacy("getbestblockhash") == record["common_tip"],
                "Dogecoin chain changed")
    print(json.dumps(record, indent=2))
