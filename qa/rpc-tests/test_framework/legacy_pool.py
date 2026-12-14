"""Optional isolated Litecoin Core + P2Pool MM adapter integration for legacy regtest."""
import base64
import hashlib
import json
import os
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from contextlib import ExitStack, contextmanager
from pathlib import Path

import ltc_scrypt

from .blocktools import create_coinbase
from .mininode import CTxOut
from .p2mr import V, compact_size
from .util import p2p_port, rpc_port, rpc_auth_pair


def dsha(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def u32(n):
    return struct.pack("<I", n)


def rpc(port, auth, method, *params):
    data = json.dumps(dict(method=method, params=params, id=1)).encode()
    req = urllib.request.Request("http://127.0.0.1:%d/" % port, data,
                                 {"Content-Type": "application/json",
                                  "Authorization": "Basic " + base64.b64encode(auth).decode()})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as r:
            result = json.load(r)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(method, exc.code, exc.read()[:256]) from exc
    if result.get("error"):
        raise RuntimeError(result["error"])
    return result["result"]


def wait_for(test, proc):
    for _ in range(200):
        if proc.poll() is not None:
            raise RuntimeError("integration service exited: check its regtest log")
        try:
            if test():
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(0.1)
    raise RuntimeError("local integration service failed to become ready")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def job_target(job):
    # Namecoin-compatible RPC uses _target. Both RPCs return little-endian bytes.
    fields = [key for key in ("target", "_target") if key in job]
    if len(fields) != 1 or len(job[fields[0]]) != 64:
        raise ValueError("missing or ambiguous target")
    raw = bytes.fromhex(job[fields[0]])
    bits = int(job["bits"], 16)
    exponent, mantissa = bits >> 24, bits & 0x007fffff
    if not mantissa or bits & 0x00800000 or not 3 <= exponent <= 32:
        raise ValueError("unexpected regtest bits")
    if int.from_bytes(raw, "little") != mantissa << (8 * (exponent - 3)):
        raise ValueError("target disagrees with compact bits")
    return raw


def checked_template(adapter, direct):
    """Only supplement fields after matching the exact ordered transaction set."""
    for field in ("height", "previousblockhash", "version", "bits", "target", "coinbasevalue",
                  "rules", "transactions"):
        if adapter[field] != direct[field]:
            raise ValueError("different template " + field)
    meta = adapter["auxpow"]
    if meta["chainid"] != 98 or meta["target"] != direct["target"] or meta["coinbasevalue"] != direct["coinbasevalue"]:
        raise ValueError("inconsistent adapter parameters")
    # Absent deployment fields can be significant (e.g. fixed height).
    # Never carry an adapter-only vote or budget into a rebuilt coinbase.
    for field in adapter:
        if field.startswith(("legacyp2mr", "p2mr")) and field not in direct:
            raise ValueError("unexpected " + field)
    result = dict(adapter)
    for field, value in direct.items():
        if field.startswith(("legacyp2mr", "p2mr")):
            if field in adapter and (type(adapter[field]) is not type(value) or adapter[field] != value):
                raise ValueError("conflicting " + field)
            result[field] = value
    if "legacy_p2mr" in direct["rules"]:
        costs = [t["p2mrcost"] for t in direct["transactions"]]
        if (any(type(c) is not int or c < 0 or c > direct["p2mrtxcostlimit"] for c in costs)
                or sum(costs) > direct["p2mrcostlimit"]):
            raise ValueError("invalid validation budget")
    return result


class MergedPool:
    """Use fresh Litecoin regtest nodes. Never connect to an operator or public network."""

    def __init__(self, stack, tmp):
        self.tmp = Path(tmp)
        self.records = {}
        if not os.environ.get("LITECOIND") or not os.environ.get("P2POOL_ADAPTER"):
            raise RuntimeError("set both LITECOIND and P2POOL_ADAPTER")
        for i in (5, 6):
            path = self.tmp / ("ltc%d" % i)
            path.mkdir()
            args = [os.environ["LITECOIND"], "-regtest", "-datadir=" + str(path),
                    "-server=1", "-dnsseed=0", "-discover=0", "-printtoconsole=0",
                    "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i)]
            if i == 5:
                args += ["-listen=1", "-bind=127.0.0.1", "-connect=0"]
            else:
                args += ["-listen=0", "-connect=127.0.0.1:%d" % p2p_port(5)]
            proc = subprocess.Popen(args)
            stack.callback(stop, proc)
            wait_for(lambda: self.ltc(i, "getblockchaininfo")["chain"] == "regtest", proc)
        self.peer = proc
        wait_for(lambda: self.ltc(5, "getconnectioncount") > 0, proc)
        self.ltc(5, "createwallet", "disposable")
        self.ltc(5, "generatetoaddress", 1, self.ltc(5, "getnewaddress"))
        wait_for(lambda: not self.ltc(5, "getblockchaininfo")["initialblockdownload"], proc)

        # Test framework credentials use UTF-8. aiohttp BasicAuth defaults to Latin-1.
        user, password = [s.encode().decode("latin1") for s in rpc_auth_pair(0)]
        secret = secrets.token_hex(16)
        self.auth = ("pool:" + secret).encode()
        cfg = dict(upstream=dict(host="127.0.0.1", port=rpc_port(0), rpc_user=user, rpc_password=password),
                   server=dict(host="127.0.0.1", port=rpc_port(7), rpc_user="pool", rpc_password=secret),
                   chain=dict(name="dogecoin", chain_id=98))
        config = self.tmp / "pool.json"
        with config.open("x") as f:
            config.chmod(0o600)
            json.dump(cfg, f)
        log = stack.enter_context((self.tmp / "adapter.log").open("w"))
        adapter = subprocess.Popen([sys.executable, os.environ["P2POOL_ADAPTER"], "-c", str(config)],
                                   stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop, adapter)
        wait_for(lambda: self.call("getbestblockhash"), adapter)

    def ltc(self, i, method, *args):
        cookie = self.tmp / ("ltc%d" % i) / "regtest" / ".cookie"
        return rpc(rpc_port(i), cookie.read_bytes().strip(), method, *args)

    def call(self, method, *args):
        return rpc(rpc_port(7), self.auth, method, *args)

    def template(self, node, job):
        for _ in range(40):
            adapter = self.call("getblocktemplate", {"capabilities": ["auxpow"]})
            direct = node.getblocktemplate({"rules": ["segwit"]})
            if (adapter["previousblockhash"] == direct["previousblockhash"] == job["previousblockhash"]
                    and adapter["transactions"] == direct["transactions"]):
                positive = [{"txid": t["txid"], "cost": t["p2mrcost"]}
                            for t in direct["transactions"] if t.get("p2mrcost")]
                if positive == job["legacyp2mr"].get("spends", []):
                    break
            time.sleep(0.5)
        else:
            raise AssertionError("pool and direct templates did not converge")
        tpl = checked_template(adapter, direct)
        print("Reconciled template fields", sorted(set(tpl) - set(adapter)))
        changes = [dict(previousblockhash="00"*32), dict(coinbasevalue=0)]
        if positive:
            changes += [dict(transactions=adapter["transactions"][::-1]), dict(p2mrcostlimit=0)]
            assert sum(t["cost"] for t in positive) == job["legacyp2mr"]["cost"]
        for wrong in changes:
            try:
                checked_template(dict(adapter, **wrong), direct)
                raise AssertionError("inconsistent template accepted")
            except ValueError:
                pass
        return tpl

    def submit(self, node, job, payout=None, multi=False):
        method = "createauxblock" if payout else "getauxblock"
        assert self.call(method, *([payout] if payout else [])) == job
        assert job["chainid"] == 98
        custom = job["height"] == 60 or multi
        if job["height"] in (60, 91):
            tpl = self.template(node, job)
        if custom:
            # Construct a new child hash for the actual two-payout coinbase.
            assert tpl["height"] == job["height"]
            cb = create_coinbase(tpl["height"])
            total = tpl["coinbasevalue"]
            scripts = [bytes.fromhex(node.validateaddress(node.getnewaddress())["scriptPubKey"]) for _ in range(2)]
            cb.vout = [CTxOut(total // 2, scripts[0]), CTxOut(total - total // 2, scripts[1])]
            assert tpl.get("legacyp2mrvoting", False) == job["legacyp2mr"]["voting"]
            if tpl.get("legacyp2mrvoting"):
                cb.vout.append(CTxOut(0, bytes.fromhex(tpl["legacyp2mrvotescript"])))
            txs = [cb.serialize()] + [bytes.fromhex(t["data"]) for t in tpl["transactions"]]
            hashes = [dsha(tx) for tx in txs]
            ids = [h[::-1].hex() for h in hashes]
            assert ids[1:] == [t["txid"] for t in tpl["transactions"]]
            while len(hashes) > 1:
                if len(hashes) % 2:
                    hashes.append(hashes[-1])
                hashes = [dsha(x + y) for x, y in zip(hashes[::2], hashes[1::2])]
            child = (u32((98 << 16) | 256 | 4) + bytes.fromhex(tpl["previousblockhash"])[::-1] +
                     hashes[0] + u32(max(tpl["curtime"], tpl["mintime"])) +
                     bytes.fromhex(tpl["bits"])[::-1] + u32(0))
            assert tpl["bits"] == job["bits"]
            job = dict(job, hash=dsha(child)[::-1].hex())
        gbt = self.ltc(5, "getblocktemplate", {"rules": ["segwit", "mweb"]})
        assert not gbt["transactions"] and 1 < gbt["height"] <= 16
        # Two chain siblings exercise direction, slot selection and byte order.
        nonce = gbt["height"]
        slot = ((nonce * 1103515245 + 12345 + 98) * 1103515245 + 12345) % 4
        siblings = [dsha(b"left"), dsha(b"right")]
        root = bytes.fromhex(job["hash"])[::-1]
        for level, other in enumerate(siblings):
            root = dsha(other + root if slot & (1 << level) else root + other)
        commitment = b"\xfa\xbemm" + root[::-1] + u32(4) + u32(nonce)
        script = bytes([0x50 + gbt["height"]]) + V(commitment)
        coinbase = (u32(1) + b"\x01" + bytes(32) + b"\xff"*4 + V(script) + b"\xff"*4 +
                    b"\x01" + struct.pack("<Q", gbt["coinbasevalue"]) + V(b"\x51") + u32(0))
        prefix = (u32(gbt["version"]) + bytes.fromhex(gbt["previousblockhash"])[::-1] +
                  dsha(coinbase) + u32(gbt["curtime"]) + bytes.fromhex(gbt["bits"])[::-1])
        target = min(int(gbt["target"], 16), int.from_bytes(job_target(job), "little"))
        for n in range(1024):
            header = prefix + u32(n)
            if int.from_bytes(ltc_scrypt.getPoWHash(header), "little") <= target:
                break
        else:
            raise AssertionError("unexpected regtest difficulty")
        parent = dsha(header)[::-1].hex()
        assert self.ltc(5, "submitblock", (header + b"\x01" + coinbase).hex()) is None
        assert self.ltc(5, "getbestblockhash") == parent
        wait_for(lambda: self.ltc(6, "getbestblockhash") == parent, self.peer)
        assert self.ltc(6, "getblockheader", parent, False) == header.hex()
        proof = (coinbase + dsha(header) + bytes(5) + b"\x02" + b"".join(siblings) + u32(slot) + header)
        if custom:
            submit = "submitblock"
            block = child + proof + compact_size(len(txs)) + b"".join(txs)
            assert self.call(submit, block.hex()) is None
            assert node.getblock(job["hash"])["tx"] == ids
        else:
            submit = "submitauxblock" if payout else "getauxblock"
            # Reject a truncated stream over the same adapter, then reuse the exact job.
            try:
                self.call(submit, job["hash"], proof[:-1].hex())
                raise AssertionError("truncated proof accepted")
            except RuntimeError as exc:
                assert "Cannot decode legacy AuxPoW proof" in str(exc)
            assert self.call(submit, job["hash"], proof.hex()) is True
        assert node.getbestblockhash() == job["hash"]
        assert node.getblock(job["hash"])["auxpow"]["parentblock"] == header.hex()
        self.records[job["height"]] = parent
        print("P2Pool adapter", submit, "DOGE", job["height"], "LTC", gbt["height"], parent)
        return job


@contextmanager
def merged_pool(tmp):
    if not os.getenv("LITECOIND") and not os.getenv("P2POOL_ADAPTER"):
        yield None
        return
    if not __debug__:
        raise RuntimeError("integration tests require Python assertions")
    with ExitStack() as stack:
        yield MergedPool(stack, tmp)
