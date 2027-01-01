#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""DIP-PSTB child pays for parent (CPFP): submitpackage, createpstbcpfp and
package relay over real P2P.

The sweeps here pay a real low fee: each commitment is worth 0.001 DOGE, and
that is the whole sweep fee. A sweep is about 1,700 vbytes, so it pays less
than the default minimum relay fee (0.001 DOGE/kB) and is refused alone. A
child that pays for both gets the two in as one package.

Nodes: 0 has the wallet, makes the plans and mines; 1 and 2 only relay (no
RPC submit on them); 3 is an old node without package relay (the binary in
LEGACY_DOGECOIND, skipped when it is not set). Connections: 0-1, 1-2, 1-3.
The python peers (mininode) talk to node 1.

Miners use -blockmintxfee=0.001 (equal to the relay floor), so a package at
the floor is mined; the default miner minimum is ten times higher.

Usage: DOGECOIND=src/dogecoind LEGACY_DOGECOIND=/path/old/dogecoind \
       qa/rpc-tests/pstb_package.py
"""

import os
import re
import threading
import time
from decimal import Decimal
from io import BytesIO

from test_framework import scrypt_auxpow as auxpow
from test_framework.mininode import (CInv, CTransaction, MSG_WITNESS_FLAG, NODE_NETWORK, NODE_WITNESS,
                                     NetworkThread, NodeConn, SingleNodeConnCB, msg_feefilter, msg_getdata,
                                     msg_inv, msg_witness_tx, mininode_lock, wait_until)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, assert_raises_jsonrpc, connect_nodes, get_rpc_proxy,
                                 hex_str_to_bytes, bytes_to_hex_str, p2p_port, rpc_url, start_node,
                                 stop_node, sync_blocks)

COIN = 100000000
HEIGHTS = ["-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130"]
COMMIT_VALUE = Decimal("0.001")   # the sweep fee
LEGACY_VALUE = Decimal("2")       # small coins, so the sweep has low priority
NPLANS = 16


def koinu(amount):
    return int((Decimal(amount) * COIN).to_integral_value())


def doge(k):
    return (Decimal(k) / COIN).quantize(Decimal("0.00000001"))


def tx_from_hex(h):
    tx = CTransaction()
    tx.deserialize(BytesIO(hex_str_to_bytes(h)))
    return tx


def tx_to_hex(tx):
    return bytes_to_hex_str(tx.serialize_with_witness())


def flip_witness(h, vin, item, pos):
    """The same transaction with one witness byte changed (same txid)."""
    tx = tx_from_hex(h)
    stack = tx.wit.vtxinwit[vin].scriptWitness.stack
    b = bytearray(stack[item])
    b[pos] ^= 1
    stack[item] = bytes(b)
    return tx_to_hex(tx)


def poll(predicate, timeout=60):
    """Bounded polling: True once predicate() holds, False after timeout."""
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.1)
    return predicate()


class Peer(SingleNodeConnCB):
    """A python P2P peer that records inv and getdata, and never asks for data."""

    def __init__(self):
        SingleNodeConnCB.__init__(self)
        self.invs = []
        self.getdata = []
        self.txs = {}
        self.notfound = []

    def on_inv(self, conn, message):
        self.invs.extend(i.hash for i in message.inv)

    def on_getdata(self, conn, message):
        self.getdata.extend(i.hash for i in message.inv)

    def on_tx(self, conn, message):
        message.tx.rehash()
        self.txs[message.tx.sha256] = message.tx

    def on_notfound(self, conn, message):
        self.notfound.extend(i.hash for i in message.inv)

    def send_tx(self, h):
        self.send_message(msg_witness_tx(tx_from_hex(h)))
        self.sync_with_ping()


class PSTBPackageTest(BitcoinTestFramework):
    whitelist_local_peers = False  # connects mininode peers from 127.0.0.1

    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.legacy = os.getenv("LEGACY_DOGECOIND", "")
        self.num_nodes = 4 if self.legacy else 3

    def node_args(self, i):
        args = HEIGHTS + ["-debug=mempool", "-debug=net"]
        if i < 3:
            args += ["-blockmintxfee=0.001"]
        return args

    def setup_network(self):
        self.nodes = []
        for i in range(self.num_nodes):
            binary = self.legacy if i == 3 else None
            self.nodes.append(start_node(i, self.options.tmpdir, self.node_args(i), binary=binary))
        # Each node connects out towards node 0, so that it downloads blocks
        # during the initial sync (inbound peers are not used for that).
        connect_nodes(self.nodes[1], 0)
        connect_nodes(self.nodes[2], 1)
        if self.legacy:
            connect_nodes(self.nodes[3], 1)
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers
    def restart_node0(self):
        """Restart node 0 after invalidateblock + reconsiderblock.

        The node keeps a reconsidered block in memory as failed, and a later
        header whose parent is not fully checked yet hits an old assertion in
        AcceptBlockHeader (not part of this change). A restart clears it."""
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, self.node_args(0))
        connect_nodes(self.nodes[1], 0)
        sync_blocks(self.nodes)
        return self.nodes[0]

    def log_of(self, i):
        with open(os.path.join(self.options.tmpdir, "node%d" % i, "regtest", "debug.log"), encoding="utf-8",
                  errors="replace") as f:
            return f.read()

    def wait_log(self, i, pattern, count=1, timeout=30):
        rx = re.compile(pattern)
        ok = poll(lambda: len(rx.findall(self.log_of(i))) >= count, timeout)
        assert ok, "node%d log: no %d x %r" % (i, count, pattern)

    def mempool(self, i):
        return set(self.nodes[i].getrawmempool())

    def in_pools(self, txids, nodes):
        return poll(lambda: all(set(txids) <= self.mempool(i) for i in nodes))

    def new_nodes(self):
        return [0, 1, 2]

    def mine(self, n=1, node=0):
        """Mine on `node` to a P2MR address (no new P2PKH outputs from H_S)."""
        hashes = self.nodes[node].generatetoaddress(n, self.dest[node])
        sync_blocks([self.nodes[i] for i in range(self.num_nodes)])
        return hashes

    def child(self, sweep_hex, fee_koinu, node=0):
        """A child that spends the sweep output and pays `fee_koinu`, signed
        by the wallet with signrawtransaction (so any fee works)."""
        d = self.nodes[node].decoderawtransaction(sweep_hex)
        out = d["vout"][0]
        addr = [p["migration_address"] for p in self.plans
                if "5220" + p["migration_root"] == out["scriptPubKey"]["hex"]][0]
        value = koinu(out["value"])
        raw = self.nodes[node].createrawtransaction(
            [{"txid": d["txid"], "vout": 0, "sequence": 0xfffffffd}], {addr: doge(value - fee_koinu)})
        signed = self.nodes[node].signrawtransaction(
            raw, [{"txid": d["txid"], "vout": 0, "scriptPubKey": out["scriptPubKey"]["hex"], "amount": out["value"]}])
        assert signed["complete"], signed
        return signed["hex"]

    def txid(self, h):
        return self.nodes[0].decoderawtransaction(h)["txid"]

    def threshold(self, sweep_hex, node=0):
        """The exact child fee at the package floor: max(relay floor, mempool
        minimum) for both sizes, minus the sweep fee (no dust outputs here)."""
        n = self.nodes[node]
        ps = n.decoderawtransaction(sweep_hex)["vsize"]
        cs = n.decoderawtransaction(self.child(sweep_hex, 1000000, node))["vsize"]
        relay = koinu(n.getnetworkinfo()["relayfee"])
        poolmin = koinu(n.getmempoolinfo()["mempoolminfee"])
        required = max(relay * (ps + cs) // 1000, poolmin * (ps + cs) // 1000)
        return required - koinu(COMMIT_VALUE), required, ps, cs

    def connect_peer(self, node=1, services=NODE_NETWORK | NODE_WITNESS):
        peer = Peer()
        conn = NodeConn("127.0.0.1", p2p_port(node), self.nodes[node], peer, services=services)
        peer.add_connection(conn)
        # The network thread stops when it has no connection left.
        if getattr(self, "network_thread", None) is None or not self.network_thread.is_alive():
            self.network_thread = NetworkThread()
            self.network_thread.start()
        peer.wait_for_verack()
        peer.sync_with_ping()
        peer.port = conn.socket.getsockname()[1]
        return peer

    def peer_id(self, peer, node=1):
        for p in self.nodes[node].getpeerinfo():
            if p["addr"].endswith(":%d" % peer.port):
                return p["id"]
        raise AssertionError("peer not found")

    def check_no_bans(self):
        for i in range(self.num_nodes):
            assert_equal(self.nodes[i].listbanned(), [])
            for p in self.nodes[i].getpeerinfo():
                assert_equal(p.get("banscore", 0), 0)

    # --------------------------------------------------------------------- test
    def run_test(self):
        n0 = self.nodes[0]
        self.setup_plans()
        self.test_standalone_and_immature()
        self.test_rpc(self.sweeps[1])
        self.test_mining_auxpow(self.sweeps[1])
        self.test_child_first(self.sweeps[2])
        self.test_parent_first(self.sweeps[3])
        self.test_peer_limit(self.sweeps[5:16])
        self.test_serving(self.sweeps[14])
        self.test_concurrent_conflict(self.sweeps[5])
        self.test_tip_change(self.sweeps[6])
        self.test_relay_and_block(self.sweeps[7])
        self.test_reorg(self.sweeps[8])
        self.test_legacy_peer()
        self.test_createpstbcpfp(self.sweeps[12])
        self.test_expiry(self.sweeps[4])  # last test that uses node 1: it moves its clock
        self.test_restart_and_dynamic_fee(self.sweeps[9], self.sweeps[10])
        print("PASS pstb package", n0.getblockcount())

    def pay_small(self, outputs):
        """Pay outputs below the wallet's dust limit (the 0.001 DOGE
        commitments) from a mature coinbase; the fee covers the soft dust rule."""
        n0 = self.nodes[0]
        u = [u for u in n0.listunspent() if u["amount"] > 100 and u["spendable"]
             and "%s:%d" % (u["txid"], u["vout"]) not in getattr(self, "used", set())][0]
        self.used = getattr(self, "used", set()) | {"%s:%d" % (u["txid"], u["vout"])}
        outs = dict(outputs)
        outs[n0.getnewaddress()] = u["amount"] - sum(outputs.values()) - Decimal("1")
        raw = n0.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]}], outs)
        return n0.sendrawtransaction(n0.signrawtransaction(raw)["hex"])

    def setup_plans(self):
        n0 = self.nodes[0]
        n0.generate(118)
        sync_blocks(self.nodes)
        self.dest = [self.nodes[i].getnewp2mraddress("D")["address"] for i in range(3)]
        addrs = [n0.getnewaddress() for _ in range(NPLANS)]
        raw = n0.createrawtransaction([], {a: LEGACY_VALUE for a in addrs})
        t = n0.sendrawtransaction(n0.signrawtransaction(n0.fundrawtransaction(raw)["hex"])["hex"])
        n0.generate(1)  # 119
        tx = n0.getrawtransaction(t, 1)
        coins = ["%s:%d" % (t, [o["n"] for o in tx["vout"] if o["scriptPubKey"].get("addresses") == [a]][0])
                 for a in addrs]
        self.plans = [n0.pstbprepare([c], COMMIT_VALUE) for c in coins]
        # Plan 0's commitment confirms at 125 (its sweep is valid from 135);
        # the others at 120 (valid from 130).
        f1 = self.pay_small({p["address"]: COMMIT_VALUE for p in self.plans[1:]})
        n0.generate(1)  # 120
        while n0.getblockcount() < 124:
            n0.generate(1)
        f0 = self.pay_small({self.plans[0]["address"]: COMMIT_VALUE})
        n0.generate(1)  # 125
        while n0.getblockcount() < 129:
            n0.generate(1)  # 129: the last block with a P2PKH coinbase
        sync_blocks(self.nodes)
        self.commits = []
        for i, p in enumerate(self.plans):
            f = f0 if i == 0 else f1
            ftx = n0.getrawtransaction(f, 1)
            n = [o["n"] for o in ftx["vout"] if o["scriptPubKey"]["hex"] == p["scriptPubKey"]][0]
            self.commits.append("%s:%d" % (f, n))
        self.sweeps = []
        for i, p in enumerate(self.plans):
            r = n0.pstbrelease(p["plan"], self.commits[i])
            assert_equal(r["fee"], COMMIT_VALUE)
            assert r["ready"] == (i != 0), r
            self.sweeps.append(r["hex"])
        assert_equal(n0.getrawmempool(), [])

    def test_standalone_and_immature(self):
        n0 = self.nodes[0]
        s1 = self.sweeps[1]
        ps = n0.decoderawtransaction(s1)["vsize"]
        relay = n0.getnetworkinfo()["relayfee"]
        assert_equal(relay, Decimal("0.001"))
        # The sweep alone pays less than the relay floor for its size.
        assert koinu(COMMIT_VALUE) < koinu(relay) * ps // 1000, ps
        assert_raises_jsonrpc(-26, "insufficient priority", n0.sendrawtransaction, s1)
        assert_equal(n0.getrawmempool(), [])
        print("  standalone sweep: %d vbytes, fee 0.001 DOGE, floor %s DOGE: rejected (insufficient priority)"
              % (ps, doge(koinu(relay) * ps // 1000)))

        # Plan 0: the commitment confirmed at 125 is not mature before block 135.
        sx = self.sweeps[0]
        fee, required, _, _ = self.threshold(self.sweeps[1])
        cx = self.child(sx, fee + 100000)
        r = n0.submitpackage([sx, cx])
        assert not r["accepted"] and r["package_msg"].startswith("parent-invalid:"), r
        print("  immature commitment: %s" % r["package_msg"])
        while n0.getblockcount() < 133:
            self.mine()
        r = n0.submitpackage([sx, cx])
        assert not r["accepted"] and r["package_msg"].startswith("parent-invalid:"), r
        self.mine()  # 134: block 135 is the first one that may hold the sweep
        r = n0.submitpackage([sx, cx])
        assert r["accepted"], r
        tx_s, tx_c = self.txid(sx), self.txid(cx)
        assert self.in_pools([tx_s, tx_c], self.new_nodes())
        # A reorg that makes the commitment immature again removes both.
        tip = n0.getbestblockhash()
        n0.invalidateblock(tip)
        assert_equal(n0.getblockcount(), 133)
        assert tx_s not in self.mempool(0) and tx_c not in self.mempool(0), n0.getrawmempool()
        n0.reconsiderblock(tip)
        assert_equal(n0.getbestblockhash(), tip)
        n0 = self.restart_node0()
        r = n0.submitpackage([sx, cx])
        assert r["accepted"], r
        assert {tx_s, tx_c} <= self.mempool(0)
        self.mine()
        for i in self.new_nodes():
            assert_equal(self.nodes[i].getrawmempool(), [])
        blk = n0.getblock(n0.getbestblockhash())
        assert blk["tx"].index(tx_s) < blk["tx"].index(tx_c), blk["tx"]
        print("  reorg: commitment immature again -> both removed; re-added and mined at %d" % blk["height"])

    def test_rpc(self, s):
        n0 = self.nodes[0]
        # Argument shapes and decoding.
        assert_raises_jsonrpc(-8, None, n0.submitpackage, "00")
        assert_raises_jsonrpc(-8, None, n0.submitpackage, [])
        assert_raises_jsonrpc(-8, None, n0.submitpackage, [1, 2])
        assert_raises_jsonrpc(-22, "TX decode failed", n0.submitpackage, ["zz", s])
        fee, required, ps, cs = self.threshold(s)
        c = self.child(s, fee)
        low = self.child(s, fee - 1)
        other = self.child(self.sweeps[2], fee)
        cases = [
            ([s], "package-not-pstb-pair"),
            ([s, c, other], "package-not-pstb-pair"),
            ([c, s], "package-topology"),
            ([s, s], "package-duplicate"),
            ([s, other], "package-topology"),
            ([other, c], "package-topology"),
        ]
        for pkg, reason in cases:
            r = n0.submitpackage(pkg)
            assert_equal(r["package_msg"], reason)
            assert not r["accepted"]
            assert_equal(n0.getrawmempool(), [])
        # One koinu below the floor.
        r = n0.submitpackage([s, low])
        assert_equal(r["package_msg"], "package-fee-too-low")
        assert_equal(koinu(r["package"]["required_fee"]), required)
        assert_equal(koinu(r["package"]["package_fee"]), required - 1)
        assert_equal(r["package"]["package_size"], ps + cs)
        assert_equal(n0.getrawmempool(), [])
        # A bad child never lets the sweep in; a good child never rescues a bad sweep.
        bad_child = flip_witness(c, 0, 1, 200)
        r = n0.submitpackage([s, bad_child])
        assert r["package_msg"].startswith("child-invalid:"), r
        bad_sweep = flip_witness(s, 1, 0, 200)
        assert_equal(self.txid(bad_sweep), self.txid(s))
        r = n0.submitpackage([bad_sweep, self.child(s, fee + 1000000)])
        assert r["package_msg"].startswith("parent-invalid:"), r
        assert_equal(n0.getrawmempool(), [])
        # Fee rate limit (DOGE/kB of the package) and -maxtxfee for the package.
        r = n0.submitpackage([s, c], Decimal("0.0001"))
        assert_equal(r["package_msg"], "max-fee-exceeded")
        assert_equal(n0.getrawmempool(), [])
        # Exactly at the floor: both enter.
        r = n0.submitpackage([s, c])
        assert r["accepted"], r
        assert_equal(r["package_msg"], "success")
        pkg = r["package"]
        tx_s, tx_c = self.txid(s), self.txid(c)
        assert_equal(pkg["parent_txid"], tx_s)
        assert_equal(pkg["child_txid"], tx_c)
        assert_equal(pkg["parent_fee"], COMMIT_VALUE)
        assert_equal(koinu(pkg["child_fee"]), fee)
        assert_equal(koinu(pkg["package_fee"]), required)
        assert_equal(koinu(pkg["required_fee"]), required)
        assert_equal(pkg["package_size"], ps + cs)
        assert_equal(koinu(pkg["package_feerate"]), required * 1000 // (ps + cs))
        assert_equal(r["replaced-transactions"], [])
        results = r["tx-results"]
        assert_equal(len(results), 2)
        for wtxid, res in results.items():
            assert res["txid"] in (tx_s, tx_c) and not res["already_known"] and "error" not in res, res
        assert_equal(self.mempool(0), {tx_s, tx_c})
        entry = n0.getmempoolentry(tx_c)
        assert_equal(entry["ancestorcount"], 2)
        if "ancestorfees" in entry:
            assert_equal(entry["ancestorfees"], required)  # koinu
        # Again: both known.
        r = n0.submitpackage([s, c])
        assert r["accepted"], r
        assert all(x["already_known"] for x in r["tx-results"].values()), r
        # Another child of the same sweep: a conflict, no replacement.
        r = n0.submitpackage([s, self.child(s, fee + 50000)])
        assert_equal(r["package_msg"], "package-conflict")
        assert_equal(self.mempool(0), {tx_s, tx_c})
        self.check_log_accept(0, tx_s, tx_c)
        # Relay across nodes 1 and 2 with no RPC on them.
        assert self.in_pools([tx_s, tx_c], self.new_nodes())
        self.wait_log(1, "accepted PSTB package %s \\+ %s from peer=\\d+ \\((child|parent) first\\)" % (tx_s, tx_c))
        self.wait_log(2, "accepted PSTB package %s \\+ %s from peer=\\d+ \\((child|parent) first\\)" % (tx_s, tx_c))
        if self.legacy:
            # The old node refuses the sweep for its fee, keeps the child as an
            # orphan, and bans no one.
            time.sleep(1)
            assert tx_s not in self.mempool(3) and tx_c not in self.mempool(3)
            self.check_no_bans()
        print("  submitpackage: threshold %d koinu accepted, threshold-1 rejected; relayed to nodes 1, 2" % fee)

    def check_log_accept(self, i, tx_s, tx_c):
        self.wait_log(i, "PSTB package %s \\+ %s accepted" % (tx_s, tx_c))

    def test_mining_auxpow(self, s):
        n0 = self.nodes[0]
        tx_s = self.txid(s)
        tx_c = [t for t in self.mempool(0) if t != tx_s][0]
        # The template: the sweep first, the child depends on it, fees counted once.
        # Without the segwit rule the template has no witness transactions.
        t = n0.getblocktemplate()
        assert tx_s not in [x["txid"] for x in t["transactions"]]
        t = n0.getblocktemplate({"rules": ["segwit"]})
        ids = [x["txid"] for x in t["transactions"]]
        i_s, i_c = ids.index(tx_s), ids.index(tx_c)
        assert i_s < i_c
        assert_equal(t["transactions"][i_c]["depends"], [i_s + 1])
        fees = sum(x["fee"] for x in t["transactions"])
        entry_s, entry_c = n0.getmempoolentry(tx_s), n0.getmempoolentry(tx_c)
        assert_equal(fees, koinu(entry_s["fee"]) + koinu(entry_c["fee"]))
        # Merge-mined (AuxPoW) block with the package.
        blk = n0.createauxblock(self.dest[0])
        apow = auxpow.computeAuxpowWithChainId(blk["hash"], auxpow.reverseHex(blk["target"]), "98", True)
        assert n0.submitauxblock(blk["hash"], apow)
        sync_blocks(self.nodes)
        b = n0.getblock(n0.getbestblockhash())
        assert b["tx"].index(tx_s) < b["tx"].index(tx_c)
        for i in range(self.num_nodes):
            assert_equal(self.nodes[i].getbestblockhash(), b["hash"])
        for i in self.new_nodes():
            assert_equal(self.nodes[i].getrawmempool(), [])
        print("  getblocktemplate depends ok; AuxPoW block %d holds sweep then child" % b["height"])

    def test_child_first(self, s):
        n0 = self.nodes[0]
        fee, _, _, _ = self.threshold(s)
        c = self.child(s, fee)
        tx_s, tx_c = self.txid(s), self.txid(c)
        peer = self.connect_peer()
        peer.send_tx(c)
        assert tx_c not in self.mempool(1)
        self.wait_log(1, "stored orphan tx %s" % tx_c)
        peer.send_tx(s)
        assert self.in_pools([tx_s, tx_c], [1])
        self.wait_log(1, "accepted PSTB package %s \\+ %s from peer=%d \\(child first\\)" %
                      (tx_s, tx_c, self.peer_id(peer)))
        assert self.in_pools([tx_s, tx_c], self.new_nodes())
        # Parent-only confirmation: the miner leaves the child out.
        n0.prioritisetransaction(tx_c, 0, -COIN)
        self.mine()
        b = n0.getblock(n0.getbestblockhash())
        assert tx_s in b["tx"] and tx_c not in b["tx"], b["tx"]
        for i in self.new_nodes():
            assert_equal(self.mempool(i), {tx_c})
        assert_equal(n0.getmempoolentry(tx_c)["ancestorcount"], 1)
        n0.prioritisetransaction(tx_c, 0, COIN)
        self.mine()
        assert tx_c in n0.getblock(n0.getbestblockhash())["tx"]
        peer.connection.disconnect_node()
        print("  child first over P2P; parent-only confirmation, then the child")

    def test_parent_first(self, s):
        fee, _, _, _ = self.threshold(s)
        c = self.child(s, fee)
        tx_s, tx_c = self.txid(s), self.txid(c)
        p1 = self.connect_peer()
        p2 = self.connect_peer()
        p1.send_tx(s)
        assert tx_s not in self.mempool(1)
        self.wait_log(1, "kept low-fee PSTB parent %s from peer=%d" % (tx_s, self.peer_id(p1)))
        # A kept sweep counts as known: an announcement from another peer
        # does not make node 1 ask for it. An unknown txid does (control).
        control = 0x1234567890abcdef << 64
        now = int(time.time())
        p2.send_message(msg_inv([CInv(1, control), CInv(1, int(tx_s, 16))]))
        p2.sync_with_ping()
        self.nodes[1].setmocktime(now + 10)
        assert wait_until(lambda: control in p2.getdata, timeout=30)
        p2.sync_with_ping()
        assert int(tx_s, 16) not in p2.getdata
        self.nodes[1].setmocktime(0)
        p1.send_tx(c)
        assert self.in_pools([tx_s, tx_c], [1])
        self.wait_log(1, "accepted PSTB package %s \\+ %s from peer=%d \\(parent first\\)" %
                      (tx_s, tx_c, self.peer_id(p1)))
        assert self.in_pools([tx_s, tx_c], self.new_nodes())
        self.mine()
        p1.connection.disconnect_node()
        p2.connection.disconnect_node()
        print("  parent first over P2P; a kept sweep is not asked for again")

    def test_expiry(self, s):
        n1 = self.nodes[1]
        fee, _, _, _ = self.threshold(s)
        c = self.child(s, fee)
        tx_s, tx_c = self.txid(s), self.txid(c)
        peer = self.connect_peer()
        now = int(time.time())
        peer.send_tx(s)
        self.wait_log(1, "kept low-fee PSTB parent %s" % tx_s)
        # 21 minutes later the kept sweep has expired: the next block drops it.
        n1.setmocktime(now + 21 * 60)
        self.mine()
        self.wait_log(1, "dropped low-fee PSTB parent %s" % tx_s)
        peer.send_tx(c)
        assert tx_c not in self.mempool(1)
        self.wait_log(1, "stored orphan tx %s" % tx_c)
        # The orphan child expires too (20 minutes); any new orphan starts the sweep.
        n1.setmocktime(now + 45 * 60)
        orphan = tx_from_hex(c)
        orphan.vin[0].prevout.hash = 0xabcdef
        orphan.wit.vtxinwit = []
        peer.send_message(msg_witness_tx(orphan))
        peer.sync_with_ping()
        self.wait_log(1, "Erased \\d+ orphan tx due to expiration")
        # Now the sweep is kept again (no child), and the child brings it in.
        peer.send_tx(s)
        self.wait_log(1, "kept low-fee PSTB parent %s" % tx_s, count=2)
        assert tx_s not in self.mempool(1)
        peer.send_tx(c)
        assert self.in_pools([tx_s, tx_c], [1])
        self.wait_log(1, "accepted PSTB package %s \\+ %s from peer=\\d+ \\(parent first\\)" % (tx_s, tx_c))
        # A frozen clock 45 minutes ahead also holds back the trickled tx
        # announcements of node 1 for 45 minutes, so node 1 mines them itself.
        n1.setmocktime(0)
        h = self.mine(node=1)[0]
        assert {tx_s, tx_c} <= set(n1.getblock(h)["tx"])
        peer.connection.disconnect_node()
        print("  low-fee parent expiry and orphan expiry")

    def test_peer_limit(self, sweeps):
        peer = self.connect_peer()
        pid = self.peer_id(peer)
        for s in sweeps:
            peer.send_tx(s)
        ids = [self.txid(s) for s in sweeps]
        for t in ids[:10]:
            self.wait_log(1, "kept low-fee PSTB parent %s from peer=%d" % (t, pid))
        self.wait_log(1, "not keeping low-fee PSTB parent %s: peer=%d already has 10" % (ids[10], pid))
        assert not (set(ids) & self.mempool(1))
        peer.connection.disconnect_node()
        self.wait_log(1, "dropped 10 low-fee PSTB parents of peer=%d" % pid)
        # The sweep that was not kept was not put in a reject filter: it still
        # enters with a child (child first).
        fee, _, _, _ = self.threshold(sweeps[10])
        c = self.child(sweeps[10], fee)
        p2 = self.connect_peer()
        p2.send_tx(c)
        p2.send_tx(sweeps[10])
        assert self.in_pools([ids[10], self.txid(c)], self.new_nodes())
        self.mine()
        p2.connection.disconnect_node()
        print("  per-peer limit (10 kept, 11th not), dropped on disconnect, no reject cache")

    def test_serving(self, s):
        """A peer whose fee filter is between the package rate and the child
        rate gets only the child announced. It must still get the sweep on
        getdata (as the missing parent of the child)."""
        fee, required, ps, cs = self.threshold(s)
        c = self.child(s, fee)
        tx_s, tx_c = self.txid(s), self.txid(c)
        package_rate = required * 1000 // (ps + cs)
        child_rate = fee * 1000 // cs
        assert package_rate < child_rate
        filt = (package_rate + child_rate) // 2
        watcher = self.connect_peer(node=2)
        watcher.send_message(msg_feefilter(filt))
        watcher.sync_with_ping()
        r = self.nodes[0].submitpackage([s, c])
        assert r["accepted"], r
        assert self.in_pools([tx_s, tx_c], self.new_nodes())
        assert wait_until(lambda: int(tx_c, 16) in watcher.invs, timeout=60)
        watcher.sync_with_ping()
        assert int(tx_s, 16) not in watcher.invs
        watcher.send_message(msg_getdata([CInv(1 | MSG_WITNESS_FLAG, int(tx_c, 16)),
                                          CInv(1 | MSG_WITNESS_FLAG, int(tx_s, 16))]))
        assert wait_until(lambda: int(tx_s, 16) in watcher.txs and int(tx_c, 16) in watcher.txs, timeout=30)
        assert_equal(watcher.notfound, [])
        self.mine()
        watcher.connection.disconnect_node()
        print("  serving: only the child announced (filter %d koinu/kB), the sweep served on getdata" % filt)

    def test_concurrent_conflict(self, s):
        fee, _, _, _ = self.threshold(s)
        ca, cb = self.child(s, fee), self.child(s, fee + 1000)
        results = {}

        def submit(name, c):
            proxy = get_rpc_proxy(rpc_url(0), 0)
            results[name] = proxy.submitpackage([s, c])

        threads = [threading.Thread(target=submit, args=("a", ca)), threading.Thread(target=submit, args=("b", cb))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        accepted = [k for k, r in results.items() if r["accepted"]]
        assert_equal(len(accepted), 1)
        loser = "b" if accepted == ["a"] else "a"
        assert_equal(results[loser]["package_msg"], "package-conflict")
        winner = ca if accepted == ["a"] else cb
        assert_equal(self.mempool(0), {self.txid(s), self.txid(winner)})
        assert self.in_pools([self.txid(s), self.txid(winner)], self.new_nodes())
        self.mine()
        print("  concurrent conflicting packages: one accepted, the other package-conflict")

    def test_tip_change(self, s):
        fee, _, _, _ = self.threshold(s)
        c = self.child(s, fee)
        tx_s, tx_c = self.txid(s), self.txid(c)
        out = {}

        def submit():
            out["r"] = get_rpc_proxy(rpc_url(0), 0).submitpackage([s, c])

        def mine():
            out["b"] = get_rpc_proxy(rpc_url(0), 0).generatetoaddress(1, self.dest[0])

        threads = [threading.Thread(target=submit), threading.Thread(target=mine)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        sync_blocks(self.nodes)
        assert out["r"]["accepted"], out["r"]
        pool = self.mempool(0)
        mined = set(self.nodes[0].getblock(out["b"][0])["tx"])
        # Either both wait in the mempool or both were mined; never the child alone.
        assert ({tx_s, tx_c} <= pool) or ({tx_s, tx_c} <= mined), (pool, mined)
        assert not (tx_c in pool and tx_s not in pool and tx_s not in mined)
        self.mine()
        for i in self.new_nodes():
            assert_equal(self.nodes[i].getrawmempool(), [])
        print("  package and block at the same time: %s" % ("mined together" if tx_s in mined else "both in mempool"))

    def test_relay_and_block(self, s):
        fee, _, _, _ = self.threshold(s)
        c = self.child(s, fee)
        tx_s, tx_c = self.txid(s), self.txid(c)
        out = {}

        def submit():
            out["r"] = get_rpc_proxy(rpc_url(0), 0).submitpackage([s, c])

        def mine2():
            out["b"] = get_rpc_proxy(rpc_url(2), 2).generatetoaddress(1, self.dest[2])

        threads = [threading.Thread(target=submit), threading.Thread(target=mine2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        sync_blocks(self.nodes)
        assert out["r"]["accepted"], out["r"]
        mined = set(self.nodes[2].getblock(out["b"][0])["tx"])
        if not {tx_s, tx_c} <= mined:
            assert self.in_pools([tx_s, tx_c], self.new_nodes())
        self.mine()
        for i in self.new_nodes():
            assert_equal(self.nodes[i].getrawmempool(), [])
        print("  package relay while node 2 mines: consistent on every node")

    def test_reorg(self, s):
        n0 = self.nodes[0]
        fee, _, _, _ = self.threshold(s)
        c = self.child(s, fee)
        tx_s, tx_c = self.txid(s), self.txid(c)
        assert n0.submitpackage([s, c])["accepted"]
        assert self.in_pools([tx_s, tx_c], self.new_nodes())
        h = self.mine()[0]
        # Disconnect the block on node 0. The disconnect path re-adds with the
        # standalone rules: the sweep alone is below the floor, so both are
        # dropped. Never the child without the sweep. (Only node 0, restarted
        # afterwards: see restart_node0.)
        n0.invalidateblock(h)
        pool = self.mempool(0)
        assert not (tx_c in pool and tx_s not in pool), pool
        assert_equal(tx_s in pool, tx_c in pool)
        both_dropped = tx_s not in pool
        # The package rules admit both again. (Peers that saw them before do
        # not get them announced again: known inventory is not re-sent.)
        r = n0.submitpackage([s, c])
        assert r["accepted"], r
        assert {tx_s, tx_c} <= self.mempool(0)
        n0.reconsiderblock(h)
        sync_blocks(self.nodes)
        n0 = self.restart_node0()
        for i in self.new_nodes():
            assert_equal(self.nodes[i].getrawmempool(), [])
        print("  reorg disconnecting both: %s; re-submitted, then the block came back"
              % ("both dropped" if both_dropped else "both re-added"))

    def test_legacy_peer(self):
        if not self.legacy:
            print("  legacy peer: skipped (LEGACY_DOGECOIND not set)")
            return
        n0, n3 = self.nodes[0], self.nodes[3]
        assert_equal(n3.getbestblockhash(), n0.getbestblockhash())
        # Ordinary transactions still relay to the old node.
        txid = n0.sendp2mr({self.nodes[2].getnewp2mraddress("D")["address"]: Decimal("10")})["txid"]
        assert poll(lambda: txid in self.mempool(3))
        self.mine()
        assert_equal(n3.getbestblockhash(), n0.getbestblockhash())
        assert len(n3.getpeerinfo()) >= 1
        self.check_no_bans()
        print("  legacy peer: synced blocks with every package, got ordinary txs, no bans")

    def test_createpstbcpfp(self, s):
        n0 = self.nodes[0]
        # s was kept and dropped by node 1 in the peer-limit test; it is still unspent.
        tx_s = self.txid(s)
        assert_raises_jsonrpc(-22, None, n0.createpstbcpfp, "zz", 0, 1000)
        assert_raises_jsonrpc(-8, None, n0.createpstbcpfp, s, 1, 1000)
        assert_raises_jsonrpc(-8, None, n0.createpstbcpfp, s, 0, 0)
        assert_raises_jsonrpc(-8, None, n0.createpstbcpfp, s, 0, 1000, {"fee_rate": 0.01})
        assert_raises_jsonrpc(-8, None, n0.createpstbcpfp, s, 0, 1000, {"nope": 1})
        assert_raises_jsonrpc(-8, "consumes", n0.createpstbcpfp, s, 0, koinu(LEGACY_VALUE))
        assert_raises_jsonrpc(-4, "max_fee", n0.createpstbcpfp, s, 0, 5000000, {"max_fee": Decimal("0.01")})
        assert_raises_jsonrpc(-8, "too low", n0.createpstbcpfp, s, 0, 1000)
        # Not this wallet's output: node 1 has no key for it.
        assert_raises_jsonrpc(-4, "not owned", self.nodes[1].createpstbcpfp, s, 0, 1000000)
        fee, required, ps, cs = self.threshold(s)
        r = n0.createpstbcpfp(s, 0, 0, {"fee_rate": Decimal("0.001")})
        for k in ("hex", "txid", "parent_txid", "package", "child_fee_koinu", "package_fee_koinu", "package_vsize",
                  "package_koinu_per_kvb", "parent_fee", "child_fee", "package_fee", "package_size",
                  "package_feerate", "required_fee", "total_migration_cost", "node_accepts", "submit"):
            assert k in r, (k, r)
        assert r["node_accepts"], r
        assert_equal(r["parent_txid"], tx_s)
        assert_equal(r["package"][0], s)
        assert_equal(r["parent_fee"], COMMIT_VALUE)
        assert r["child_fee_koinu"] >= fee, (r["child_fee_koinu"], fee)
        assert_equal(r["package_fee_koinu"], koinu(COMMIT_VALUE) + r["child_fee_koinu"])
        assert_equal(r["total_migration_cost"], r["package_fee"])
        assert_equal(n0.getrawmempool(), [])  # nothing is sent
        r2 = n0.createpstbcpfp(s, 0, fee)
        assert r2["node_accepts"] and r2["child_fee_koinu"] == fee, r2
        res = n0.submitpackage(r2["package"])
        assert res["accepted"], res
        assert self.in_pools([tx_s, r2["txid"]], self.new_nodes())
        # With the sweep in the mempool, a child is a normal transaction.
        self.mine()
        print("  createpstbcpfp: fee_rate and explicit fee, checks, submitpackage of its result")

    def test_restart_and_dynamic_fee(self, s9, s10):
        n0 = self.nodes[0]
        # Mature P2MR coinbase coins for the fillers (60 confirmations).
        while n0.getblockcount() < 240:
            self.mine(min(50, 240 - n0.getblockcount()))
        fee, required, _, _ = self.threshold(s9)
        c9 = self.child(s9, fee)
        t9 = [self.txid(s9), self.txid(c9)]
        assert n0.submitpackage([s9, c9])["accepted"]
        # Nodes 0 and 1 only: node 1 still holds back its announcements after
        # the mock clock of test_expiry (see there), so node 2 gets them late.
        assert self.in_pools(t9, [0, 1])
        # Restart: mempool.dat holds a sweep below the floor and its child.
        stop_node(n0, 0)
        self.nodes[0] = n0 = start_node(0, self.options.tmpdir, self.node_args(0) +
                                        ["-maxmempool=1", "-limitdescendantsize=25"])
        assert poll(lambda: set(t9) <= self.mempool(0)), n0.getrawmempool()
        # The sweep alone fails (counted), then comes in with its child.
        self.wait_log(0, "PSTB package %s \\+ %s accepted" % (t9[0], t9[1]))
        self.wait_log(0, "Imported mempool transactions from disk: 1 successes, 1 failed")
        print("  restart: the package came back from mempool.dat")
        # Fill the 1 MB mempool (node 0 is alone now). The package has the
        # lowest fee rate: it is evicted as a whole, and the mempool minimum
        # fee rises above the relay fee.
        utxos = sorted([u for u in n0.listp2mrunspent() if u["confirmations"] >= 60 and u["amount"] > 100],
                       key=lambda u: -u["confirmations"])
        script = utxos[0]["scriptPubKey"]
        fillers = []
        relay = koinu(n0.getnetworkinfo()["relayfee"])
        for i, u in enumerate(utxos[:60]):
            if koinu(n0.getmempoolinfo()["mempoolminfee"]) > relay:
                break
            tx = CTransaction()
            from test_framework.mininode import COutPoint, CTxIn, CTxOut
            tx.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"]), b"", 0xffffffff)]
            outs = 450
            value = koinu(Decimal("0.01"))
            fee_i = koinu(Decimal("0.05")) * (i + 2)  # 0.002+ DOGE/kB, above the package rate
            tx.vout = [CTxOut(value, hex_str_to_bytes(script)) for _ in range(outs)]
            tx.vout.append(CTxOut(koinu(u["amount"]) - outs * value - fee_i, hex_str_to_bytes(script)))
            signed = n0.signrawtransaction(bytes_to_hex_str(tx.serialize_without_witness()))
            assert signed["complete"], signed
            fillers.append(n0.sendrawtransaction(signed["hex"]))
        minfee = koinu(n0.getmempoolinfo()["mempoolminfee"])
        assert minfee > relay, (minfee, relay, len(fillers))
        pool = self.mempool(0)
        assert t9[0] not in pool and t9[1] not in pool, "package not evicted"
        print("  %d fillers: package evicted as a whole; mempool min fee %s DOGE/kB" % (len(fillers), doge(minfee)))
        # The floor is now the mempool minimum: a child at the relay floor is
        # too little, a child at the new floor is enough.
        ps = n0.decoderawtransaction(s10)["vsize"]
        cs = n0.decoderawtransaction(self.child(s10, 1000000))["vsize"]
        relay_child = relay * (ps + cs) // 1000 - koinu(COMMIT_VALUE)
        r = n0.submitpackage([s10, self.child(s10, relay_child)])
        assert_equal(r["package_msg"], "package-fee-too-low")
        dyn_required = minfee * (ps + cs) // 1000
        assert_equal(koinu(r["package"]["required_fee"]), dyn_required)
        r = n0.submitpackage([s10, self.child(s10, dyn_required - koinu(COMMIT_VALUE) - 1)])
        assert_equal(r["package_msg"], "package-fee-too-low")
        c10 = self.child(s10, dyn_required - koinu(COMMIT_VALUE))
        r = n0.submitpackage([s10, c10])
        assert r["accepted"], r
        assert {self.txid(s10), self.txid(c10)} <= self.mempool(0)
        print("  dynamic mempool minimum fee: required %d koinu (relay floor would be %d)"
              % (dyn_required, relay * (ps + cs) // 1000))


if __name__ == '__main__':
    PSTBPackageTest().main()
