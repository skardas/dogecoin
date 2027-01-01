//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

// Shared helpers for the PSTB CPFP and package relay tests between DogeGo
// and Dogecoin Core (cpfp_*_test.go). Every name starts with "xp" so it
// cannot clash with helpers of the DogeGo regtest package.
//
// The chain: P2MR at 117, PSTB preparation at 118, mandatory PSTB at 130.
// A Go node (the builder) mines the chain. Legacy coins are paid at 102,
// commitments confirm at 119, the tip stops at 129, so every sweep is valid
// for the next block (130). Each plan has its own legacy coins and its own
// commitment, so one chain holds many independent packages.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"dogego/chain"
	"dogego/node"
	"dogego/wire"
)

var xpHeights = []string{"-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130"}

const (
	// Default relay policy of both implementations: 0.001 DOGE/kB.
	xpDefaultRelay = int64(100_000)
	// RECOMMENDED_MIN_TX_FEE: 0.01 DOGE/kB, ten times the default relay fee
	// and equal to the default -blockmintxfee of both implementations.
	xpRaisedRelay = int64(1_000_000)
	// -harddustlimit default: the smallest standard output value.
	xpHardDust = int64(100_000)
	// Core announces transactions on a Poisson timer (5 s average to inbound
	// peers); see waitCoreRelay. Every relay wait in these tests uses 60 s.
	xpRelayWait = 60 * time.Second
)

// xpGo starts a DogeGo node. relay is -minrelaytxfee in koinu/kB (0: default).
func xpGo(f *Framework, relay int64) *Node {
	f.T.Helper()
	conf := map[string]any{}
	if relay > 0 {
		conf["minrelaytxfee"] = relay
	}
	n := f.AddNode(NodeOptions{ExtraArgs: append(append([]string{}, xpHeights...), "-acceptnonstdtxn=false"), Conf: conf})
	n.Start()
	return n
}

// xpCoreLauncher returns the launcher for a Core binary: the shared
// core-node.sh for CORE_BIN, or a small script (in the test directory) that
// runs core-node.sh with another binary.
func xpCoreLauncher(f *Framework, bin string) string {
	f.T.Helper()
	launcher := os.Getenv("CORE_LAUNCHER")
	if launcher == "" {
		f.T.Fatal("CORE_LAUNCHER is not set")
	}
	if bin == "" {
		return launcher
	}
	path := filepath.Join(f.Root, fmt.Sprintf("core-launcher-%d.sh", len(f.Nodes)))
	script := fmt.Sprintf("#!/bin/sh\nCORE_BIN=%q exec %q \"$@\"\n", bin, launcher)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		f.T.Fatal(err)
	}
	return path
}

// xpCore starts a Core node. bin "" means CORE_BIN. relay is -minrelaytxfee
// in koinu/kB (0: default). core-node.sh only passes the heights, so the
// relay fee goes into dogecoin.conf in the data directory.
func xpCore(f *Framework, bin string, relay int64) *Node {
	f.T.Helper()
	launcher := xpCoreLauncher(f, bin)
	old := f.bin
	defer func() { f.bin = old }()
	f.bin = launcher
	n := f.AddNode(NodeOptions{ExtraArgs: append([]string{}, xpHeights...)})
	if err := os.MkdirAll(n.DataDir, 0o700); err != nil {
		f.T.Fatal(err)
	}
	conf := "keypool=20\n"
	if relay > 0 {
		conf += fmt.Sprintf("minrelaytxfee=%s\n", xpDOGE(relay))
	}
	if err := os.WriteFile(filepath.Join(n.DataDir, "dogecoin.conf"), []byte(conf), 0o600); err != nil {
		f.T.Fatal(err)
	}
	xpLaunchers[n] = launcher
	n.Start()
	return n
}

// xpLaunchers maps each Core node to its launcher (tests run one at a time).
var xpLaunchers = map[*Node]string{}

func xpIsCore(n *Node) bool { return xpLaunchers[n] != "" }

// xpRestart stops and starts a node with the same options.
func xpRestart(t *testing.T, n *Node) {
	t.Helper()
	n.Stop()
	if l := xpLaunchers[n]; l != "" {
		old := n.f.bin
		defer func() { n.f.bin = old }()
		n.f.bin = l
	}
	n.Start()
}

func xpName(n *Node) string {
	if xpIsCore(n) {
		return fmt.Sprintf("Core node%d", n.Index)
	}
	return fmt.Sprintf("Go node%d", n.Index)
}

// xpDOGE formats koinu as a DOGE string with 8 decimals.
func xpDOGE(k int64) string {
	sign := ""
	if k < 0 {
		sign, k = "-", -k
	}
	return fmt.Sprintf("%s%d.%08d", sign, k/coin, k%coin)
}

// xpKoinu converts a JSON DOGE amount to koinu.
func xpKoinu(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(math.Round(x * 1e8))
	case json.Number:
		f, _ := x.Float64()
		return int64(math.Round(f * 1e8))
	}
	return -1
}

func xpInt(v any) int64 {
	if x, ok := v.(float64); ok {
		return int64(x)
	}
	return -1
}

func xpJSON(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// xpVsize is the virtual size of tx: (3*stripped + total + 3) / 4.
func xpVsize(t *testing.T, tx *wire.Tx) int64 {
	t.Helper()
	full, err := tx.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return (3*int64(len(tx.SerializeForHash())) + int64(len(full)) + 3) / 4
}

// xpFeeFor is CFeeRate(rate).GetFee(size): floor, at least 1 koinu.
func xpFeeFor(rate, size int64) int64 {
	fee := rate * size / 1000
	if fee == 0 && rate > 0 {
		fee = 1
	}
	return fee
}

// ---- links between nodes ----

// xpUnlinkAll disconnects every peer of every node and waits until no node
// has a peer left.
func xpUnlinkAll(t *testing.T, f *Framework, nodes ...*Node) {
	t.Helper()
	for _, n := range nodes {
		var peers []map[string]any
		if err := n.RPC.Call(&peers, "getpeerinfo"); err != nil {
			t.Fatalf("%s getpeerinfo: %v", xpName(n), err)
		}
		for _, p := range peers {
			addr, _ := p["addr"].(string)
			_ = n.RPC.Call(nil, "addnode", addr, "remove")
			_ = n.RPC.Call(nil, "disconnectnode", addr)
		}
	}
	f.WaitFor("no node has a peer", DefaultTimeout, func() bool {
		for _, n := range nodes {
			var c int
			if err := n.RPC.Call(&c, "getconnectioncount"); err != nil || c != 0 {
				return false
			}
		}
		return true
	})
}

// xpLink connects a to b (a dials b).
func xpLink(f *Framework, a, b *Node) {
	f.T.Helper()
	f.ConnectNodes(a, b)
	f.T.Logf("link %s -> %s", xpName(a), xpName(b))
}

// xpSync waits until all nodes have the builder's tip. Core nodes that were
// disconnected get the missing blocks by submitblock.
func xpSync(t *testing.T, f *Framework, nodes ...*Node) {
	t.Helper()
	f.SyncBlocks(nodes...)
	t.Logf("shared tip %d %s", nodes[0].BlockCount(), nodes[0].BestBlockHash())
}

// ---- mempool checks ----

func xpMempool(t *testing.T, n *Node) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, id := range n.RawMempool() {
		out[id] = true
	}
	return out
}

// xpWaitBoth waits (bounded) until n holds both txids.
func xpWaitBoth(t *testing.T, f *Framework, n *Node, parent, child string, d time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	f.WaitFor(fmt.Sprintf("%s mempool has %s and %s", xpName(n), parent, child), d, func() bool {
		m := xpMempool(t, n)
		return m[parent] && m[child]
	})
	return time.Since(start)
}

// xpWaitGone waits (bounded) until n holds neither txid.
func xpWaitGone(t *testing.T, f *Framework, n *Node, ids ...string) {
	t.Helper()
	f.WaitFor(fmt.Sprintf("%s mempool without %v", xpName(n), ids), DefaultTimeout, func() bool {
		m := xpMempool(t, n)
		for _, id := range ids {
			if m[id] {
				return false
			}
		}
		return true
	})
}

// xpNever checks for d that n never holds any of the txids.
func xpNever(t *testing.T, n *Node, d time.Duration, ids ...string) {
	t.Helper()
	end := time.Now().Add(d)
	for {
		m := xpMempool(t, n)
		for _, id := range ids {
			if m[id] {
				t.Fatalf("%s unexpectedly has %s", xpName(n), id)
			}
		}
		if time.Now().After(end) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// xpPeers returns getpeerinfo of n.
func xpPeers(t *testing.T, n *Node) []map[string]any {
	t.Helper()
	var peers []map[string]any
	n.Call(&peers, "getpeerinfo")
	return peers
}

// xpNoBans checks that n banned nobody and that every peer has a zero ban score.
func xpNoBans(t *testing.T, n *Node) {
	t.Helper()
	var banned []map[string]any
	n.Call(&banned, "listbanned")
	if len(banned) != 0 {
		t.Fatalf("%s banned peers: %v", xpName(n), banned)
	}
	for _, p := range xpPeers(t, n) {
		if s, ok := p["banscore"].(float64); ok && s != 0 {
			t.Fatalf("%s gives peer %v ban score %v", xpName(n), p["addr"], s)
		}
	}
}

// xpLogLines returns the lines of n's log that contain s (at most 8).
func xpLogLines(n *Node, s string) []string {
	var out []string
	for _, path := range []string{n.logPath, filepath.Join(n.ChainDir(), "debug.log")} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, s) && len(out) < 8 {
				out = append(out, strings.TrimSpace(line))
			}
		}
	}
	return out
}

// xpFeeFloorReason reports whether err is a standalone fee floor rejection
// (Core: "mempool min fee not met", "insufficient priority",
// "rate limited free transaction"; DogeGo uses the same strings).
func xpFeeFloorReason(s string) bool {
	for _, r := range []string{"mempool min fee not met", "insufficient priority", "rate limited free transaction", "min relay fee not met", "insufficient fee"} {
		if strings.Contains(s, r) {
			return true
		}
	}
	return false
}

// ---- RPC wrappers ----

// xpSubmit calls submitpackage and returns the full result.
func xpSubmit(t *testing.T, n *Node, pkg ...string) map[string]any {
	t.Helper()
	var res map[string]any
	if err := n.RPC.Call(&res, "submitpackage", pkg); err != nil {
		t.Fatalf("%s submitpackage: %v", xpName(n), err)
	}
	return res
}

func xpSummary(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	s, ok := res["package"].(map[string]any)
	if !ok {
		t.Fatalf("submitpackage result without a package summary: %s", xpJSON(res))
	}
	return s
}

// xpExpectSuccess checks a successful submitpackage result against the
// spec keys and the known fees.
func xpExpectSuccess(t *testing.T, n *Node, res map[string]any, parentFee, childFee int64) map[string]any {
	t.Helper()
	sum := xpSummary(t, res)
	if res["package_msg"] != "success" || res["accepted"] != true {
		t.Fatalf("%s submitpackage failed: %s", xpName(n), xpJSON(res))
	}
	fee, size := xpKoinu(sum["package_fee"]), xpInt(sum["package_size"])
	if xpKoinu(sum["parent_fee"]) != parentFee || xpKoinu(sum["child_fee"]) != childFee || fee != parentFee+childFee || size <= 0 {
		t.Fatalf("%s package summary: want parent fee %d child fee %d: %s", xpName(n), parentFee, childFee, xpJSON(sum))
	}
	if rate := xpKoinu(sum["package_feerate"]); rate != fee*1000/size {
		t.Fatalf("%s package_feerate %d koinu/kB, want %d", xpName(n), rate, fee*1000/size)
	}
	if req, ok := sum["required_fee"]; ok && xpKoinu(req) > fee {
		t.Fatalf("%s accepted below required_fee: %s", xpName(n), xpJSON(sum))
	}
	if r, ok := res["replaced-transactions"].([]any); !ok || len(r) != 0 {
		t.Fatalf("%s replaced-transactions: %v", xpName(n), res["replaced-transactions"])
	}
	rows, _ := res["tx-results"].(map[string]any)
	if len(rows) != 2 {
		t.Fatalf("%s tx-results: %s", xpName(n), xpJSON(res))
	}
	return sum
}

// xpEntryFee returns the mempool fee of txid on n (getmempoolentry).
func xpEntryFee(t *testing.T, n *Node, txid string) int64 {
	t.Helper()
	var e map[string]any
	n.Call(&e, "getmempoolentry", txid)
	if v, ok := e["fee"]; ok {
		return xpKoinu(v)
	}
	if fees, ok := e["fees"].(map[string]any); ok {
		return xpKoinu(fees["base"])
	}
	t.Fatalf("%s getmempoolentry %s: no fee: %v", xpName(n), txid, e)
	return 0
}

// xpRelayFee returns getmempoolinfo.minrelaytxfee of n in koinu/kB.
func xpRelayFee(t *testing.T, n *Node) int64 {
	t.Helper()
	var info map[string]any
	n.Call(&info, "getmempoolinfo")
	if v, ok := info["minrelaytxfee"]; ok {
		return xpKoinu(v)
	}
	// Core 1.14 reports the relay fee in getnetworkinfo only.
	n.Call(&info, "getnetworkinfo")
	return xpKoinu(info["relayfee"])
}

// xpCheckRelayFee logs and checks the relay fee policy of every node.
func xpCheckRelayFee(t *testing.T, want map[*Node]int64) {
	t.Helper()
	for n, w := range want {
		got := xpRelayFee(t, n)
		t.Logf("policy: %s -minrelaytxfee %s DOGE/kB", xpName(n), xpDOGE(got))
		if got != w {
			t.Fatalf("%s relay fee %d koinu/kB, want %d", xpName(n), got, w)
		}
	}
}

// xpBlockIndex returns the position of each txid in block h (-1 if absent).
func xpBlockIndex(t *testing.T, n *Node, h int64, ids ...string) []int {
	t.Helper()
	txs := blockAt(t, n, h).Tx
	out := make([]int, len(ids))
	for i, id := range ids {
		out[i] = -1
		for j, x := range txs {
			if x == id {
				out[i] = j
			}
		}
	}
	return out
}

// xpExpectMinedInOrder checks that block h on every node has the parent
// directly or indirectly before the child.
func xpExpectMinedInOrder(t *testing.T, h int64, parent, child string, nodes ...*Node) string {
	t.Helper()
	hash := ""
	for _, n := range nodes {
		o := xpBlockIndex(t, n, h, parent, child)
		if o[0] < 1 || o[1] <= o[0] {
			t.Fatalf("%s block %d: parent at %d, child at %d", xpName(n), h, o[0], o[1])
		}
		var bh string
		n.Call(&bh, "getblockhash", h)
		if hash != "" && bh != hash {
			t.Fatalf("block %d differs: %s vs %s", h, hash, bh)
		}
		hash = bh
	}
	return hash
}

// xpCoinbaseValue returns the total coinbase output of block h (Core node
// with -txindex).
func xpCoinbaseValue(t *testing.T, c *Node, h int64) int64 {
	t.Helper()
	b := blockAt(t, c, h)
	var tx struct {
		Vout []struct {
			Value float64 `json:"value"`
		} `json:"vout"`
	}
	c.Call(&tx, "getrawtransaction", b.Tx[0], 1)
	var sum int64
	for _, o := range tx.Vout {
		sum += int64(math.Round(o.Value * 1e8))
	}
	return sum
}

// xpTemplateDepends checks that getblocktemplate on n lists the child with
// the parent in depends (indexes are 1-based), parent before child.
func xpTemplateDepends(t *testing.T, n *Node, parent, child string) {
	t.Helper()
	var tmpl struct {
		Transactions []struct {
			TxID    string  `json:"txid"`
			Hash    string  `json:"hash"`
			Depends []int64 `json:"depends"`
			Fee     float64 `json:"fee"`
		} `json:"transactions"`
	}
	n.Call(&tmpl, "getblocktemplate", map[string]any{"rules": []string{"segwit"}})
	pi, ci := -1, -1
	for i, tx := range tmpl.Transactions {
		id := tx.TxID
		if id == "" {
			id = tx.Hash
		}
		switch id {
		case parent:
			pi = i
		case child:
			ci = i
		}
	}
	if pi < 0 || ci < 0 || ci < pi {
		t.Fatalf("%s template: parent at %d, child at %d: %+v", xpName(n), pi, ci, tmpl.Transactions)
	}
	dep := tmpl.Transactions[ci].Depends
	if len(dep) != 1 || dep[0] != int64(pi+1) {
		t.Fatalf("%s template: child depends %v, want [%d]", xpName(n), dep, pi+1)
	}
	t.Logf("%s getblocktemplate: parent #%d, child #%d depends %v", xpName(n), pi+1, ci+1, dep)
}

// ---- plans ----

// xpPlan is one PSTB migration: legacy coins, a commitment and the sweep.
type xpPlan struct {
	name   string
	legacy []Output // legacy coins (paid at 102)
	keys   []*Key   // keys of the legacy coins (Go plans)
	commit int64    // commitment value in koinu
	// output overrides the sweep output value (koinu); 0 means all legacy coins.
	output int64

	// kind: "go" (wallet key of a DogeGo node), "ext" (key held by the
	// test, the child is signed here) or "core" (Core wallet).
	kind   string
	signer *Node
	key    *P2MRKey

	legacyTx  *wire.Tx
	legacyOut []uint32
	inputs    []map[string]any
	rec       map[string]any // DogeGo record
	corePlan  map[string]any // Core pstbprepare result
	spk       []byte         // commitment scriptPubKey
	commitTx  *wire.Tx
	commitOut uint32

	sweepHex string
	sweep    *wire.Tx
}

func (p *xpPlan) legacyTotal() int64 {
	var s int64
	for _, o := range p.legacy {
		s += o.Value
	}
	return s
}

// parentFee is the sweep fee: the legacy coins plus the commitment minus
// the one output.
func (p *xpPlan) parentFee() int64 {
	return p.legacyTotal() + p.commit - p.sweep.Vout[0].Value
}

func (p *xpPlan) pid() string { return TxIDHex(p.sweep) }

var xpKeySeq = 300

// xpGoPlan: legacy coins of deterministic keys (values in koinu), one
// compressed and one uncompressed key, the migration key in signer's
// wallet (kind "go") or held by the test (kind "ext").
func xpGoPlan(t *testing.T, name, kind string, signer *Node, commit int64, values ...int64) *xpPlan {
	t.Helper()
	xpKeySeq += 3
	a, b := DeterministicKey(xpKeySeq), uncompressedKey(t, xpKeySeq+1)
	p := &xpPlan{name: name, kind: kind, signer: signer, commit: commit}
	for i, v := range values {
		k := a
		if i%2 == 1 {
			k = b
		}
		p.legacy = append(p.legacy, Output{Value: v, PkScript: k.PkScript()})
		p.keys = append(p.keys, k)
	}
	if kind == "ext" {
		p.key = mustKey(t, "B", xpKeySeq+2)
	}
	return p
}

// xpCorePlan: legacy coins at new addresses of the Core wallet on signer.
func xpCorePlan(t *testing.T, name string, signer *Node, commit int64, values ...int64) *xpPlan {
	t.Helper()
	p := &xpPlan{name: name, kind: "core", signer: signer, commit: commit}
	for _, v := range values {
		var addr string
		signer.Call(&addr, "getnewaddress")
		spk, err := P2PKHScript(addr)
		if err != nil {
			t.Fatal(err)
		}
		p.legacy = append(p.legacy, Output{Value: v, PkScript: spk})
	}
	return p
}

func (p *xpPlan) wifs() []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range p.keys {
		if !seen[k.WIF] {
			seen[k.WIF] = true
			out = append(out, k.WIF)
		}
	}
	return out
}

// xpChain builds the shared chain on the Go builder b and prepares all plans:
// legacy coins at 102, records at 118, commitments at 119, sweeps at tip 129.
// Every node in nodes must be linked (directly or not) to b.
func xpChain(t *testing.T, f *Framework, b *Node, nodes []*Node, plans ...*xpPlan) *Key {
	t.Helper()
	return xpChainHook(t, f, b, nodes, nodes, nil, plans...)
}

// xpChainHook is xpChain with a hook that runs at height 118 (after all of
// early are synced, before the commitments) and a separate list of nodes
// that must follow the chain up to 129.
func xpChainHook(t *testing.T, f *Framework, b *Node, early, late []*Node, hook func(), plans ...*xpPlan) *Key {
	t.Helper()
	miner := DeterministicKey(1)
	generatePSTBFunding(b, miner.Address)
	var outs []Output
	for _, p := range plans {
		for range p.legacy {
			p.legacyOut = append(p.legacyOut, uint32(len(outs)))
			outs = append(outs, p.legacy[len(p.legacyOut)-1])
		}
	}
	legacy := fundOutputs(t, b, 1, miner, outs)
	mineOK(t, b, []*wire.Tx{legacy}, BlockOptions{})
	toHeight(t, b, 118, miner.Address)
	xpSync(t, f, early...)
	if hook != nil {
		hook()
	}
	lid := TxIDHex(legacy)
	for _, p := range plans {
		p.legacyTx = legacy
		for _, v := range p.legacyOut {
			p.inputs = append(p.inputs, outRef(lid, v))
		}
		switch p.kind {
		case "go", "ext":
			var addr string
			var ext *P2MRKey
			if p.kind == "go" {
				addr = newP2MRAddr(t, p.signer, "B", true)
			} else {
				addr, ext = p.key.Address(), p.key
			}
			var outputs map[string]any
			if p.output != 0 {
				outputs = map[string]any{addr: float64(p.output) / 1e8}
			}
			p.rec = signFundedPlan(t, p.signer, p.inputs, p.wifs(), addr, outputs, ext, p.commit)
			spk, err := hexDecode(p.rec["scriptPubKey"].(string))
			if err != nil {
				t.Fatal(err)
			}
			p.spk = spk
		case "core":
			var refs []string
			for _, v := range p.legacyOut {
				refs = append(refs, fmt.Sprintf("%s:%d", lid, v))
			}
			var res map[string]any
			p.signer.Call(&res, "pstbprepare", refs, json.Number(xpDOGE(p.commit)))
			p.corePlan = res
			spk, err := hexDecode(res["scriptPubKey"].(string))
			if err != nil {
				t.Fatal(err)
			}
			p.spk = spk
		}
	}
	var couts []Output
	for i, p := range plans {
		p.commitOut = uint32(i)
		couts = append(couts, Output{Value: p.commit, PkScript: p.spk})
	}
	ctx := fundOutputs(t, b, 2, miner, couts)
	mineOK(t, b, []*wire.Tx{ctx}, BlockOptions{}) // 119
	toHeight(t, b, 129, miner.Address)
	xpSync(t, f, late...)
	for _, p := range plans {
		p.commitTx = ctx
		xpSignSweep(t, p)
		if p.output == 0 && p.sweep.Vout[0].Value != p.legacyTotal() {
			t.Fatalf("plan %s: sweep output %d, legacy %d", p.name, p.sweep.Vout[0].Value, p.legacyTotal())
		}
		t.Logf("plan %s (%s on %s): legacy %s DOGE in %d coins, commitment %s DOGE at %s:%d, sweep %s fee %s DOGE vsize %d",
			p.name, p.kind, xpName(p.signer), xpDOGE(p.legacyTotal()), len(p.legacy), xpDOGE(p.commit), TxIDHex(ctx), p.commitOut,
			p.pid(), xpDOGE(p.parentFee()), xpVsize(t, p.sweep))
	}
	return miner
}

// xpSignSweep signs the sweep of p for the next block.
func xpSignSweep(t *testing.T, p *xpPlan) {
	t.Helper()
	cid := TxIDHex(p.commitTx)
	switch p.kind {
	case "go", "ext":
		var anchor map[string]any
		p.signer.Call(&anchor, "getpstbanchor", map[string]any{"txid": cid, "vout": p.commitOut, "record": p.rec["record"]})
		var ext *P2MRKey
		opts := map[string]any{"offline": true}
		if p.kind == "ext" {
			ext = p.key
			opts["stateless"] = true
		}
		res, err := signSweepForTest(t, p.signer, p.inputs, nil, p.wifs(), anchor["anchor"], opts, ext)
		if err != nil {
			t.Fatalf("plan %s createpstbsweep: %v", p.name, err)
		}
		p.sweepHex = res["hex"].(string)
	case "core":
		var res map[string]any
		p.signer.Call(&res, "pstbrelease", p.corePlan["plan"], fmt.Sprintf("%s:%d", cid, p.commitOut))
		if res["ready"] != true {
			t.Fatalf("plan %s: pstbrelease not ready: %v", p.name, res)
		}
		p.sweepHex = res["hex"].(string)
	}
	p.sweep = decodeTx(t, p.sweepHex)
	if len(p.sweep.Vout) != 1 {
		t.Fatalf("plan %s: sweep with %d outputs", p.name, len(p.sweep.Vout))
	}
}

// xpExtChild signs a child for an "ext" plan that pays fee koinu.
func xpExtChild(t *testing.T, p *xpPlan, fee int64) *wire.Tx {
	t.Helper()
	if p.key == nil {
		t.Fatalf("plan %s has no test key", p.name)
	}
	out := Output{Value: p.sweep.Vout[0].Value - fee, PkScript: p.key.PkScript()}
	return spendP2MR(t, []Prev{prevOf(p.sweep, 0)}, []*P2MRKey{p.key}, []Output{out})
}

// xpExtChildAtRate signs a child so that the package pays rate koinu/kB of
// its virtual size (rounded up).
func xpExtChildAtRate(t *testing.T, p *xpPlan, rate int64) *wire.Tx {
	t.Helper()
	child := xpExtChild(t, p, coin/100)
	size := xpVsize(t, p.sweep) + xpVsize(t, child)
	fee := (rate*size+999)/1000 - p.parentFee()
	return xpExtChild(t, p, fee)
}

// xpWalletChild asks the wallet of p.signer (createpstbcpfp, same positional
// arguments on both implementations) for a child so that the package pays
// about rate koinu/kB. It returns the child and the wallet's full result.
func xpWalletChild(t *testing.T, p *xpPlan, n *Node, rate int64) (*wire.Tx, map[string]any) {
	t.Helper()
	var probe map[string]any
	if err := n.RPC.Call(&probe, "createpstbcpfp", p.sweepHex, 0, coin/10); err != nil {
		t.Fatalf("%s createpstbcpfp (probe): %v", xpName(n), err)
	}
	size := xpInt(probe["package_vsize"])
	if size <= 0 {
		t.Fatalf("%s createpstbcpfp: no package_vsize: %s", xpName(n), xpJSON(probe))
	}
	fee := (rate*size+999)/1000 - p.parentFee()
	var res map[string]any
	if err := n.RPC.Call(&res, "createpstbcpfp", p.sweepHex, 0, fee); err != nil {
		t.Fatalf("%s createpstbcpfp fee %d: %v", xpName(n), fee, err)
	}
	pkg, _ := res["package"].([]any)
	if len(pkg) != 2 || pkg[0] != p.sweepHex || xpInt(res["child_fee_koinu"]) != fee {
		t.Fatalf("%s createpstbcpfp: %s", xpName(n), xpJSON(res))
	}
	if b, ok := res["broadcast"]; ok && b != false {
		t.Fatalf("%s createpstbcpfp broadcast: %v", xpName(n), b)
	}
	return decodeTx(t, pkg[1].(string)), res
}

func hexDecode(s string) ([]byte, error) {
	b := make([]byte, len(s)/2)
	for i := range b {
		var v byte
		for j := 0; j < 2; j++ {
			c := s[2*i+j]
			switch {
			case c >= '0' && c <= '9':
				v = v<<4 | (c - '0')
			case c >= 'a' && c <= 'f':
				v = v<<4 | (c - 'a' + 10)
			case c >= 'A' && c <= 'F':
				v = v<<4 | (c - 'A' + 10)
			default:
				return nil, fmt.Errorf("bad hex %q", s)
			}
		}
		b[i] = v
	}
	return b, nil
}

// ---- a scripted P2P peer ----

// xpPeer is a raw P2P connection: it sends tx messages, answers pings and
// records reject messages. It uses only existing message types.
type xpPeer struct {
	t       *testing.T
	n       *Node
	conn    net.Conn
	magic   [4]byte
	wmu     sync.Mutex
	mu      sync.Mutex
	rejects []string
	done    chan struct{}
}

func xpDial(t *testing.T, n *Node) *xpPeer {
	t.Helper()
	conn, err := net.DialTimeout("tcp", n.P2PAddr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	p := regtestParams()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := node.Handshake(ctx, conn, p, "/xp-cpfp:1/", p.NodeNetwork|chain.ServiceWitness); err != nil {
		t.Fatalf("raw peer handshake with %s: %v", xpName(n), err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	rp := &xpPeer{t: t, n: n, conn: conn, magic: p.Magic, done: make(chan struct{})}
	go rp.loop()
	t.Cleanup(rp.close)
	return rp
}

func (p *xpPeer) write(cmd string, pl []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return wire.WriteMessage(p.conn, p.magic, cmd, pl)
}

func xpVarStr(b []byte) (string, []byte) {
	if len(b) == 0 {
		return "", nil
	}
	n := int(b[0])
	b = b[1:]
	if n > len(b) {
		n = len(b)
	}
	return string(b[:n]), b[n:]
}

func (p *xpPeer) loop() {
	defer close(p.done)
	for {
		cmd, pl, err := wire.ReadMessage(p.conn, p.magic)
		if err != nil {
			return
		}
		switch cmd {
		case "ping":
			_ = p.write("pong", pl)
		case "reject":
			msg, rest := xpVarStr(pl)
			code := byte(0)
			if len(rest) > 0 {
				code, rest = rest[0], rest[1:]
			}
			reason, rest := xpVarStr(rest)
			hash := ""
			if len(rest) >= 32 {
				h := make([]byte, 32)
				for i := 0; i < 32; i++ {
					h[i] = rest[31-i]
				}
				hash = fmt.Sprintf("%x", h)
			}
			p.mu.Lock()
			p.rejects = append(p.rejects, fmt.Sprintf("reject %s code 0x%02x %q %s", msg, code, reason, hash))
			p.mu.Unlock()
		}
	}
}

func (p *xpPeer) sendTx(tx *wire.Tx) {
	p.t.Helper()
	raw, err := tx.Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	if err := p.write("tx", raw); err != nil {
		p.t.Fatal(err)
	}
}

// rejectsFor returns the reject messages received for txid.
func (p *xpPeer) rejectsFor(txid string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, r := range p.rejects {
		if strings.HasSuffix(r, txid) {
			out = append(out, r)
		}
	}
	return out
}

// connected reports whether the node still lists this peer.
func (p *xpPeer) connected() bool {
	addr := p.conn.LocalAddr().String()
	var peers []map[string]any
	if err := p.n.RPC.Call(&peers, "getpeerinfo"); err != nil {
		return false
	}
	for _, q := range peers {
		if q["addr"] == addr {
			return true
		}
	}
	return false
}

// banscore returns the node's ban score for this peer (-1 if not listed).
func (p *xpPeer) banscore() float64 {
	addr := p.conn.LocalAddr().String()
	var peers []map[string]any
	if err := p.n.RPC.Call(&peers, "getpeerinfo"); err != nil {
		return -1
	}
	for _, q := range peers {
		if q["addr"] == addr {
			s, _ := q["banscore"].(float64)
			return s
		}
	}
	return -1
}

// close disconnects and waits until the node no longer lists the peer.
func (p *xpPeer) close() {
	addr := p.conn.LocalAddr().String()
	_ = p.conn.Close()
	<-p.done
	_ = WaitFor(15*time.Second, func() bool {
		var peers []map[string]any
		if err := p.n.RPC.Call(&peers, "getpeerinfo"); err != nil {
			return true
		}
		for _, q := range peers {
			if q["addr"] == addr {
				return false
			}
		}
		return true
	})
}
