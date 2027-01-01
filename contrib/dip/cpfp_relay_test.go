//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// Package relay between DogeGo and Core (interop cases 51 to 60).
//
// Unless a test says otherwise: default relay policy (0.001 DOGE/kB), each
// sweep pays 1 koinu (far below its floor), the child pays so that the
// package pays 0.02 DOGE/kB (above -blockmintxfee, so normal mining selects
// it), and the migration keys are test keys, so the test signs the children.

// xpLowPlan is an "ext" plan whose sweep pays 1 koinu.
func xpLowPlan(t *testing.T, name string, signer *Node) *xpPlan {
	t.Helper()
	p := xpGoPlan(t, name, "ext", signer, pstbFunding, 6*coin, 4*coin)
	p.output = 10*coin + pstbFunding - 1
	return p
}

type xpPkg struct {
	name       string
	pid, cid   string
	child      *wire.Tx
	parentFee  int64
	childFee   int64
	childValue int64
}

// xpSubmitPlan signs a child for p at rate koinu/kB, submits the package on
// origin and checks the result.
func xpSubmitPlan(t *testing.T, p *xpPlan, origin *Node, rate int64) xpPkg {
	t.Helper()
	child := xpExtChildAtRate(t, p, rate)
	fee := p.sweep.Vout[0].Value - child.Vout[0].Value
	res := xpSubmit(t, origin, p.sweepHex, TxHex(child))
	sum := xpExpectSuccess(t, origin, res, p.parentFee(), fee)
	k := xpPkg{name: p.name, pid: p.pid(), cid: TxIDHex(child), child: child, parentFee: p.parentFee(), childFee: fee, childValue: child.Vout[0].Value}
	t.Logf("%s: submitpackage on %s accepted sweep %s + child %s (fee %s DOGE, %d vB, required %s DOGE)",
		p.name, xpName(origin), k.pid, k.cid, xpDOGE(xpKoinu(sum["package_fee"])), xpInt(sum["package_size"]), xpDOGE(xpKoinu(sum["required_fee"])))
	return k
}

// xpExpectConfirmed checks on every node that both transactions of each
// package are confirmed (child output unspent with its value, sweep output
// spent) and not in the mempool.
func xpExpectConfirmed(t *testing.T, f *Framework, pkgs []xpPkg, nodes ...*Node) {
	t.Helper()
	for _, n := range nodes {
		for _, k := range pkgs {
			xpWaitGone(t, f, n, k.pid, k.cid)
			out := getTxOut(t, n, k.cid, 0, false)
			if out == nil || int64(out.Value*1e8+0.5) != k.childValue || out.Confirmations < 1 || getTxOut(t, n, k.pid, 0, false) != nil {
				t.Fatalf("%s: package %s not confirmed (child output %v)", xpName(n), k.name, out)
			}
		}
	}
}

// TestCoreCPFPRelayDirections covers interop cases 51 to 56. For each case
// only the listed links exist, so the package can only travel that way:
//
//	51 Go -> Go, 52 Go -> Core, 53 Core -> Go, 54 Core -> Core,
//	55 Go -> Core -> Go, 56 Core -> Go -> Core.
//
// At the end a DogeGo AuxPoW block and a Core AuxPoW block confirm all six
// packages, and all four nodes accept both blocks.
func TestCoreCPFPRelayDirections(t *testing.T) {
	f := New(t)
	g1 := xpGo(f, 0)
	g2 := xpGo(f, 0)
	c1 := xpCore(f, "", 0)
	c2 := xpCore(f, "", 0)
	all := []*Node{g1, g2, c1, c2}
	for _, n := range all[1:] {
		xpLink(f, n, g1)
	}
	plans := map[int]*xpPlan{}
	var list []*xpPlan
	for i := 51; i <= 56; i++ {
		plans[i] = xpLowPlan(t, fmt.Sprintf("IOP-%d", i), g1)
		list = append(list, plans[i])
	}
	xpChain(t, f, g1, all, list...)
	xpCheckRelayFee(t, map[*Node]int64{g1: xpDefaultRelay, g2: xpDefaultRelay, c1: xpDefaultRelay, c2: xpDefaultRelay})
	// The sweeps alone are below the floor on every node. They spend only
	// 10 DOGE, so their coin age priority is below Core's free threshold
	// and Core's sendrawtransaction refuses them too ("insufficient
	// priority"); compare the 1,000 DOGE sweep of the end-to-end test.
	for _, p := range list {
		for _, n := range all {
			_, err := n.SendRawTransaction(p.sweepHex)
			if err == nil || !xpFeeFloorReason(err.Error()) {
				t.Fatalf("%s sweep %s alone: %v", xpName(n), p.name, err)
			}
			if p == list[0] {
				t.Logf("%s sendrawtransaction sweep alone: %v", xpName(n), err)
			}
		}
	}
	type relayCase struct {
		id       int
		origin   *Node
		links    [][2]*Node
		receiver []*Node
	}
	cases := []relayCase{
		{51, g1, [][2]*Node{{g2, g1}}, []*Node{g2}},
		{52, g1, [][2]*Node{{c1, g1}}, []*Node{c1}},
		{53, c1, [][2]*Node{{g1, c1}}, []*Node{g1}},
		{54, c1, [][2]*Node{{c2, c1}}, []*Node{c2}},
		{55, g1, [][2]*Node{{c1, g1}, {g2, c1}}, []*Node{c1, g2}},
		{56, c1, [][2]*Node{{g1, c1}, {c2, g1}}, []*Node{g1, c2}},
	}
	var pkgs []xpPkg
	for _, rc := range cases {
		xpUnlinkAll(t, f, all...)
		for _, l := range rc.links {
			xpLink(f, l[0], l[1])
		}
		start := time.Now()
		k := xpSubmitPlan(t, plans[rc.id], rc.origin, 2*xpRaisedRelay)
		pkgs = append(pkgs, k)
		for _, r := range rc.receiver {
			xpWaitBoth(t, f, r, k.pid, k.cid, xpRelayWait)
			t.Logf("IOP-%d: %s has sweep and child %s after submitpackage on %s", rc.id, xpName(r), time.Since(start).Round(time.Millisecond), xpName(rc.origin))
		}
		for _, n := range all {
			xpNoBans(t, n)
		}
	}

	// Confirm everything: DogeGo mines first (AuxPoW), then Core.
	xpUnlinkAll(t, f, all...)
	for _, n := range all[1:] {
		xpLink(f, n, g1)
	}
	dest := newP2MRAddr(t, g1, "D", false)
	g1.GenerateAuxPow(1, dest)
	xpSync(t, f, all...)
	mineCore(t, c1, dest)
	xpSync(t, f, all...)
	xpExpectConfirmed(t, f, pkgs, all...)
	for _, h := range []int64{130, 131} {
		b := blockAt(t, c1, h)
		t.Logf("block %d %s (%d txs) accepted by all four nodes", h, b.Hash, len(b.Tx))
	}
}

// TestCoreCPFPCrossWallet covers interop cases 57 and 58:
//
//	57 DogeGo submitpackage with a sweep and child made by the Core wallet
//	   (pstbprepare, pstbrelease, createpstbcpfp);
//	58 Core submitpackage with a sweep and child made by DogeGo
//	   (createpstbrecord, createpstbsweep, createpstbcpfp).
//
// Policy as in the end-to-end test: -minrelaytxfee=0.01 DOGE/kB on both
// nodes and commitments of 0.001 DOGE (the hard dust limit).
func TestCoreCPFPCrossWallet(t *testing.T) {
	f := New(t)
	g := xpGo(f, xpRaisedRelay)
	c := xpCore(f, "", xpRaisedRelay)
	xpLink(f, c, g)
	p57 := xpCorePlan(t, "IOP-57", c, xpHardDust, 50*coin, 30*coin)
	p58 := xpGoPlan(t, "IOP-58", "go", g, xpHardDust, 50*coin, 30*coin)
	xpChain(t, f, g, []*Node{g, c}, p57, p58)
	xpCheckRelayFee(t, map[*Node]int64{g: xpRaisedRelay, c: xpRaisedRelay})
	for _, p := range []*xpPlan{p57, p58} {
		if floor := xpFeeFor(xpRaisedRelay, xpVsize(t, p.sweep)); p.parentFee() >= floor {
			t.Fatalf("%s sweep fee %d not below floor %d", p.name, p.parentFee(), floor)
		}
		// The sweep alone is refused over P2P by both nodes (Core relay:
		// fLimitFree=true, net_processing.cpp:2012, validation.cpp:803-826 at e979efe06).
		// Not over sendrawtransaction: Core admits these sweeps there
		// (fLimitFree=false, rpc/rawtransaction.cpp:934; 80 old DOGE give a
		// priority above AllowFree, txmempool.h:47-57, validation.cpp:803-805),
		// see TestCoreCPFPE2E* and TestCoreCPFPSweepAloneRPC.
		for _, n := range []*Node{g, c} {
			xpP2PAlone(t, n, p.sweep, p.name+" sweep alone")
		}
	}

	child57, w57 := xpWalletChild(t, p57, c, 2*xpRaisedRelay)
	t.Logf("IOP-57 Core createpstbcpfp: %s", xpJSON(w57))
	res := xpSubmit(t, g, p57.sweepHex, TxHex(child57))
	t.Logf("IOP-57 DogeGo submitpackage: %s", xpJSON(res))
	fee57 := xpInt(w57["child_fee_koinu"])
	xpExpectSuccess(t, g, res, p57.parentFee(), fee57)
	k57 := xpPkg{name: "IOP-57", pid: p57.pid(), cid: TxIDHex(child57), childValue: child57.Vout[0].Value}
	xpWaitBoth(t, f, c, k57.pid, k57.cid, xpRelayWait)
	t.Logf("IOP-57 Core got the package back over P2P")

	child58, w58 := xpWalletChild(t, p58, g, 2*xpRaisedRelay)
	t.Logf("IOP-58 DogeGo createpstbcpfp: %s", xpJSON(w58))
	res = xpSubmit(t, c, p58.sweepHex, TxHex(child58))
	t.Logf("IOP-58 Core submitpackage: %s", xpJSON(res))
	xpExpectSuccess(t, c, res, p58.parentFee(), xpInt(w58["child_fee_koinu"]))
	k58 := xpPkg{name: "IOP-58", pid: p58.pid(), cid: TxIDHex(child58), childValue: child58.Vout[0].Value}
	xpWaitBoth(t, f, g, k58.pid, k58.cid, xpRelayWait)
	t.Logf("IOP-58 DogeGo got the package over P2P")

	dest := newP2MRAddr(t, g, "D", false)
	mineCore(t, c, dest)
	xpSync(t, f, g, c)
	xpExpectMinedInOrder(t, 130, k57.pid, k57.cid, g, c)
	xpExpectMinedInOrder(t, 130, k58.pid, k58.cid, g, c)
	xpExpectConfirmed(t, f, []xpPkg{k57, k58}, g, c)
	var unspent []map[string]any
	c.Call(&unspent, "listp2mrunspent")
	found := false
	for _, u := range unspent {
		if u["txid"] == k57.cid && xpKoinu(u["amount"]) == k57.childValue {
			found = true
		}
	}
	if !found {
		t.Fatalf("Core wallet does not list its migrated coin %s", k57.cid)
	}
	t.Logf("block 130 %s: both packages, accepted by DogeGo and Core", c.BestBlockHash())
}

// TestCoreCPFPFeePolicies covers interop case 59: nodes with different
// -minrelaytxfee. G1 and C1 use the default (0.001 DOGE/kB), G3 and C3 use
// 0.01 DOGE/kB. Low packages pay 0.005 DOGE/kB (enough for G1 and C1 only),
// high packages pay 0.02 DOGE/kB. G1 and C1 are each linked to G3 and C3,
// not to each other. The high packages reach the strict nodes, the low ones
// never do, and nobody is punished for a fee-only rejection.
func TestCoreCPFPFeePolicies(t *testing.T) {
	f := New(t)
	g1 := xpGo(f, 0)
	c1 := xpCore(f, "", 0)
	g3 := xpGo(f, xpRaisedRelay)
	c3 := xpCore(f, "", xpRaisedRelay)
	all := []*Node{g1, c1, g3, c3}
	for _, n := range all[1:] {
		xpLink(f, n, g1)
	}
	lowG, highG := xpLowPlan(t, "IOP-59-low-go", g1), xpLowPlan(t, "IOP-59-high-go", g1)
	lowC, highC := xpLowPlan(t, "IOP-59-low-core", g1), xpLowPlan(t, "IOP-59-high-core", g1)
	xpChain(t, f, g1, all, lowG, highG, lowC, highC)
	xpCheckRelayFee(t, map[*Node]int64{g1: xpDefaultRelay, c1: xpDefaultRelay, g3: xpRaisedRelay, c3: xpRaisedRelay})
	xpUnlinkAll(t, f, all...)
	for _, l := range [][2]*Node{{g3, g1}, {c3, g1}, {g3, c1}, {c3, c1}} {
		xpLink(f, l[0], l[1])
	}

	// The strict nodes refuse a low package given to them directly, with
	// the same required fee and size.
	low := xpExtChildAtRate(t, lowG, 5*xpDefaultRelay)
	var req, size []int64
	for _, n := range []*Node{g3, c3} {
		res := xpSubmit(t, n, lowG.sweepHex, TxHex(low))
		t.Logf("IOP-59 low package on strict %s: %s", xpName(n), xpJSON(res))
		if res["accepted"] != false || !strings.Contains(res["package_msg"].(string), "fee") {
			t.Fatalf("strict %s: %s", xpName(n), xpJSON(res))
		}
		if s, ok := res["package"].(map[string]any); ok && s["required_fee"] != nil {
			req, size = append(req, xpKoinu(s["required_fee"])), append(size, xpInt(s["package_size"]))
		}
		xpNever(t, n, 0, lowG.pid(), TxIDHex(low))
	}
	if len(req) == 2 && (req[0] != req[1] || size[0] != size[1]) {
		t.Fatalf("strict nodes disagree: required %v size %v", req, size)
	}

	kLowG := xpSubmitPlan(t, lowG, g1, 5*xpDefaultRelay)
	kLowC := xpSubmitPlan(t, lowC, c1, 5*xpDefaultRelay)
	start := time.Now()
	kHighG := xpSubmitPlan(t, highG, g1, 2*xpRaisedRelay)
	kHighC := xpSubmitPlan(t, highC, c1, 2*xpRaisedRelay)
	for _, n := range []*Node{g3, c3} {
		for _, k := range []xpPkg{kHighG, kHighC} {
			xpWaitBoth(t, f, n, k.pid, k.cid, xpRelayWait)
		}
		t.Logf("IOP-59 strict %s has both high packages %s after submission", xpName(n), time.Since(start).Round(time.Millisecond))
	}
	for _, n := range []*Node{g3, c3} {
		xpNever(t, n, 10*time.Second, kLowG.pid, kLowG.cid, kLowC.pid, kLowC.cid)
	}
	for _, n := range all {
		xpNoBans(t, n)
		if n.PeerCount() != 2 {
			t.Fatalf("%s has %d peers, want 2", xpName(n), n.PeerCount())
		}
	}
	for _, n := range []*Node{g1, c1} {
		for _, k := range []xpPkg{kLowG, kLowC} {
			m := xpMempool(t, n)
			t.Logf("IOP-59 %s holds low package %s: sweep %v child %v", xpName(n), k.name, m[k.pid], m[k.cid])
		}
		t.Logf("IOP-59 %s feefilter/package log: %s", xpName(n), strings.Join(xpLogLines(n, "feefilter"), " | "))
	}

	// A strict DogeGo node mines the high packages; everybody follows.
	dest := newP2MRAddr(t, g1, "D", false)
	g3.GenerateAuxPow(1, dest)
	xpSync(t, f, all...)
	xpExpectConfirmed(t, f, []xpPkg{kHighG, kHighC}, all...)
	t.Logf("block 130 %s by strict DogeGo: high packages confirmed on all nodes", g3.BestBlockHash())
}

// xpLegacyBin returns a Core binary with the pushed PSTB code and no package
// support: CORE_LEGACY_BIN, or wt-newb or wt-base next to the CORE_BIN tree.
func xpLegacyBin(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("CORE_LEGACY_BIN"); b != "" {
		return b
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(os.Getenv("CORE_BIN"))))
	for _, d := range []string{"wt-newb", "wt-base"} {
		b := filepath.Join(root, d, "src", "dogecoind")
		if st, err := os.Stat(b); err == nil && !st.IsDir() {
			return b
		}
	}
	t.Skip("no legacy Core binary: set CORE_LEGACY_BIN")
	return ""
}

// TestCoreCPFPLegacyPeer covers interop case 60: a Core node without
// package support (the pushed PSTB code) next to package-capable DogeGo and
// Core nodes, in a triangle. The legacy node rejects the sweep for its fee
// and drops the child; it must not ban or be banned, and the capable nodes
// relay the packages to each other. The legacy node then accepts the block
// that contains both packages.
func TestCoreCPFPLegacyPeer(t *testing.T) {
	legacy := xpLegacyBin(t)
	f := New(t)
	g := xpGo(f, 0)
	c := xpCore(f, "", 0)
	l := xpCore(f, legacy, 0)
	all := []*Node{g, c, l}
	xpLink(f, c, g)
	xpLink(f, l, g)
	if err := l.RPC.Call(nil, "submitpackage", []string{"00", "00"}); err == nil || !strings.Contains(err.Error(), "ethod not found") {
		t.Fatalf("legacy node has submitpackage? %v", err)
	}
	t.Logf("IOP-60 legacy Core %s (%s) has no submitpackage", xpName(l), legacy)
	pa, pb := xpLowPlan(t, "IOP-60-go", g), xpLowPlan(t, "IOP-60-core", g)
	xpChain(t, f, g, all, pa, pb)
	xpUnlinkAll(t, f, all...)
	xpLink(f, g, l)
	xpLink(f, c, l)
	xpLink(f, c, g)

	start := time.Now()
	ka := xpSubmitPlan(t, pa, g, 2*xpRaisedRelay)
	xpWaitBoth(t, f, c, ka.pid, ka.cid, xpRelayWait)
	t.Logf("IOP-60 capable Core got the DogeGo package after %s", time.Since(start).Round(time.Millisecond))
	start = time.Now()
	kb := xpSubmitPlan(t, pb, c, 2*xpRaisedRelay)
	xpWaitBoth(t, f, g, kb.pid, kb.cid, xpRelayWait)
	t.Logf("IOP-60 DogeGo got the Core package after %s", time.Since(start).Round(time.Millisecond))
	xpNever(t, l, 15*time.Second, ka.pid, ka.cid, kb.pid, kb.cid)
	for _, n := range all {
		xpNoBans(t, n)
		if n.PeerCount() != 2 {
			t.Fatalf("%s has %d peers, want 2", xpName(n), n.PeerCount())
		}
	}
	t.Logf("IOP-60 legacy node: no package in its mempool, no bans on any node, all links up")

	dest := newP2MRAddr(t, g, "D", false)
	mineCore(t, c, dest)
	xpSync(t, f, all...)
	xpExpectConfirmed(t, f, []xpPkg{ka, kb}, all...)
	xpExpectMinedInOrder(t, 130, ka.pid, ka.cid, all...)
	xpExpectMinedInOrder(t, 130, kb.pid, kb.cid, all...)
	t.Logf("IOP-60 block 130 %s with both packages accepted by DogeGo, Core and legacy Core", c.BestBlockHash())
}

// TestCoreCPFPRawPeerOrders sends packages from a scripted P2P peer (only
// tx messages) to a DogeGo node and to a Core node, in both orders:
//
//	parent first: the sweep alone is kept out of the mempool (low-fee
//	  parent cache), a child one koinu below the package fee is rejected,
//	  then the right child brings both in;
//	child first: the child waits as an orphan, then the sweep brings both in.
//
// The peer is never punished, and the other implementation gets both
// transactions over its normal link.
func TestCoreCPFPRawPeerOrders(t *testing.T) {
	f := New(t)
	g := xpGo(f, 0)
	c := xpCore(f, "", 0)
	xpLink(f, c, g)
	plans := map[*Node][2]*xpPlan{}
	var list []*xpPlan
	for _, n := range []*Node{g, c} {
		pf, cf := xpLowPlan(t, "RAW-parent-first-"+xpName(n), g), xpLowPlan(t, "RAW-child-first-"+xpName(n), g)
		plans[n] = [2]*xpPlan{pf, cf}
		list = append(list, pf, cf)
	}
	xpChain(t, f, g, []*Node{g, c}, list...)
	rate := 2 * xpRaisedRelay
	for _, n := range []*Node{g, c} {
		other := g
		if n == g {
			other = c
		}
		pf, cf := plans[n][0], plans[n][1]

		// Parent first.
		peer := xpDial(t, n)
		peer.sendTx(pf.sweep)
		xpNever(t, n, 2*time.Second, pf.pid())
		good := xpExtChildAtRate(t, pf, rate)
		size := xpVsize(t, pf.sweep) + xpVsize(t, good)
		low := xpExtChild(t, pf, xpFeeFor(xpDefaultRelay, size)-pf.parentFee()-1)
		peer.sendTx(low)
		xpNever(t, n, 3*time.Second, pf.pid(), TxIDHex(low))
		if s := peer.banscore(); s != 0 {
			t.Fatalf("%s: peer ban score %v after a package one koinu below the floor", xpName(n), s)
		}
		t.Logf("RAW %s parent first: sweep kept out, child one koinu short rejected (%s); log: %s", xpName(n),
			strings.Join(peer.rejectsFor(TxIDHex(low)), "; "), strings.Join(xpLogLines(n, pf.pid()), " | "))
		peer.sendTx(good)
		xpWaitBoth(t, f, n, pf.pid(), TxIDHex(good), 15*time.Second)
		xpWaitBoth(t, f, other, pf.pid(), TxIDHex(good), xpRelayWait)
		t.Logf("RAW %s parent first: package accepted, %s got it over P2P", xpName(n), xpName(other))

		// Child first.
		child := xpExtChildAtRate(t, cf, rate)
		peer.sendTx(child)
		xpNever(t, n, 2*time.Second, cf.pid(), TxIDHex(child))
		peer.sendTx(cf.sweep)
		xpWaitBoth(t, f, n, cf.pid(), TxIDHex(child), 15*time.Second)
		xpWaitBoth(t, f, other, cf.pid(), TxIDHex(child), xpRelayWait)
		if !peer.connected() || peer.banscore() != 0 {
			t.Fatalf("%s punished the raw peer (score %v)", xpName(n), peer.banscore())
		}
		t.Logf("RAW %s child first: package accepted, %s got it over P2P", xpName(n), xpName(other))
		peer.close()
	}
	dest := newP2MRAddr(t, g, "D", false)
	g.GenerateAuxPow(1, dest)
	xpSync(t, f, g, c)
	for _, p := range list {
		if o := xpBlockIndex(t, c, 130, p.pid()); o[0] < 1 {
			t.Fatalf("%s not mined", p.name)
		}
	}
	t.Logf("block 130 %s confirms all four packages on both nodes", g.BestBlockHash())
}
