//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"strings"
	"sync"
	"testing"
	"time"

	"dogego/wire"
)

// Mining and recovery of PSTB packages across the two implementations.
// Default relay policy; sweeps pay 1 koinu; children bring the package to
// 0.02 DOGE/kB so that normal mining (-blockmintxfee 0.01 DOGE/kB) takes it.

// TestCoreCPFPMiningCrossValidation:
//
//	XC-template getblocktemplate on both lists the child with depends = [parent]
//	XC-order a block with the child before the parent is invalid on both
//	MR-63 Core AuxPoW mining (createauxblock) of a DogeGo package, DogeGo validates
//	MR-64 DogeGo AuxPoW mining of a Core package, Core validates
//	XC-parent-only parent-only confirmation: the child stays in both mempools and is mined next
//	XC-race package relay racing a block that confirms both
//	XC-restart restart with the package in the mempool (Core mempool.dat, DogeGo persistence)
func TestCoreCPFPMiningCrossValidation(t *testing.T) {
	f := New(t)
	g := xpGo(f, 0)
	c := xpCore(f, "", 0)
	xpLink(f, c, g)
	var plans []*xpPlan
	for _, n := range []string{"MR-63", "MR-64", "XC-parent-only", "XC-race", "XC-restart"} {
		plans = append(plans, xpLowPlan(t, n, g))
	}
	xpChain(t, f, g, []*Node{g, c}, plans...)
	dest := newP2MRAddr(t, g, "D", false)
	rate := 2 * xpRaisedRelay

	// XC-template, XC-order, MR-63: a DogeGo package mined by Core.
	k := xpSubmitPlan(t, plans[0], g, rate)
	xpWaitBoth(t, f, c, k.pid, k.cid, xpRelayWait)
	xpTemplateDepends(t, c, k.pid, k.cid)
	xpTemplateDepends(t, g, k.pid, k.cid)
	rejectAux(t, g, c, []*wire.Tx{k.child, plans[0].sweep}, BlockOptions{}, "XC-order child before parent")
	mineCore(t, c, dest)
	xpSync(t, f, g, c)
	h := xpExpectMinedInOrder(t, 130, k.pid, k.cid, g, c)
	xpExpectConfirmed(t, f, []xpPkg{k}, g, c)
	t.Logf("MR-63 Core AuxPoW block 130 %s with DogeGo package %s + %s, accepted by DogeGo", h, k.pid, k.cid)

	// MR-64: a Core package mined by DogeGo.
	k = xpSubmitPlan(t, plans[1], c, rate)
	xpWaitBoth(t, f, g, k.pid, k.cid, xpRelayWait)
	xpTemplateDepends(t, g, k.pid, k.cid)
	xpTemplateDepends(t, c, k.pid, k.cid)
	g.GenerateAuxPow(1, dest)
	xpSync(t, f, g, c)
	h = xpExpectMinedInOrder(t, 131, k.pid, k.cid, g, c)
	for _, n := range []*Node{g, c} {
		if blockAt(t, n, 131).Version&0x100 == 0 {
			t.Fatalf("%s block 131 is not AuxPoW", xpName(n))
		}
	}
	xpExpectConfirmed(t, f, []xpPkg{k}, g, c)
	t.Logf("MR-64 DogeGo AuxPoW block 131 %s with Core package %s + %s, accepted by Core", h, k.pid, k.cid)

	// XC-parent-only: parent-only confirmation.
	k = xpSubmitPlan(t, plans[2], g, rate)
	xpWaitBoth(t, f, c, k.pid, k.cid, xpRelayWait)
	block := auxCandidate(t, g, []*wire.Tx{plans[2].sweep}, BlockOptions{})
	// Each node gets the same bytes; the second may already have the block
	// from the first ("duplicate").
	for _, n := range []*Node{c, g} {
		if why, err := SubmitBlock(n, block); err != nil || (why != "" && why != "duplicate") {
			t.Fatalf("%s rejected the parent-only block: %q %v", xpName(n), why, err)
		}
	}
	xpSync(t, f, g, c)
	for _, n := range []*Node{g, c} {
		xpWaitGone(t, f, n, k.pid)
		f.WaitFor(xpName(n)+" keeps the child", DefaultTimeout, func() bool { return xpMempool(t, n)[k.cid] })
		if fee := xpEntryFee(t, n, k.cid); fee != k.childFee {
			t.Fatalf("%s child fee %d after parent confirmation", xpName(n), fee)
		}
	}
	t.Logf("XC-parent-only block 132 %s has only the sweep; both nodes keep the child %s", g.BestBlockHash(), k.cid)
	mineCore(t, c, dest)
	xpSync(t, f, g, c)
	if !inBlock(t, g, 133, k.cid) || !inBlock(t, c, 133, k.cid) {
		t.Fatal("XC-parent-only child not mined in 133")
	}
	xpExpectConfirmed(t, f, []xpPkg{k}, g, c)

	// XC-race: submitpackage on DogeGo races a block on Core that has both.
	child := xpExtChildAtRate(t, plans[3], rate)
	pid, cid := plans[3].pid(), TxIDHex(child)
	block = auxCandidate(t, c, []*wire.Tx{plans[3].sweep, child}, BlockOptions{})
	var wg sync.WaitGroup
	var raceRes map[string]any
	var raceErr error
	var why string
	wg.Add(2)
	go func() {
		defer wg.Done()
		raceErr = g.RPC.Call(&raceRes, "submitpackage", []string{plans[3].sweepHex, TxHex(child)})
	}()
	go func() {
		defer wg.Done()
		why, _ = SubmitBlock(c, block)
	}()
	wg.Wait()
	if why != "" {
		t.Fatalf("XC-race Core rejected the block: %q", why)
	}
	t.Logf("XC-race racing submitpackage on DogeGo: err %v result %s", raceErr, xpJSON(raceRes))
	xpSync(t, f, g, c)
	xpExpectMinedInOrder(t, 134, pid, cid, g, c)
	for _, n := range []*Node{g, c} {
		xpWaitGone(t, f, n, pid, cid)
		xpNever(t, n, 3*time.Second, pid, cid)
	}
	t.Logf("XC-race block 134 %s confirms the pair; no copy left in either mempool", g.BestBlockHash())

	// XC-restart: restart each node with the package in its mempool.
	k = xpSubmitPlan(t, plans[4], g, rate)
	xpWaitBoth(t, f, c, k.pid, k.cid, xpRelayWait)
	for _, n := range []*Node{c, g} {
		xpRestart(t, n)
		xpLink(f, c, g)
		var m map[string]bool
		_ = WaitFor(15*time.Second, func() bool { m = xpMempool(t, n); return m[k.pid] && m[k.cid] })
		switch {
		case m[k.pid] && m[k.cid]:
			t.Logf("XC-restart %s kept sweep and child across the restart", xpName(n))
		case !m[k.pid] && !m[k.cid]:
			t.Logf("XC-restart FINDING: %s dropped both sweep and child at restart (no partial package); log: %v", xpName(n), xpLogLines(n, k.pid))
		default:
			t.Fatalf("XC-restart %s restored a partial package: sweep %v child %v", xpName(n), m[k.pid], m[k.cid])
		}
	}
	for _, n := range []*Node{g, c} {
		m := xpMempool(t, n)
		if !m[k.pid] {
			res := xpSubmit(t, n, plans[4].sweepHex, TxHex(k.child))
			t.Logf("XC-restart resubmit on %s: %s", xpName(n), res["package_msg"])
		}
	}
	g.GenerateAuxPow(1, dest)
	xpSync(t, f, g, c)
	xpExpectMinedInOrder(t, 135, k.pid, k.cid, g, c)
	xpExpectConfirmed(t, f, []xpPkg{k}, g, c)
	t.Logf("XC-restart block 135 %s confirms the package on both", g.BestBlockHash())
}

// TestCoreCPFPReorgLifecycle:
//
//	XC-reorg a reorg disconnects the block with the package: each node ends with
//	      both sweep and child or with neither (never a partial package),
//	      and the package is mined again on the new chain
//	XC-immature a reorg to a branch where the commitment confirmed later makes the
//	      sweep immature: both leave every mempool, submitpackage is refused,
//	      and after maturity the package is accepted, relayed and mined
//
// Node x forks at 129 (for XC-reorg), node y forks at 118 and confirms the
// same commitment transaction at 126 instead of 119 (for XC-immature).
func TestCoreCPFPReorgLifecycle(t *testing.T) {
	f := New(t)
	g := xpGo(f, 0)
	c := xpCore(f, "", 0)
	x := xpGo(f, 0)
	y := xpGo(f, 0)
	for _, n := range []*Node{c, x, y} {
		xpLink(f, n, g)
	}
	r1, r2 := xpLowPlan(t, "XC-reorg", g), xpLowPlan(t, "XC-immature", g)
	miner := xpChainHook(t, f, g, []*Node{g, c, x, y}, []*Node{g, c, x}, func() { disconnectPair(f, y, g) }, r1, r2)
	disconnectPair(f, x, g)
	dest := newP2MRAddr(t, g, "D", false)
	rate := 2 * xpRaisedRelay

	// XC-reorg
	k1 := xpSubmitPlan(t, r1, g, rate)
	xpWaitBoth(t, f, c, k1.pid, k1.cid, xpRelayWait)
	g.GenerateAuxPow(1, dest)
	xpSync(t, f, g, c)
	old := xpExpectMinedInOrder(t, 130, k1.pid, k1.cid, g, c)
	x.Generate(2, dest)
	xpLink(f, x, g)
	xpLink(f, x, c)
	xpSync(t, f, g, c, x)
	if g.BlockCount() != 131 {
		t.Fatalf("XC-reorg height %d after the reorg", g.BlockCount())
	}
	t.Logf("XC-reorg block 130 %s replaced by x's branch, tip 131 %s", old, g.BestBlockHash())
	state := map[*Node]bool{}
	for _, n := range []*Node{g, c} {
		var m map[string]bool
		_ = WaitFor(20*time.Second, func() bool { m = xpMempool(t, n); return m[k1.pid] && m[k1.cid] })
		state[n] = m[k1.pid]
		switch {
		case m[k1.pid] && m[k1.cid]:
			t.Logf("XC-reorg %s re-admitted sweep and child after the reorg", xpName(n))
		case !m[k1.pid] && !m[k1.cid]:
			t.Logf("XC-reorg FINDING: %s dropped both sweep and child after the reorg (allowed: no partial package); log: %s",
				xpName(n), strings.Join(xpLogLines(n, k1.pid), " | "))
		default:
			t.Fatalf("XC-reorg %s has a partial package after the reorg: sweep %v child %v", xpName(n), m[k1.pid], m[k1.cid])
		}
	}
	if state[g] != state[c] {
		t.Logf("XC-reorg GO-FINDING: after the reorg DogeGo has the package = %v, Core (reference) = %v", state[g], state[c])
	}
	if !xpMempool(t, c)[k1.pid] {
		xpExpectSuccess(t, c, xpSubmit(t, c, r1.sweepHex, TxHex(k1.child)), k1.parentFee, k1.childFee)
	}
	mineCore(t, c, dest)
	xpSync(t, f, g, c, x)
	xpExpectMinedInOrder(t, 132, k1.pid, k1.cid, g, c, x)
	t.Logf("XC-reorg mined again by Core at 132 %s", c.BestBlockHash())

	// XC-immature
	k2 := xpSubmitPlan(t, r2, c, rate)
	xpWaitBoth(t, f, g, k2.pid, k2.cid, xpRelayWait)
	y.Generate(7, miner.Address) // 125
	mineOK(t, y, []*wire.Tx{r2.commitTx}, BlockOptions{})
	y.Generate(3, miner.Address) // 129
	y.Generate(4, dest)          // 133 > 132; the sweep needs 136 here
	xpLink(f, y, g)
	xpLink(f, y, c)
	xpSync(t, f, g, c, x, y)
	if g.BlockCount() != 133 || !inBlock(t, g, 126, TxIDHex(r2.commitTx)) {
		t.Fatalf("XC-immature reorg: height %d", g.BlockCount())
	}
	t.Logf("XC-immature reorg to y's branch: commitment at 126, tip 133 %s", g.BestBlockHash())
	immature := map[*Node]map[string]any{}
	for _, n := range []*Node{g, c} {
		xpWaitGone(t, f, n, k1.pid, k1.cid, k2.pid, k2.cid)
		for _, k := range []xpPkg{k1, k2} {
			if getTxOut(t, n, k.cid, 0, false) != nil {
				t.Fatalf("%s still has the child output of %s", xpName(n), k.name)
			}
		}
		res := xpSubmit(t, n, r2.sweepHex, TxHex(k2.child))
		immature[n] = res
		t.Logf("XC-immature immature package on %s: %s", xpName(n), xpJSON(res))
		if res["accepted"] != false || res["package_msg"] == "success" {
			t.Fatalf("XC-immature %s accepted an immature package", xpName(n))
		}
		xpNever(t, n, time.Second, k2.pid, k2.cid)
	}
	xpCompareResults(t, "XC-immature", immature[c], immature[g])
	g.Generate(2, dest) // 135: the next block (136) may spend the commitment
	xpSync(t, f, g, c, x, y)
	// Both packages were relayed on every link before the reorg, so each
	// side's filterInventoryKnown for the g-c link already holds them and
	// Core never announces them again on that link (net.h:812-826,
	// net_processing.cpp:1762, 2000 and 3338 at e979efe06; the filter is reset only
	// for a new CNode, net.cpp:2775). A new g-c link starts with empty
	// filters, so the relay below is checked in both directions.
	disconnectPair(f, c, g)
	xpLink(f, c, g)
	xpExpectSuccess(t, g, xpSubmit(t, g, r2.sweepHex, TxHex(k2.child)), k2.parentFee, k2.childFee)
	xpExpectSuccess(t, c, xpSubmit(t, c, r1.sweepHex, TxHex(k1.child)), k1.parentFee, k1.childFee)
	xpWaitBoth(t, f, c, k2.pid, k2.cid, xpRelayWait)
	xpWaitBoth(t, f, g, k1.pid, k1.cid, xpRelayWait)
	mineCore(t, c, dest)
	xpSync(t, f, g, c, x, y)
	xpExpectMinedInOrder(t, 136, k1.pid, k1.cid, g, c, x, y)
	xpExpectMinedInOrder(t, 136, k2.pid, k2.cid, g, c, x, y)
	xpExpectConfirmed(t, f, []xpPkg{k1, k2}, g, c, x, y)
	t.Logf("XC-immature after maturity both packages mined by Core at 136 %s; all four nodes agree", c.BestBlockHash())
}
