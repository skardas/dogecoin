//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"testing"

	"dogego/wire"
)

// TestCoreCPFPFeeThreshold: the same package at exactly the required fee is
// accepted by DogeGo and by Core, and one koinu below it is rejected by
// both. Both report the same package_size and required_fee for the same
// transactions.
//
// Policy: the default relay fee (0.001 DOGE/kB) on both nodes. The sweep
// fee is 1 koinu (its one output takes the legacy coins and the commitment
// value minus 1 koinu), so the sweep is far below its floor. The children
// are signed by the test (the migration key is a test key), so the child
// fee can be set to the koinu. The two nodes are unlinked before any
// submission, so each one decides on its own.
func TestCoreCPFPFeeThreshold(t *testing.T) {
	f := New(t)
	g := xpGo(f, 0)
	c := xpCore(f, "", 0)
	xpLink(f, c, g)
	p := xpGoPlan(t, "TH", "ext", g, pstbFunding, 60*coin, 40*coin)
	p.output = 100*coin + pstbFunding - 1
	xpChain(t, f, g, []*Node{g, c}, p)
	xpCheckRelayFee(t, map[*Node]int64{g: xpDefaultRelay, c: xpDefaultRelay})
	if p.parentFee() != 1 {
		t.Fatalf("sweep fee %d, want 1 koinu", p.parentFee())
	}
	xpUnlinkAll(t, f, g, c)
	pid := p.pid()

	// Probe: a child just above its own floor, below the package floor.
	probe := xpExtChild(t, p, coin/100)
	cs := xpVsize(t, probe)
	probe = xpExtChild(t, p, xpFeeFor(xpDefaultRelay, cs)+1)
	required := map[*Node]int64{}
	size := map[*Node]int64{}
	for _, n := range []*Node{g, c} {
		res := xpSubmit(t, n, p.sweepHex, TxHex(probe))
		sum := xpSummary(t, res)
		t.Logf("probe on %s: %s", xpName(n), xpJSON(res))
		if res["package_msg"] != "package-fee-too-low" || res["accepted"] != false {
			t.Fatalf("probe on %s: %s", xpName(n), xpJSON(res))
		}
		required[n], size[n] = xpKoinu(sum["required_fee"]), xpInt(sum["package_size"])
		if xpKoinu(sum["parent_fee"]) != 1 {
			t.Fatalf("%s parent_fee %v", xpName(n), sum["parent_fee"])
		}
		xpNever(t, n, 0, pid, TxIDHex(probe))
	}
	if required[g] != required[c] || size[g] != size[c] {
		t.Fatalf("DogeGo required %d size %d, Core required %d size %d", required[g], size[g], required[c], size[c])
	}
	req := required[g]
	if want := xpFeeFor(xpDefaultRelay, size[g]); req != want {
		t.Fatalf("required_fee %d, want %d for %d vB at 0.001 DOGE/kB", req, want, size[g])
	}
	t.Logf("both: package_size %d vB, required_fee %d koinu (sweep vsize %d, child vsize %d)", size[g], req, xpVsize(t, p.sweep), cs)

	at := xpExtChild(t, p, req-p.parentFee())
	below := xpExtChild(t, p, req-p.parentFee()-1)
	if xpVsize(t, at) != cs || xpVsize(t, below) != cs {
		t.Fatalf("child sizes changed: %d %d %d", cs, xpVsize(t, at), xpVsize(t, below))
	}
	for _, n := range []*Node{g, c} {
		res := xpSubmit(t, n, p.sweepHex, TxHex(below))
		t.Logf("required-1 on %s: %s", xpName(n), xpJSON(res))
		sum := xpSummary(t, res)
		if res["package_msg"] != "package-fee-too-low" || res["accepted"] != false || xpInt(sum["package_size"]) != size[g] ||
			xpKoinu(sum["package_fee"]) != req-1 {
			t.Fatalf("required-1 on %s: %s", xpName(n), xpJSON(res))
		}
		xpNever(t, n, 0, pid, TxIDHex(below))
	}
	for _, n := range []*Node{g, c} {
		res := xpSubmit(t, n, p.sweepHex, TxHex(at))
		t.Logf("required on %s: %s", xpName(n), xpJSON(res))
		sum := xpExpectSuccess(t, n, res, 1, req-1)
		if xpInt(sum["package_size"]) != size[g] || xpKoinu(sum["required_fee"]) != req {
			t.Fatalf("at threshold on %s: %s", xpName(n), xpJSON(sum))
		}
		xpWaitBoth(t, f, n, pid, TxIDHex(at), 0)
	}
	t.Logf("exactly %d koinu accepted by both, %d koinu rejected by both, package_size %d on both", req, req-1, size[g])

	// Both nodes accept the same block with the pair (parent first).
	block := auxCandidate(t, g, []*wire.Tx{p.sweep, at}, BlockOptions{})
	for _, n := range []*Node{g, c} {
		if why, err := SubmitBlock(n, block); err != nil || why != "" {
			t.Fatalf("%s rejected the block: %q %v", xpName(n), why, err)
		}
		xpWaitGone(t, f, n, pid, TxIDHex(at))
	}
	if g.BestBlockHash() != c.BestBlockHash() {
		t.Fatal("different tips")
	}
	t.Logf("block 130 %s with the threshold package accepted by both", g.BestBlockHash())
}
