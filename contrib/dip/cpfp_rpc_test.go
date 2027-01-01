//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Core (C++) is the reference interface. Each check runs the same call on
// Core and on DogeGo; where DogeGo differs it is reported as a DogeGo
// finding ("GO-FINDING"), the Core behaviour is not changed by the test.

// Core's createpstbcpfp options (src/wallet/pstbcpfp.cpp).
const (
	xpOptFeeRate = "fee_rate" // package fee rate in DOGE/kB, child_fee_koinu must be 0
	xpOptMaxFee  = "max_fee"  // refuse a child fee above this, in DOGE
)

func xpKeys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// xpMissing returns the keys of ref that got does not have.
func xpMissing(ref, got map[string]any) []string {
	var out []string
	for _, k := range xpKeys(ref) {
		if _, ok := got[k]; !ok {
			out = append(out, k)
		}
	}
	return out
}

// xpRPCCode returns the JSON-RPC error code of err (0 if none).
func xpRPCCode(err error) int {
	var e *RPCError
	if errors.As(err, &e) {
		return e.Code
	}
	var code int
	if err != nil {
		if i := strings.Index(err.Error(), "rpc error "); i >= 0 {
			fmt.Sscanf(err.Error()[i+len("rpc error "):], "%d", &code)
		}
	}
	return code
}

// TestCoreCPFPRPCConformance compares DogeGo with Core for the two RPCs of
// the spec (sections 4 and 5), with Core as the reference:
//
//   - createpstbcpfp with Core's options (fee_rate in DOGE/kB, max_fee in
//     DOGE) on each wallet's own sweep; DogeGo must return every key Core
//     returns.
//   - submitpackage: decode error -22, wrong argument shape -8, a single
//     transaction "package-not-pstb-pair", and for the same package below
//     and at the fee floor the same package_msg, the same per-transaction
//     errors and the same result keys.
//
// Policy: -minrelaytxfee=0.01 DOGE/kB on both, commitments of 0.001 DOGE.
func TestCoreCPFPRPCConformance(t *testing.T) {
	f := New(t)
	g := xpGo(f, xpRaisedRelay)
	c := xpCore(f, "", xpRaisedRelay)
	xpLink(f, c, g)
	pc := xpCorePlan(t, "RPC-core-wallet", c, xpHardDust, 50*coin)
	pg := xpGoPlan(t, "RPC-go-wallet", "go", g, xpHardDust, 50*coin)
	pe := xpGoPlan(t, "RPC-ext", "ext", g, xpHardDust, 50*coin)
	xpChain(t, f, g, []*Node{g, c}, pc, pg, pe)
	xpUnlinkAll(t, f, g, c)

	// createpstbcpfp with Core's options.
	rate := json.Number(xpDOGE(2 * xpRaisedRelay)) // 0.02 DOGE/kB
	results := map[*Node]map[string]any{}
	for _, tc := range []struct {
		n *Node
		p *xpPlan
	}{{c, pc}, {g, pg}} {
		var res map[string]any
		err := tc.n.RPC.Call(&res, "createpstbcpfp", tc.p.sweepHex, 0, 0, map[string]any{xpOptFeeRate: rate})
		if err != nil {
			if tc.n == c {
				t.Fatalf("Core createpstbcpfp %s: %v", xpOptFeeRate, err)
			}
			t.Errorf("GO-FINDING: DogeGo createpstbcpfp with Core's option %q: %v", xpOptFeeRate, err)
			continue
		}
		results[tc.n] = res
		t.Logf("%s createpstbcpfp {%s: 0.02}: %s", xpName(tc.n), xpOptFeeRate, xpJSON(res))
		if r := xpInt(res["package_fee_koinu"]) * 1000 / xpInt(res["package_vsize"]); r < 2*xpRaisedRelay {
			t.Errorf("%s fee_rate 0.02 DOGE/kB gave %d koinu/kB", xpName(tc.n), r)
		}
		err = tc.n.RPC.Call(nil, "createpstbcpfp", tc.p.sweepHex, 0, 0, map[string]any{xpOptFeeRate: rate, xpOptMaxFee: json.Number("0.00000001")})
		switch {
		case err == nil && tc.n == c:
			t.Fatal("Core ignored max_fee")
		case err == nil:
			t.Errorf("GO-FINDING: DogeGo ignored Core's option %q", xpOptMaxFee)
		}
	}
	if results[g] == nil {
		// Still compare the result keys, with an explicit child fee.
		var res map[string]any
		if err := g.RPC.Call(&res, "createpstbcpfp", pg.sweepHex, 0, coin/10); err != nil {
			t.Fatalf("DogeGo createpstbcpfp: %v", err)
		}
		results[g] = res
	}
	if m := xpMissing(results[c], results[g]); len(m) > 0 {
		t.Errorf("GO-FINDING: DogeGo createpstbcpfp result lacks Core keys %v (DogeGo keys %v)", m, xpKeys(results[g]))
	}
	if m := xpMissing(results[g], results[c]); len(m) > 0 {
		t.Logf("DogeGo-only createpstbcpfp keys: %v", m)
	}

	// submitpackage argument errors.
	for _, tc := range []struct {
		what string
		arg  any
		code int
	}{
		{"bad hex", []string{"zz", "zz"}, -22},
		{"not an array", "00", -8},
	} {
		for _, n := range []*Node{c, g} {
			err := n.RPC.Call(nil, "submitpackage", tc.arg)
			t.Logf("submitpackage %s on %s: %v", tc.what, xpName(n), err)
			if code := xpRPCCode(err); code != tc.code {
				if n == c {
					t.Fatalf("Core submitpackage %s: %v, want code %d", tc.what, err, tc.code)
				}
				t.Errorf("GO-FINDING: DogeGo submitpackage %s: %v, Core gives code %d", tc.what, err, tc.code)
			}
		}
	}
	for _, n := range []*Node{c, g} {
		res := xpSubmit(t, n, pe.sweepHex)
		if res["package_msg"] != "package-not-pstb-pair" || res["accepted"] != false {
			if n == c {
				t.Fatalf("Core single transaction: %s", xpJSON(res))
			}
			t.Errorf("GO-FINDING: DogeGo single transaction: package_msg %v, Core gives package-not-pstb-pair", res["package_msg"])
		}
	}

	// The same package below and at the floor on both nodes.
	probe := xpExtChild(t, pe, xpFeeFor(xpRaisedRelay, xpVsize(t, xpExtChild(t, pe, coin/100)))+1)
	ref := xpSubmit(t, c, pe.sweepHex, TxHex(probe))
	got := xpSubmit(t, g, pe.sweepHex, TxHex(probe))
	t.Logf("below the floor, Core: %s", xpJSON(ref))
	t.Logf("below the floor, DogeGo: %s", xpJSON(got))
	xpCompareResults(t, "below the floor", ref, got)
	req := xpKoinu(xpSummary(t, ref)["required_fee"])
	at := xpExtChild(t, pe, req-pe.parentFee())
	ref = xpSubmit(t, c, pe.sweepHex, TxHex(at))
	got = xpSubmit(t, g, pe.sweepHex, TxHex(at))
	xpCompareResults(t, "at the floor", ref, got)
	if ref["package_msg"] != "success" {
		t.Fatalf("Core at the floor: %s", xpJSON(ref))
	}
	// The same package again: already known on both.
	ref = xpSubmit(t, c, pe.sweepHex, TxHex(at))
	got = xpSubmit(t, g, pe.sweepHex, TxHex(at))
	t.Logf("again, Core: %s", xpJSON(ref))
	xpCompareResults(t, "already known", ref, got)
}

// xpCompareResults reports every difference of DogeGo's submitpackage result
// from Core's (the reference): package_msg, accepted, the keys of the result
// and of "package", and per transaction (by wtxid) error and already_known.
func xpCompareResults(t *testing.T, what string, ref, got map[string]any) {
	t.Helper()
	var diffs []string
	if ref["package_msg"] != got["package_msg"] {
		diffs = append(diffs, "package_msg "+str(got["package_msg"])+" (Core "+str(ref["package_msg"])+")")
	}
	if ref["accepted"] != got["accepted"] {
		diffs = append(diffs, "accepted "+str(got["accepted"])+" (Core "+str(ref["accepted"])+")")
	}
	if m := xpMissing(ref, got); len(m) > 0 {
		diffs = append(diffs, "missing result keys "+strings.Join(m, ","))
	}
	rp, _ := ref["package"].(map[string]any)
	gp, _ := got["package"].(map[string]any)
	if m := xpMissing(rp, gp); len(m) > 0 {
		diffs = append(diffs, "missing package keys "+strings.Join(m, ","))
	}
	for _, k := range []string{"package_size", "required_fee", "package_fee"} {
		if rp[k] != nil && gp[k] != nil && str(rp[k]) != str(gp[k]) {
			diffs = append(diffs, "package."+k+" "+str(gp[k])+" (Core "+str(rp[k])+")")
		}
	}
	rr, _ := ref["tx-results"].(map[string]any)
	gr, _ := got["tx-results"].(map[string]any)
	for w, v := range rr {
		r, _ := v.(map[string]any)
		o, ok := gr[w].(map[string]any)
		if !ok {
			diffs = append(diffs, "no tx-results row for "+w)
			continue
		}
		for _, k := range []string{"error", "already_known", "vsize"} {
			if str(r[k]) != str(o[k]) {
				diffs = append(diffs, "tx "+str(r["txid"])+" "+k+" "+str(o[k])+" (Core "+str(r[k])+")")
			}
		}
	}
	if len(diffs) > 0 {
		t.Errorf("GO-FINDING: submitpackage %s differs from Core: %s", what, strings.Join(diffs, "; "))
	} else {
		t.Logf("submitpackage %s: DogeGo matches Core (%v)", what, ref["package_msg"])
	}
}

func str(v any) string {
	if v == nil {
		return "<none>"
	}
	return strings.TrimSpace(xpJSON(v))
}

// TestCoreCPFPSweepAloneRPC: sendrawtransaction of a low-priority sweep
// alone. The sweep spends two legacy coins of 6 and 4 DOGE and pays 1
// koinu, so its coin age priority (about 1.5e7) is below Core's free
// threshold (COIN*144/250 = 5.76e7). Core refuses it with "insufficient
// priority". DogeGo follows Core's priority rules and must give the same
// result; otherwise it is a DogeGo finding. Default relay policy; the two
// nodes are unlinked before the calls.
func TestCoreCPFPSweepAloneRPC(t *testing.T) {
	f := New(t)
	g := xpGo(f, 0)
	c := xpCore(f, "", 0)
	xpLink(f, c, g)
	p := xpLowPlan(t, "RPC-low-priority", g)
	xpChain(t, f, g, []*Node{g, c}, p)
	xpUnlinkAll(t, f, g, c)
	pid := p.pid()
	t.Logf("sweep %s: fee %d koinu, vsize %d, legacy %s DOGE", pid, p.parentFee(), xpVsize(t, p.sweep), xpDOGE(p.legacyTotal()))
	_, err := c.SendRawTransaction(p.sweepHex)
	t.Logf("Core sendrawtransaction: %v", err)
	if err == nil || !strings.Contains(err.Error(), "insufficient priority") {
		t.Fatalf("Core sendrawtransaction of the low-priority sweep: %v, want insufficient priority", err)
	}
	xpNever(t, c, 0, pid)
	_, gerr := g.SendRawTransaction(p.sweepHex)
	t.Logf("DogeGo sendrawtransaction: %v", gerr)
	switch {
	case gerr == nil:
		t.Errorf("GO-FINDING: DogeGo sendrawtransaction admitted the low-priority sweep alone; Core refuses it (insufficient priority)")
	case !strings.Contains(gerr.Error(), "insufficient priority"):
		t.Errorf("GO-FINDING: DogeGo refuses the low-priority sweep with %q; Core says \"insufficient priority\"", gerr.Error())
	}
	if gerr != nil {
		xpNever(t, g, 0, pid)
	}
	if code := xpRPCCode(err); code != -26 {
		t.Errorf("Core reject code %d, want -26", code)
	}
	if gerr != nil && xpRPCCode(gerr) != xpRPCCode(err) {
		t.Errorf("GO-FINDING: DogeGo reject code %d, Core %d", xpRPCCode(gerr), xpRPCCode(err))
	}
}
