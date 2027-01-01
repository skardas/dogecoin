//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// A DogeGo LKMS group with two batches next to a Core peer:
//
//   - The wallet releases the group; Core gets both sweeps. A CPFP child
//     for one group sweep (createpstbcpfp) is sent to Core, which accepts
//     it, and Core validates all three in an AuxPoW block.
//   - Both nodes then reorg below H_S: both drop the sweeps, Core refuses
//     the saved sweep as not final, and the wallet blocks the release
//     (activation_not_reached) while the key stays known_exposed.
//   - On the new chain the wallet sends the same saved sweeps again, Core
//     accepts them, and both nodes end on the same tip with the group
//     completed and no new SHRINCS position used.
func TestCoreLKMSGroupCPFPAndReorg(t *testing.T) {
	f := New(t)
	g := pstbNode(f)
	g.Opts.Wallet = true
	g.Start()
	c := corePeer(f, "-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130")
	f.ConnectNodes(g, c)
	fx := legacyFixture(t, g)
	fundSponsors(t, g, fx.miner)
	toHeight(t, g, 118, fx.miner.Address)
	fx.initAddresses(t, g)
	sameTip(t, g, c)
	if err := g.RPC.Call(nil, "importprivkey", fx.a.WIF, "lkms-a", true); err != nil {
		t.Fatalf("importprivkey: %v", err)
	}
	pubA := hex.EncodeToString(fx.a.PubKey)
	f.WaitFor("wallet sees both coins of A", 30*time.Second, func() bool {
		return lkmsSummary(t, g)["total_utxos"] == float64(2)
	})

	var grp map[string]any
	g.Call(&grp, "preparepstbgroup", fx.migAddr, map[string]any{"keys": []string{pubA}, "max_inputs": 1})
	gid := grp["group_id"].(string)
	bs := lkmsBatches(grp)
	if grp["complete"] != true || len(bs) != 2 {
		t.Fatalf("group: %v", grp)
	}
	mineOK(t, g, []*wire.Tx{
		publishRecord(t, g, 2, fx.miner, bs[0]["funding_script"].(string)),
		publishRecord(t, g, 3, fx.miner, bs[1]["funding_script"].(string)),
	}, BlockOptions{})
	toHeight(t, g, 129, fx.miner.Address)
	sameTip(t, g, c)
	grp = lkmsGroup(t, g, gid)
	if grp["group_status"] != "ready" {
		t.Fatalf("at 129: %v %v", grp["group_status"], grp["blocking_reasons"])
	}

	// Release: Core gets both group sweeps.
	var rel map[string]any
	g.Call(&rel, "releasepstbgroup", gid)
	if rel["broadcast"] != true {
		t.Fatalf("release: %v", rel)
	}
	saved := lkmsReadDisk(t, g).group(gid)
	var ids []string
	for _, b := range saved.Batches {
		ids = append(ids, b.SweepTxid)
		id := b.SweepTxid
		f.WaitFor("Core mempool has group sweep "+id, 30*time.Second, func() bool { return inMempool(t, c, id) })
	}
	remaining := lkmsGroup(t, g, gid)["stateful_remaining"]

	// A CPFP child for the first group sweep, accepted by Core.
	var cp struct{ Package []string }
	g.Call(&cp, "createpstbcpfp", saved.Batches[0].SweepHex, 0, coin/10)
	if len(cp.Package) != 2 || cp.Package[0] != saved.Batches[0].SweepHex {
		t.Fatalf("createpstbcpfp: %v", cp.Package)
	}
	child, err := c.SendRawTransaction(cp.Package[1])
	if err != nil {
		t.Fatalf("Core rejected the CPFP child of a group sweep: %v", err)
	}
	// Core relays to DogeGo on a random timer; see waitCoreRelay.
	waitCoreRelay(t, f, g, child)
	g.GenerateAuxPow(1, fx.destAddr) // 130
	for _, id := range append(append([]string{}, ids...), child) {
		checkAuxPayment(t, g, c, 130, id)
	}
	if grp = lkmsGroup(t, g, gid); grp["group_status"] != "completed" {
		t.Fatalf("after 130: %v %v", grp["group_status"], grp["blocking_reasons"])
	}
	t.Logf("group sweeps %v and CPFP child %s confirmed at 130 on both nodes", ids, child)
	// The child used one more position; the rest of the test must not.
	remaining = lkmsGroup(t, g, gid)["stateful_remaining"]

	// Both nodes reorg below H_S.
	var h129 string
	g.Call(&h129, "getblockhash", 129)
	for _, n := range []*Node{g, c} {
		n.Call(nil, "invalidateblock", h129)
	}
	f.WaitFor("both nodes at 128 without the sweeps", DefaultTimeout, func() bool {
		if g.BlockCount() != 128 || c.BlockCount() != 128 {
			return false
		}
		for _, id := range append(append([]string{}, ids...), child) {
			if inMempool(t, g, id) || inMempool(t, c, id) {
				return false
			}
		}
		return true
	})
	sameTip(t, g, c)
	grp = lkmsGroup(t, g, gid)
	if grp["group_status"] != "reorg_pending" || !lkmsHasReason(grp, "activation_not_reached") || lkmsExposure(grp) != "known_exposed" {
		t.Fatalf("below H_S: %v %v %v", grp["group_status"], grp["blocking_reasons"], lkmsExposure(grp))
	}
	if err := g.RPC.Call(nil, "releasepstbgroup", gid); err == nil || !strings.Contains(err.Error(), "activation_not_reached") {
		t.Fatalf("resend below H_S: %v", err)
	}
	if _, err := c.SendRawTransaction(saved.Batches[0].SweepHex); err == nil {
		t.Fatal("Core accepted a sweep that is not final below H_S")
	} else {
		t.Logf("Core at 128 refuses the saved sweep: %v", err)
	}

	// The new chain: block 129 pays another address, so it is a new block.
	g.Generate(1, fx.c.Address)
	lkmsFollow(t, g, c)
	// The node's wallet sends its own unconfirmed transactions again after
	// a new block, so the sweeps may already be back. Either way only the
	// saved bytes are sent.
	time.Sleep(2 * time.Second)
	grp = lkmsGroup(t, g, gid)
	if grp["group_status"] == "reorg_pending" {
		if fmt.Sprint(grp["blocking_reasons"]) != "[reorg_pending]" {
			t.Fatalf("new 129: %v %v", grp["group_status"], grp["blocking_reasons"])
		}
		g.Call(&rel, "releasepstbgroup", gid)
		if rel["resend"] != true {
			t.Fatalf("resend: %v", rel)
		}
		for _, row := range rel["batches"].([]any) {
			m := row.(map[string]any)
			if m["broadcast"] != true || !slices.Contains(ids, m["sweep_txid"].(string)) {
				t.Fatalf("resend batch: %v", m)
			}
		}
		t.Logf("new 129: releasepstbgroup sent the saved sweeps again")
	} else {
		err := g.RPC.Call(nil, "releasepstbgroup", gid)
		if err == nil || !strings.Contains(err.Error(), "nothing_to_release") {
			t.Fatalf("new 129 (%v): release: %v", grp["group_status"], err)
		}
		t.Logf("new 129: the wallet already sent the saved sweeps again (%v); releasepstbgroup has nothing to send", grp["group_status"])
	}
	for i, id := range ids {
		// Core may have seen the announcement before it reached the new
		// tip (and refused the sweep as not final then): send it the
		// same saved bytes.
		if WaitFor(10*time.Second, func() bool { return inMempool(t, c, id) }) != nil {
			if _, err := c.SendRawTransaction(saved.Batches[i].SweepHex); err != nil {
				t.Fatalf("Core rejected the saved sweep %s on the new chain: %v", id, err)
			}
			t.Logf("Core accepts saved sweep %s on the new chain by sendrawtransaction", id)
		}
		f.WaitFor("Core mempool has sweep "+id+" again", 30*time.Second, func() bool { return inMempool(t, c, id) })
		var raw string
		c.Call(&raw, "getrawtransaction", id, false)
		if raw != saved.Batches[i].SweepHex {
			t.Fatalf("Core got other bytes for %s", id)
		}
	}
	if lkmsGroup(t, g, gid)["stateful_remaining"] != remaining {
		t.Fatal("the resend used a new SHRINCS position")
	}
	g.GenerateAuxPow(1, fx.destAddr) // 130 on the new chain
	lkmsFollow(t, g, c)
	for _, id := range ids {
		checkAuxPayment(t, g, c, 130, id)
	}
	if grp = lkmsGroup(t, g, gid); grp["group_status"] != "completed" || lkmsExposure(grp) != "known_exposed" {
		t.Fatalf("after the new 130: %v %v", grp["group_status"], lkmsExposure(grp))
	}
	for _, n := range []*Node{g, c} {
		for _, v := range []int{0, 2} {
			if getTxOut(t, n, TxIDHex(fx.fund), v, false) != nil {
				t.Fatalf("node %d: legacy coin %d still unspent", n.Index, v)
			}
		}
	}
	sameTip(t, g, c)
}

// lkmsFollow waits for Core to reach the DogeGo tip. After a reorg the
// block may not be announced again, so it is also sent by submitblock
// ("duplicate" means Core already has it).
func lkmsFollow(t *testing.T, g, c *Node) {
	t.Helper()
	if WaitFor(10*time.Second, func() bool { return c.BestBlockHash() == g.BestBlockHash() }) == nil {
		return
	}
	for h := int64(129); h <= g.BlockCount(); h++ {
		var hash, raw string
		g.Call(&hash, "getblockhash", h)
		g.Call(&raw, "getblock", hash, 0)
		b, _ := hex.DecodeString(raw)
		if reason, err := SubmitBlock(c, b); err != nil || (reason != "" && reason != "duplicate") {
			t.Fatalf("Core rejected block %d: %q %v", h, reason, err)
		}
	}
	sameTip(t, g, c)
}
