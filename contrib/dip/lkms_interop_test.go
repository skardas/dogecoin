//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// Legacy Key Migration Safety with a Core peer. LKMS is DogeGo wallet
// policy only: Core and DogeGo both accept every consensus-valid sweep,
// while the DogeGo wallet refuses to release an incomplete migration.
//
//   - Key A has two coins (vouts 0 and 2). A single plan r1 covers vout 0,
//     a DogeGo group G covers vout 2 (vout 0 is covered by r1).
//   - A new coin for A arrives after the commitments: G pauses and its
//     auto release does not fire, even at maturity.
//   - The wallet refuses to sign r1's sweep by default. With
//     allow_incomplete it signs; Core accepts the sweep by
//     sendrawtransaction and validates it in an AuxPoW block.
//   - G is extended with a batch for the new coin, funded, and released
//     automatically with preflight. Core validates both sweeps.
func TestCoreLKMSIncompleteSweepAndGroupRelease(t *testing.T) {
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
		var info map[string]any
		g.Call(&info, "getlegacymigrationinfo")
		return info["summary"].(map[string]any)["total_utxos"] == float64(2)
	})

	// r1: a plan for vout 0 only. G: a group for the rest of A.
	a0 := fx.sweepInputs[:1]
	keys := []string{fx.a.WIF}
	r1 := createRecord(t, g, a0, keys, fx.migAddr, nil)
	var grp map[string]any
	g.Call(&grp, "preparepstbgroup", fx.migAddr, map[string]any{"keys": []string{pubA}})
	if grp["complete"] != true || grp["coverage_status"] != "complete" || len(grp["batches"].([]any)) != 1 {
		t.Fatalf("group: %v", grp)
	}
	gid := grp["group_id"].(string)
	b0 := grp["batches"].([]any)[0].(map[string]any)
	if b0["outpoints"].([]any)[0] != TxIDHex(fx.fund)+":2" {
		t.Fatalf("batch %v", b0)
	}
	carrier := publishRecord(t, g, 2, fx.miner, r1["scriptPubKey"].(string))
	gfund := publishRecord(t, g, 3, fx.miner, b0["funding_script"].(string))
	mineOK(t, g, []*wire.Tx{carrier, gfund}, BlockOptions{})

	// A new coin for A after the commitments (before P2PKH outputs end).
	mineOK(t, g, []*wire.Tx{fundOutputs(t, g, 5, fx.miner, []Output{{Value: coin, PkScript: fx.a.PkScript()}})}, BlockOptions{})
	sameTip(t, g, c)
	var res map[string]any
	g.Call(&res, "releasepstbgroup", gid, map[string]any{"auto": true})
	f.WaitFor("group paused by the new coin", 30*time.Second, func() bool {
		g.Call(&grp, "getpstbgroup", gid)
		return grp["coverage_status"] == "incomplete" && grp["paused"] != nil
	})

	// At maturity the paused group is not released automatically.
	toHeight(t, g, 135, fx.destAddr)
	time.Sleep(2 * time.Second) // give the scheduler a tick at the new tip
	g.Call(&grp, "getpstbgroup", gid)
	if grp["group_status"] != "awaiting_funding" || grp["release_ready"] != false || !strings.Contains(joinAny(grp["blocking_reasons"]), "coverage_incomplete") {
		t.Fatalf("paused group: %v %v", grp["group_status"], grp["blocking_reasons"])
	}
	if s := grp["batches"].([]any)[0].(map[string]any)["sweep_txid"]; s != "" && s != nil {
		t.Fatalf("paused group released: %v", s)
	}
	if err := g.RPC.Call(nil, "releasepstbgroup", gid); err == nil || !strings.Contains(err.Error(), "coverage_incomplete") {
		t.Fatalf("explicit release of a paused group: %v", err)
	}

	// The single sweep of r1: refused by default, signed with the option.
	anchor := getAnchor(t, g, TxIDHex(carrier), r1)["anchor"]
	req, _ := signerInputs(t, keys)
	if err := g.RPC.Call(nil, "createpstbsweep", a0, req, anchor); err == nil || !strings.Contains(err.Error(), "in no active plan") {
		t.Fatalf("incomplete sweep signed by default: %v", err)
	}
	var sw map[string]any
	g.Call(&sw, "createpstbsweep", a0, req, anchor, map[string]any{"allow_incomplete": true})
	if sw["lkms"].(map[string]any)["override"] != true {
		t.Fatalf("override not reported: %v", sw["lkms"])
	}
	// Core accepts the consensus-valid sweep and relays it to DogeGo.
	id, err := c.SendRawTransaction(sw["hex"].(string))
	if err != nil {
		t.Fatalf("Core rejected a valid sweep with incomplete wallet coverage: %v", err)
	}
	waitMempool(t, f, g, id, true)
	g.GenerateAuxPow(1, fx.destAddr)
	checkAuxPayment(t, g, c, 136, id)

	// Extend G with a batch for the new coin and fund it.
	g.Call(&grp, "preparepstbgroup", fx.migAddr, map[string]any{"group_id": gid})
	if grp["replaces"] != gid || grp["coverage_status"] != "complete" || len(grp["batches"].([]any)) != 2 || grp["auto_release"] != true {
		t.Fatalf("extended group: %v", grp)
	}
	gid = grp["group_id"].(string)
	var fundScript string
	for _, b := range grp["batches"].([]any) {
		bm := b.(map[string]any)
		if bm["funding_script"] != b0["funding_script"] {
			fundScript = bm["funding_script"].(string)
		}
	}
	mineOK(t, g, []*wire.Tx{publishRecord(t, g, 4, fx.miner, fundScript)}, BlockOptions{})
	toHeight(t, g, 145, fx.destAddr)
	g.Call(&grp, "getpstbgroup", gid)
	if grp["group_status"] != "awaiting_maturity" || grp["release_ready"] != false {
		t.Fatalf("before maturity: %v %v", grp["group_status"], grp["blocking_reasons"])
	}
	// At 146 the next block (147) is at maturity: auto release sends both.
	toHeight(t, g, 146, fx.destAddr)
	var ids []string
	f.WaitFor("auto release of the complete group", 90*time.Second, func() bool {
		g.Call(&grp, "getpstbgroup", gid)
		ids = ids[:0]
		for _, b := range grp["batches"].([]any) {
			bm := b.(map[string]any)
			if bm["status"] != "broadcast" {
				return false
			}
			ids = append(ids, bm["sweep_txid"].(string))
		}
		return true
	})
	for _, id := range ids {
		f.WaitFor("Core mempool has "+id, 30*time.Second, func() bool { return inMempool(t, c, id) })
	}
	g.GenerateAuxPow(1, fx.destAddr)
	for _, id := range ids {
		checkAuxPayment(t, g, c, 147, id)
	}
	g.Call(&grp, "getpstbgroup", gid)
	if grp["group_status"] != "completed" {
		t.Fatalf("after confirmation: %v %v", grp["group_status"], grp["blocking_reasons"])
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

func joinAny(v any) string {
	var out []string
	if a, ok := v.([]any); ok {
		for _, x := range a {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return strings.Join(out, ",")
}
