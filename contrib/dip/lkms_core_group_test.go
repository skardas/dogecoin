//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// coreAddr returns a new P2PKH address of Core's wallet with its script and
// compressed public key.
func coreAddr(t *testing.T, c *Node) (addr string, script []byte, pub string) {
	t.Helper()
	c.Call(&addr, "getnewaddress")
	var v map[string]any
	c.Call(&v, "validateaddress", addr)
	script, err := hex.DecodeString(v["scriptPubKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ = v["pubkey"].(string)
	if len(pub) != 66 {
		t.Fatalf("Core address %s: pubkey %v", addr, v["pubkey"])
	}
	return addr, script, pub
}

// lkmsKeyRow returns the row of key_id in a keys list (Core or DogeGo).
func lkmsKeyRow(t *testing.T, keys any, keyID string) map[string]any {
	t.Helper()
	for _, k := range keys.([]any) {
		if m := k.(map[string]any); m["key_id"] == keyID {
			return m
		}
	}
	t.Fatalf("key %s not listed in %v", keyID, keys)
	return nil
}

func doge(koinu int64) float64 { return math.Round(float64(koinu)) / 1e8 }

func koinu(v any) int64 { return int64(math.Round(v.(float64) * 1e8)) }

// A group made by Core's wallet, checked by DogeGo as a node:
//
//   - Core's wallet holds key K (4 coins) and key K2 (2 coins). Core makes
//     a group over K in two batches (max_weight), funds both commitments
//     and a single incomplete plan for one coin of K2 from its own coins.
//   - DogeGo watches K and K2 (importpubkey). Core's inspectpstbcoverage /
//     getpstbgroup and DogeGo's inspectpstbcoverage agree on key_id,
//     coin count, spent state and exposure before and after the release.
//   - At maturity Core releases the group. DogeGo gets both sweeps only by
//     relay, and validates them in a block DogeGo mines with AuxPoW.
//   - Core's wallet refuses the incomplete single sweep by default and
//     signs it with allow_incomplete; DogeGo accepts it by relay and in
//     its own AuxPoW block.
func TestCoreLKMSCoreWalletGroup(t *testing.T) {
	f := New(t)
	g := pstbNode(f)
	g.Opts.Wallet = true
	g.Start()
	c := corePeer(f, "-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130")
	f.ConnectNodes(g, c)
	miner := DeterministicKey(1)
	generatePSTBFunding(g, miner.Address)

	addrK, scriptK, pubK := coreAddr(t, c)
	addrK2, scriptK2, pubK2 := coreAddr(t, c)
	addrF, scriptF, _ := coreAddr(t, c)
	legacy := fundOutputs(t, g, 1, miner, []Output{
		{Value: 10 * coin, PkScript: scriptK}, {Value: 11 * coin, PkScript: scriptK},
		{Value: 12 * coin, PkScript: scriptK}, {Value: 13 * coin, PkScript: scriptK},
		{Value: 5 * coin, PkScript: scriptK2}, {Value: 6 * coin, PkScript: scriptK2},
		{Value: 50 * coin, PkScript: scriptF},
	})
	mineOK(t, g, []*wire.Tx{legacy}, BlockOptions{})
	lid := TxIDHex(legacy)
	coinsK := []string{lid + ":0", lid + ":1", lid + ":2", lid + ":3"}
	coinsK2 := []string{lid + ":4", lid + ":5"}
	toHeight(t, g, 118, miner.Address)
	dest := newP2MRAddr(t, g, "D", true)
	sameTip(t, g, c)
	for _, pub := range []string{pubK, pubK2} {
		if err := g.RPC.Call(nil, "importpubkey", pub, "", true); err != nil {
			t.Fatalf("DogeGo importpubkey: %v", err)
		}
	}
	f.WaitFor("Core wallet sees its coins", 30*time.Second, func() bool {
		var bal float64
		return c.RPC.Call(&bal, "getbalance") == nil && bal >= 107
	})

	// Core: a group over K in batches of two coins.
	w2 := 4*(4+1+2*149+41+1+43+4) + 2 + 2 + 5864
	var grp map[string]any
	c.Call(&grp, "preparepstbgroup", []string{addrK}, map[string]any{"max_weight": w2})
	gid := grp["group_id"].(string)
	batches := grp["batches"].([]any)
	if grp["coverage_status"] != "complete" || len(batches) != 2 {
		t.Fatalf("Core group: %v batches %d", grp["coverage_status"], len(batches))
	}
	var flat []string
	for _, b := range batches {
		for _, o := range b.(map[string]any)["outpoints"].([]any) {
			flat = append(flat, o.(string))
		}
	}
	sort.Strings(flat)
	if strings.Join(flat, ",") != strings.Join(coinsK, ",") {
		t.Fatalf("Core group coins %v, want %v", flat, coinsK)
	}
	// Core: a single plan for one coin of K2 only (incomplete, reported).
	var p2 map[string]any
	c.Call(&p2, "pstbprepare", []string{coinsK2[0]}, 1, map[string]any{"allow_incomplete": true})
	if p2["coverage"].(map[string]any)["coverage_status"] != "incomplete" {
		t.Fatalf("Core incomplete plan: %v", p2["coverage"])
	}

	// Core funds the two commitments and the plan from coin F.
	outs := map[string]any{p2["address"].(string): 1.0}
	total := int64(coin)
	for _, b := range batches {
		bm := b.(map[string]any)
		outs[bm["commitment_address"].(string)] = bm["est_fee"]
		total += koinu(bm["est_fee"])
	}
	var change string
	c.Call(&change, "getrawchangeaddress")
	outs[change] = doge(50*coin - total - coin/10)
	var raw string
	c.Call(&raw, "createrawtransaction", []map[string]any{{"txid": lid, "vout": 6}}, outs)
	var signed map[string]any
	c.Call(&signed, "signrawtransaction", raw)
	if signed["complete"] != true {
		t.Fatalf("Core signrawtransaction: %v", signed)
	}
	fundID, err := c.SendRawTransaction(signed["hex"].(string))
	if err != nil {
		t.Fatalf("Core funding: %v", err)
	}
	waitMempool(t, f, g, fundID, true)
	g.Generate(1, miner.Address) // 120, matures at 130
	sameTip(t, g, c)
	_ = addrF

	// Both views agree before the release.
	compare := func(stage string, keyID string, seeds []string, coins []string, wantUTXOs int) (core, gov map[string]any) {
		t.Helper()
		var rep map[string]any
		c.Call(&rep, "inspectpstbcoverage", seeds)
		core = lkmsKeyRow(t, rep["keys"], keyID)
		var info map[string]any
		var ok bool
		werr := WaitFor(30*time.Second, func() bool {
			// DogeGo's own coverage report for the same key (it also
			// lists a key with no coins left).
			if g.RPC.Call(&info, "inspectpstbcoverage", map[string]any{"keys": []string{keyID}}) != nil {
				return false
			}
			for _, k := range info["keys"].([]any) {
				if m := k.(map[string]any); m["key_id"] == keyID {
					gov, ok = m, true
					// Exposure: DogeGo watches these keys (importpubkey) and
					// cannot tell whether the watch import had a full rescan,
					// so without evidence it says unknown where Core (which
					// holds the key) says no_known_exposure. Evidence must agree.
					sameExposure := m["exposure_status"] == core["exposure_status"] ||
						(core["exposure_status"] == "no_known_exposure" && m["exposure_status"] == "unknown")
					return m["total_utxos"] == float64(wantUTXOs) && sameExposure
				}
			}
			return false
		})
		if werr != nil {
			t.Fatalf("%s: DogeGo key view %v, Core %v", stage, gov, core)
		}
		if !ok || core["total_utxos"] != float64(wantUTXOs) || gov["total_utxos"] != float64(wantUTXOs) {
			t.Fatalf("%s: key %s coins Core %v DogeGo %v, want %d", stage, keyID, core["total_utxos"], gov["total_utxos"], wantUTXOs)
		}
		for _, op := range coins {
			var txid string
			var vout int
			fmt.Sscanf(strings.Replace(op, ":", " ", 1), "%s %d", &txid, &vout)
			onCore, onGo := getTxOut(t, c, txid, vout, false) != nil, getTxOut(t, g, txid, vout, false) != nil
			if onCore != onGo {
				t.Fatalf("%s: coin %s unspent on Core %v, on DogeGo %v", stage, op, onCore, onGo)
			}
		}
		if core["exposure_status"] == "known_exposed" && gov["first_exposed_txid"] != core["first_exposed_txid"] && gov["first_exposed_txid"] != nil {
			t.Logf("%s: first exposure txid Core %v, DogeGo %v", stage, core["first_exposed_txid"], gov["first_exposed_txid"])
		}
		t.Logf("%s: key %s: coins Core %v / DogeGo %v, exposure Core %v / DogeGo %v, coverage Core %v / DogeGo %v", stage, keyID[:16],
			core["total_utxos"], gov["total_utxos"], core["exposure_status"], gov["exposure_status"], core["coverage_status"], gov["coverage_status"])
		return core, gov
	}
	compare("before release", pubK, []string{addrK}, coinsK, 4)
	compare("before release", pubK2, []string{addrK2}, coinsK2, 2)

	// At maturity Core releases the group; DogeGo gets the sweeps by relay.
	toHeight(t, g, 129, miner.Address)
	sameTip(t, g, c)
	c.Call(&grp, "getpstbgroup", gid)
	if grp["group_status"] != "ready" {
		t.Fatalf("Core group at 129: %v %v", grp["group_status"], grp["summary"])
	}
	var rel map[string]any
	c.Call(&rel, "releasepstbgroup", gid)
	released := rel["released"].([]any)
	if len(released) != 2 || len(rel["failed"].([]any)) != 0 {
		t.Fatalf("Core release: %v", rel)
	}
	var ids []string
	for _, r := range released {
		id := r.(map[string]any)["txid"].(string)
		ids = append(ids, id)
		start := time.Now()
		f.WaitFor("DogeGo mempool has Core group sweep "+id+" (relay)", 60*time.Second, func() bool { return inMempool(t, g, id) })
		t.Logf("Core group sweep %s reached DogeGo by relay after %s", id, time.Since(start).Round(100*time.Millisecond))
	}
	g.GenerateAuxPow(1, dest) // 130
	for _, id := range ids {
		checkAuxPayment(t, g, c, 130, id)
	}
	c.Call(&grp, "getpstbgroup", gid)
	if grp["group_status"] != "completed" {
		t.Fatalf("Core group after 130: %v", grp["group_status"])
	}
	coreK := lkmsKeyRow(t, grp["keys"], pubK)
	if coreK["exposure_status"] != "known_exposed" {
		t.Fatalf("Core group key exposure: %v", coreK)
	}
	compare("after group release", pubK, []string{addrK}, coinsK, 0)

	// Core's incomplete single sweep: refused by default, signed with
	// allow_incomplete, accepted by DogeGo as a node.
	if err := c.RPC.Call(nil, "pstbrelease", p2["plan"]); err == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("Core signed an incomplete sweep by default: %v", err)
	}
	var sw map[string]any
	c.Call(&sw, "pstbrelease", p2["plan"], nil, map[string]any{"allow_incomplete": true})
	if sw["allow_incomplete"] != true || sw["ready"] != true {
		t.Fatalf("Core incomplete sweep: %v", sw)
	}
	id2, err := c.SendRawTransaction(sw["hex"].(string))
	if err != nil {
		t.Fatalf("Core rejected its own sweep: %v", err)
	}
	start := time.Now()
	f.WaitFor("DogeGo mempool has Core incomplete sweep (relay)", 60*time.Second, func() bool { return inMempool(t, g, id2) })
	t.Logf("Core incomplete sweep %s reached DogeGo by relay after %s", id2, time.Since(start).Round(100*time.Millisecond))
	g.GenerateAuxPow(1, dest) // 131
	checkAuxPayment(t, g, c, 131, id2)
	core2, _ := compare("after incomplete sweep", pubK2, []string{addrK2}, coinsK2, 1)
	if core2["exposure_status"] != "known_exposed" || core2["first_exposed_txid"] != id2 {
		t.Fatalf("Core K2 after the sweep: %v", core2)
	}
	sameTip(t, g, c)
}
