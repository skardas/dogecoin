//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// A bad schedule must fail at startup, before opening an existing chain.
func TestCoreRejectsInvalidSchedule(t *testing.T) {
	for _, flags := range []string{
		"-p2mrheight=117",
		"-testnet -p2mrheight=117",
		"-regtest -p2mrheight=117bad",
		"-regtest -pstbcommitheight=118 -pstbheight=130",
		"-regtest -p2mrheight=117 -pstbheight=130",
		"-regtest -p2mrheight=117 -pstbcommitheight=118",
		"-regtest -p2mrheight=117 -pstbcommitheight=117 -pstbheight=130",
		"-regtest -p2mrheight=117 -pstbcommitheight=118 -pstbheight=127",
		"-regtest -p2mrheight=117 -pstbcommitheight=118 -pstbheight=500000001",
	} {
		args := []string{"-datadir=" + t.TempDir(), "-listen=0", "-dnsseed=0", "-connect=0"}
		args = append(args, strings.Fields(flags)...)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, os.Getenv("CORE_BIN"), args...).CombinedOutput()
		cancel()
		if err == nil || (!strings.Contains(string(out), "P2MR requires") && !strings.Contains(string(out), "PSTB requires")) {
			t.Errorf("expected schedule rejection for %q, got %v %s", flags, err, out)
		}
	}
}

func migrationPeers(t *testing.T) (*Framework, *Node, *Node, *pstbFixture) {
	t.Helper()
	f := New(t)
	g := pstbNode(f)
	g.Start()
	c := corePeer(f, "-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130")
	f.ConnectNodes(g, c)
	fx := legacyFixture(t, g)
	fundSponsors(t, g, fx.miner)
	toHeight(t, g, 118, fx.miner.Address)
	fx.initAddresses(t, g)
	sameTip(t, g, c)
	checkDeployment(t, c, "pstbcommit", 118, true)
	checkDeployment(t, c, "pstb", 130, false)
	return f, g, c, fx
}

// Use a long preparation period. A mature refund must not wait for
// mandatory migration, and both input paths must stay mutually exclusive.
func TestCorePSTBPreparationRefund(t *testing.T) {
	f := New(t)
	flags := []string{"-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=500"}
	g := f.AddNode(NodeOptions{ExtraArgs: flags})
	g.Start()
	c := corePeer(f, flags...)
	f.ConnectNodes(g, c)
	fx := legacyFixture(t, g)
	fundSponsors(t, g, fx.miner)
	toHeight(t, g, 118, fx.miner.Address)
	fx.initAddresses(t, g)
	rec := signFundedPlan(t, g, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, map[string]any{fx.destAddr: 109.9}, nil, coin/10)
	pub := publishFundedPlan(t, g, 2, rec["scriptPubKey"].(string), coin/10)
	mineOK(t, g, []*wire.Tx{pub}, BlockOptions{})
	// The migration key signs the refund. There is no separate refund key.
	ref := map[string]any{"txid": TxIDHex(pub), "vout": 0, "record": rec["record"]}
	toHeight(t, g, 418, fx.miner.Address)
	sameTip(t, g, c)
	var r map[string]any
	g.Call(&r, "createpstbrefund", ref, coin/50)
	id, err := c.SendRawTransaction(r["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	waitMempool(t, f, g, id, true)
	g.GenerateAuxPow(1, fx.miner.Address)
	checkAuxPayment(t, g, c, 419, id)
	checkDeployment(t, c, "pstb", 500, false)
	checkDeployment(t, c, "pstbcommit", 118, true)
	if getTxOut(t, c, TxIDHex(fx.fund), 0, false) == nil {
		t.Fatal("refund touched legacy inputs")
	}
}

// Block validation must accept a sweep far above the default relay size.
// Each 0x81 preimage is one chunk, so the cost is 750 + n. The 40,000
// budget would allow 39,250 legacy inputs, but the 1 MB block size binds
// first: 6,700 legacy inputs fit in a block and 6,900 do not.
func TestCorePSTBAuxBudget(t *testing.T) {
	const fit = 6700
	f := New(t)
	g := pstbNode(f)
	g.Start()
	c := corePeer(f, "-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130")
	f.ConnectNodes(g, c)
	miner, key := DeterministicKey(1), DeterministicKey(40)
	generatePSTBFunding(g, miner.Address)
	outs := make([]Output, fit)
	for i := range outs {
		outs[i] = Output{Value: coin / 100, PkScript: key.PkScript()}
	}
	fund := fundOutputs(t, g, 1, miner, outs)
	mineOK(t, g, []*wire.Tx{fund}, BlockOptions{})
	inputs := make([]map[string]any, fit)
	for i := range inputs {
		inputs[i] = outRef(TxIDHex(fund), uint32(i))
	}
	prepareP2MR(t, g, miner)
	mig, dest := newP2MRAddr(t, g, "B", false), newP2MRAddr(t, g, "D", false)
	activateMigration(t, g, miner, dest)
	keys := []string{key.WIF}
	// The one output takes every legacy koinu. The commitment is the fee.
	rec := createRecord(t, g, inputs, keys, mig, nil)
	pub := publishRecord(t, g, 2, miner, rec["scriptPubKey"].(string))
	mineOK(t, g, []*wire.Tx{pub}, BlockOptions{})
	toHeight(t, g, 140, dest)
	sameTip(t, g, c)
	anchor := getAnchor(t, g, TxIDHex(pub), rec)["anchor"]
	sw := mustSweep(t, g, inputs, nil, keys, anchor, map[string]any{"stateless": true})
	raw := sw["hex"].(string)
	if sw["cost"].(float64) != 750+fit {
		t.Fatal("incorrect cost", sw["cost"])
	}
	over := decodeTx(t, raw)
	last := len(over.Vin) - 1
	pad := over.Vin[:last:last]
	for i := 0; len(pad) < fit+200; i++ {
		extra := over.Vin[0]
		extra.PrevIdx = uint32(fit + i)
		pad = append(pad, extra)
	}
	over.Vin = append(pad, over.Vin[last])
	rejectAux(t, g, c, []*wire.Tx{over}, BlockOptions{}, "6900 legacy inputs")
	tx := decodeTx(t, raw)
	block := auxCandidate(t, g, []*wire.Tx{tx}, BlockOptions{})
	if reason, err := SubmitBlock(c, block); err != nil || reason != "" {
		t.Fatalf("%d legacy inputs: %v %s", fit, err, reason)
	}
	checkAuxPayment(t, g, c, 141, TxIDHex(tx))
}

func checkAuxPayment(t *testing.T, g, c *Node, height int64, txid string) {
	t.Helper()
	sameTip(t, g, c)
	for _, n := range []*Node{g, c} {
		if n.BlockCount() != height || blockAt(t, n, height).Version&0x100 == 0 || !inBlock(t, n, height, txid) {
			t.Fatalf("node %d missing AuxPoW payment %s at %d", n.Index, txid, height)
		}
	}
}

// The same funding transaction confirms on two forks. Only the branch
// where funding appeared under d6 enforcement can use it for migration.
func TestCorePSTBAnchorBranch(t *testing.T) {
	f := New(t)
	g := pstbNode(f)
	g.Start()
	c := corePeer(f, "-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130")
	fx := legacyFixture(t, g)
	fundSponsors(t, g, fx.miner)
	toHeight(t, g, 116, fx.miner.Address)
	relayBlocks(t, g, c)
	toHeight(t, g, 118, fx.miner.Address)
	fx.initAddresses(t, g)
	outputs := map[string]any{fx.destAddr: 109.9}
	rec := createRecord(t, g, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, outputs)
	pub := publishRecord(t, g, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, g, []*wire.Tx{pub}, BlockOptions{})
	if _, err := c.SendRawTransaction(TxHex(pub)); err != nil {
		t.Fatal(err)
	}
	mineCore(t, c, fx.miner.Address)
	if !inBlock(t, c, 117, TxIDHex(pub)) {
		t.Fatal("missing pre-activation output")
	}
	anchor := getAnchor(t, g, TxIDHex(pub), rec)["anchor"]
	toHeight(t, g, 129, fx.miner.Address)
	toHeight(t, c, 129, fx.miner.Address)
	raw := mustSweep(t, g, fx.sweepInputs, outputs, fx.sweepWIFs, anchor, nil)["hex"].(string)
	sendExpectErr(t, c, raw, "bad-dip", "funding before preparation")
	txs := []*wire.Tx{decodeTx(t, raw)}
	if why, err := SubmitBlock(c, auxCandidate(t, c, txs, BlockOptions{})); err != nil || why != "bad-dip-frame-or-budget" {
		t.Fatalf("preparation boundary: %q %v", why, err)
	}
	if why, err := SubmitBlock(g, auxCandidate(t, g, txs, BlockOptions{})); err != nil || why != "" {
		t.Fatalf("protected funding: %q %v", why, err)
	}
	// Replace the old fork, including its premature output, with the
	// longer valid branch and verify that Core rechecks the anchor height.
	f.ConnectNodes(g, c)
	sameTip(t, g, c)
	if c.BlockCount() != 130 || !inBlock(t, c, 119, TxIDHex(pub)) || getTxOut(t, c, TxIDHex(pub), 0, false) != nil {
		t.Fatal("reorg across preparation did not consume the protected commitment")
	}
}

// At 130 ordinary BIP66 is still inactive. The sweep itself must require
// strict DER and 0x81 before checking a changed record or release signature.
func TestCorePSTBAuxDER(t *testing.T) {
	f, g, c, fx := migrationPeers(t)
	outputs := map[string]any{fx.destAddr: 109.9}
	rec := createRecord(t, g, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, outputs)
	pub := publishRecord(t, g, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, g, []*wire.Tx{pub}, BlockOptions{})
	toHeight(t, g, 129, fx.miner.Address)
	sameTip(t, g, c)
	f.DisconnectNodes(g, c)
	anchor := getAnchor(t, g, TxIDHex(pub), rec)["anchor"]
	raw := mustSweep(t, g, fx.sweepInputs, outputs, fx.sweepWIFs, anchor, nil)["hex"].(string)
	for _, change := range []string{"bad DER length", "wrong hash type"} {
		tx := decodeTx(t, raw)
		script := tx.Vin[1].Script
		if change == "bad DER length" {
			script[2]--
		} else {
			script[script[0]] = 1
		}
		candidate := auxCandidate(t, g, []*wire.Tx{tx}, BlockOptions{})
		for _, n := range []*Node{c, g} {
			want := "bad-dip-frame-or-budget"
			if n == g {
				want = "pstb-bad-scriptsig"
			}
			before := n.BestBlockHash()
			why, err := SubmitBlock(n, candidate)
			if err != nil || !strings.Contains(why, want) || n.BestBlockHash() != before {
				t.Fatalf("%s: node %d expected %s, got %q %v", change, n.Index, want, why, err)
			}
			t.Logf("%s: node %d rejected %s", change, n.Index, why)
		}
	}
	acceptAuxBoth(t, g, c, []*wire.Tx{decodeTx(t, raw)}, "strict DER sweep at 130")
}

func TestCorePSTBAuxCutover(t *testing.T) {
	f, g, c, fx := migrationPeers(t)
	// Follow the same blocks with first-DIP rules only.
	old := corePeer(f, "-p2mrheight=117")
	f.ConnectNodes(g, old)
	outputs := map[string]any{fx.destAddr: 109.9}
	rec := createRecord(t, g, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, outputs)
	pub := publishRecord(t, g, 2, fx.miner, rec["scriptPubKey"].(string))
	pay := fundOutputs(t, g, 4, fx.miner, []Output{{Value: 7 * coin, PkScript: fx.a.PkScript()}})
	for _, tx := range []*wire.Tx{pub, pay} {
		if _, err := c.SendRawTransaction(TxHex(tx)); err != nil {
			t.Fatal(err)
		}
	}
	mineCore(t, c, fx.miner.Address)
	checkAuxPayment(t, g, c, 119, TxIDHex(pub))
	if !inBlock(t, g, 119, TxIDHex(pay)) {
		t.Fatal("missing ordinary preparation payment")
	}
	anchor := getAnchor(t, g, TxIDHex(pub), rec)["anchor"]
	sw := mustSweep(t, g, fx.sweepInputs, outputs, fx.sweepWIFs, anchor, map[string]any{"stateless": true})
	raw, id := sw["hex"].(string), sw["txid"].(string)
	tx := decodeTx(t, raw)
	base := *tx
	base.Vin = tx.Vin[:len(tx.Vin)-1]
	toHeight(t, g, 128, fx.miner.Address)
	sameTip(t, g, c)
	rejectAux(t, g, c, []*wire.Tx{&base}, BlockOptions{}, "locked legacy template")
	rejectAux(t, g, c, []*wire.Tx{tx}, BlockOptions{}, "sweep before mandatory height")
	sendExpectErr(t, c, raw, "", "early sweep")

	// A legacy payment in Core's pool must be removed at the transition.
	ordinary := fundOutputs(t, g, 5, fx.miner, []Output{{Value: 7 * coin, PkScript: fx.kP2MR.PkScript()}})
	if _, err := c.SendRawTransaction(TxHex(ordinary)); err != nil {
		t.Fatal(err)
	}
	mineOK(t, g, nil, BlockOptions{})
	sameTip(t, g, c)
	waitMempool(t, f, c, TxIDHex(ordinary), false)
	rejectAux(t, g, c, []*wire.Tx{&base}, BlockOptions{}, "legacy template without commitment")
	rejectAux(t, g, c, nil, BlockOptions{CoinbaseScript: fx.miner.PkScript()}, "P2PKH coinbase")
	if err := c.RPC.Call(nil, "createauxblock", fx.miner.Address); err == nil {
		t.Fatal("legacy mining payout")
	}
	for _, tc := range []struct {
		name   string
		change func(*wire.Tx)
	}{
		{"wrong payment", func(x *wire.Tx) { x.Vout[len(x.Vout)-1].Value-- }},
		{"other recipient", func(x *wire.Tx) { x.Vout[0].PkScript = fx.kP2MR.PkScript() }},
		{"second output", func(x *wire.Tx) {
			x.Vout[0].Value -= coin
			x.Vout = append(x.Vout, wire.TxOut{Value: coin, PkScript: x.Vout[0].PkScript})
		}},
		{"hash type 0x02", func(x *wire.Tx) { x.Vin[0].Script[x.Vin[0].Script[0]] = 0x02 }},
		{"dropped legacy input", func(x *wire.Tx) { x.Vin = x.Vin[1:] }},
		{"swapped legacy inputs", func(x *wire.Tx) { x.Vin[0], x.Vin[1] = x.Vin[1], x.Vin[0] }},
		{"data output", func(x *wire.Tx) { x.Vout = append(x.Vout, wire.TxOut{PkScript: []byte{0x6a, 1, 1}}) }},
		{"zero outputs", func(x *wire.Tx) { x.Vout = nil }},
		{"other commitment outpoint", func(x *wire.Tx) { x.Vin[len(x.Vin)-1].PrevIdx++ }},
		{"other key in body", func(x *wire.Tx) { x.Vin[len(x.Vin)-1].Witness[1][40] ^= 1 }},
		{"72-byte body", func(x *wire.Tx) { in := &x.Vin[len(x.Vin)-1]; in.Witness[1] = in.Witness[1][:72] }},
		{"other record in body", func(x *wire.Tx) { x.Vin[len(x.Vin)-1].Witness[1][0] ^= 1 }},
		{"old 4-item witness", func(x *wire.Tx) {
			in := &x.Vin[len(x.Vin)-1]
			in.Witness = append([][]byte{in.Witness[1][32:]}, in.Witness...)
		}},
		{"locktime zero", func(x *wire.Tx) { x.LockTime = 0 }},
		{"wrong relative lock", func(x *wire.Tx) { x.Vin[len(x.Vin)-1].Sequence++ }},
		{"mixed legacy locks", func(x *wire.Tx) { x.Vin[1].Sequence = wire.SequenceFinal }},
		{"bad release signature", func(x *wire.Tx) { x.Vin[len(x.Vin)-1].Witness[0][10] ^= 1 }},
		{"annex on d6", func(x *wire.Tx) { in := &x.Vin[len(x.Vin)-1]; in.Witness = append(in.Witness, []byte{0x50}) }},
	} {
		bad := decodeTx(t, raw)
		tc.change(bad)
		rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, tc.name)
	}
	sameTip(t, g, old)
	sendExpectErr(t, old, raw, "", "reserved leaf relay")
	if _, err := g.SendRawTransaction(raw); err != nil {
		t.Fatal(err)
	}
	waitMempool(t, f, c, id, true)
	mineCore(t, c, fx.destAddr)
	checkAuxPayment(t, g, c, 130, id)
	sameTip(t, g, old)
	checkDeployment(t, c, "pstb", 130, true)
	tip := c.BestBlockHash()
	before := blockAt(t, c, 129).Hash
	c.Call(nil, "invalidateblock", before)
	if c.BlockCount() != 128 || getTxOut(t, c, TxIDHex(pub), 0, false) == nil || inMempool(t, c, id) {
		t.Fatal("rollback across mandatory height did not restore funding and remove sweep")
	}
	c.Call(nil, "reconsiderblock", before)
	sameTip(t, g, c)
	restartCore(t, c, tip, "-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=131")
}

// DogeGo handles package admission. Core independently validates the package
// in its block, including the spend of a just-created P2MR output.
func TestCorePSTBAuxCPFP(t *testing.T) {
	_, g, c, fx := migrationPeers(t)
	// The one output pays the migration address. Its key signs the child.
	payments := map[string]any{fx.migAddr: 110.00999999}
	rec := createRecord(t, g, fx.sweepInputs, fx.sweepWIFs, fx.migAddr, payments)
	pub := publishRecord(t, g, 2, fx.miner, rec["scriptPubKey"].(string))
	mineOK(t, g, []*wire.Tx{pub}, BlockOptions{})
	anchor := getAnchor(t, g, TxIDHex(pub), rec)["anchor"]
	toHeight(t, g, 129, fx.miner.Address)
	sameTip(t, g, c)
	sw := mustSweep(t, g, fx.sweepInputs, payments, fx.sweepWIFs, anchor, nil)
	raw := sw["hex"].(string)
	parent := decodeTx(t, raw)
	const idx = 0
	if len(parent.Vout) != 1 {
		t.Fatal("expected the one output")
	}
	var res struct{ Package []string }
	g.Call(&res, "createpstbcpfp", raw, idx, coin/10)
	if len(res.Package) != 2 {
		t.Fatal("expected sweep plus one fee-paying child")
	}
	var result map[string]any
	g.Call(&result, "submitpackage", res.Package)
	if result["package_msg"] != "success" {
		t.Fatal(result)
	}
	g.GenerateAuxPow(1, fx.destAddr)
	for _, s := range res.Package {
		checkAuxPayment(t, g, c, 130, TxIDHex(decodeTx(t, s)))
	}
}

func TestCorePSTBAuxRefund(t *testing.T) {
	f, g, c, fx := migrationPeers(t)
	toHeight(t, g, 129, fx.miner.Address)
	g.GenerateAuxPow(1, fx.destAddr)
	sameTip(t, g, c)
	var refs []map[string]any
	var sweeps []string
	for i, amount := range []float64{59.9, 39.9} {
		keys := []string{fx.sweepWIFs[i]}
		rec := signFundedPlan(t, g, fx.sweepInputs[i:i+1], keys, fx.migAddr, map[string]any{fx.destAddr: amount}, nil, coin/10)
		// The funding value is not committed. Pay more than planned to the
		// first record (0.15) and less to the second (0.075).
		pub := publishFundedPlan(t, g, int64(i+2), rec["scriptPubKey"].(string), []int64{coin/10 + coin/20, coin/10 - coin/40}[i])
		if _, err := c.SendRawTransaction(TxHex(pub)); err != nil {
			t.Fatal(err)
		}
		refs = append(refs, map[string]any{"txid": TxIDHex(pub), "vout": 0, "record": rec["record"]})
	}
	mineCore(t, c, fx.destAddr)
	sameTip(t, g, c)
	for i, amount := range []float64{59.9, 39.9} {
		sw := mustSweep(t, g, fx.sweepInputs[i:i+1], map[string]any{fx.destAddr: amount}, []string{fx.sweepWIFs[i]}, refs[i], nil)
		sweeps = append(sweeps, sw["hex"].(string))
	}
	toHeight(t, g, 139, fx.destAddr)
	sameTip(t, g, c)
	rejectAux(t, g, c, []*wire.Tx{decodeTx(t, sweeps[1])}, BlockOptions{}, "funding age 9")
	toHeight(t, g, 140, fx.destAddr)
	sameTip(t, g, c)
	if _, err := c.SendRawTransaction(sweeps[1]); err != nil {
		t.Fatal(err)
	}
	waitMempool(t, f, g, TxIDHex(decodeTx(t, sweeps[1])), true)
	g.GenerateAuxPow(1, fx.destAddr)
	checkAuxPayment(t, g, c, 141, TxIDHex(decodeTx(t, sweeps[1])))

	toHeight(t, g, 429, fx.destAddr)
	sameTip(t, g, c)
	// Sign at the eligible tip, then roll both peers back by one block.
	last := g.GenerateAuxPow(1, fx.destAddr)[0]
	sameTip(t, g, c)
	var quote map[string]any
	g.Call(&quote, "createpstbrefund", refs[0], coin/50)
	refund := quote["hex"].(string)
	for _, n := range []*Node{g, c} {
		n.Call(nil, "invalidateblock", last)
	}
	rejectAux(t, g, c, []*wire.Tx{decodeTx(t, refund)}, BlockOptions{}, "refund age 299")
	// Mine the replacement to another script so it cannot reuse the invalidated header.
	g.GenerateAuxPow(1, fx.kP2MR.Address())
	sameTip(t, g, c)
	bad := decodeTx(t, refund)
	bad.Vout[0].PkScript = fx.kP2MR.PkScript()
	rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, "redirected refund")
	bad = decodeTx(t, refund)
	bad.Vin[0].Witness[0][2] ^= 1
	rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, "bad refund signature")
	// The body is C || P and the refund pays PolicyB(P). Another key, an
	// old 72-byte body and a second output are refused.
	bad = decodeTx(t, refund)
	bad.Vin[0].Witness[1][40] ^= 1
	rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, "refund with another key")
	bad = decodeTx(t, refund)
	bad.Vin[0].Witness[1] = bad.Vin[0].Witness[1][:72]
	rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, "refund with a 72-byte body")
	bad = decodeTx(t, refund)
	bad.Vout = append(bad.Vout, wire.TxOut{Value: 1, PkScript: fx.kP2MR.PkScript()})
	bad.Vout[0].Value--
	rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, "refund with two outputs")
	id, err := g.SendRawTransaction(refund)
	if err != nil {
		t.Fatal(err)
	}
	waitMempool(t, f, c, id, true)
	mineCore(t, c, fx.destAddr)
	checkAuxPayment(t, g, c, 431, id)
	for _, n := range []*Node{g, c} {
		if o := getTxOut(t, n, id, 0, false); o == nil || o.Value != 0.13 || getTxOut(t, n, TxIDHex(fx.fund), 0, false) == nil {
			t.Fatal("refund did not preserve old coin or return 0.13 DOGE")
		}
		sendExpectErr(t, n, sweeps[0], "", "sweep after refund")
	}
}
