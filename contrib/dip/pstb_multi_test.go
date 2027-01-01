//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"dogego/wire"
)

// coreMultiOut is a commitment output for a DogeGo record.
func coreMultiOut(t *testing.T, rec map[string]any, value int64) Output {
	t.Helper()
	spk, err := hex.DecodeString(rec["scriptPubKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return Output{Value: value, PkScript: spk}
}

// coreMultiFunding pays several commitments from one sponsor coin of
// fundSponsors (slot 2, 3 or 4). The last output is change.
func coreMultiFunding(t *testing.T, g *Node, slot int64, outs []Output) *wire.Tx {
	t.Helper()
	i := uint32(slot - 2)
	sponsor := mustKey(t, "C", 901+int(i))
	prev := Prev{OutPoint: OutPoint{TxID: blockAt(t, g, 113).Tx[1], Vout: i}, Value: 10 * coin, PkScript: sponsor.PkScript()}
	var total int64
	for _, o := range outs {
		total += o.Value
	}
	outs = append(outs, Output{Value: 10*coin - total - coin/100, PkScript: sponsor.PkScript()})
	return spendP2MR(t, []Prev{prev}, []*P2MRKey{sponsor}, outs)
}

func coreMultiRelease(t *testing.T, raw string) []byte {
	t.Helper()
	tx := decodeTx(t, raw)
	return tx.Vin[len(tx.Vin)-1].Witness[0]
}

// TestCorePSTBMultiSameKey: DogeGo makes many commitments for one
// migration key (the same template funded twice at two heights, another
// template on the same coin, another coin with the same output value, and
// a stateless key on that coin). Core relays and mines the valid sweeps and
// refunds, and rejects substituted release signatures, merged inputs and
// conflicting sweeps, in its mempool and in AuxPoW blocks. DogeGo follows
// the blocks Core mines. Both end on the same tip.
func TestCorePSTBMultiSameKey(t *testing.T) {
	f := New(t)
	flags := []string{"-p2mrheight=117", "-pstbcommitheight=118", "-pstbheight=130"}
	g := f.AddNode(NodeOptions{ExtraArgs: append(flags, "-acceptnonstdtxn=false")})
	g.Start()
	c := corePeer(f, flags...)
	f.ConnectNodes(g, c)
	miner := DeterministicKey(1)
	generatePSTBFunding(g, miner.Address)
	k0, k1 := DeterministicKey(51), DeterministicKey(52)
	legacy := fundOutputs(t, g, 1, miner, []Output{{Value: 10 * coin, PkScript: k0.PkScript()}, {Value: 10 * coin, PkScript: k1.PkScript()}})
	mineOK(t, g, []*wire.Tx{legacy}, BlockOptions{})
	lid := TxIDHex(legacy)
	in0, in1 := []map[string]any{outRef(lid, 0)}, []map[string]any{outRef(lid, 1)}
	w0, w1 := []string{k0.WIF}, []string{k1.WIF}
	prepareP2MR(t, g, miner)
	mig, migStateless := newP2MRAddr(t, g, "B", true), newP2MRAddr(t, g, "B", false)
	dest := newP2MRAddr(t, g, "D", false)
	activateMigration(t, g, miner, dest) // 130
	sameTip(t, g, c)

	a := createRecord(t, g, in0, w0, mig, nil)                       // coin 0: 10 DOGE to mig
	a2 := createRecord(t, g, in0, w0, mig, map[string]any{"": 9.99}) // coin 0, other template
	b := createRecord(t, g, in1, w1, mig, nil)                       // coin 1: same key, same value
	s := createRecord(t, g, in1, w1, migStateless, nil)              // coin 1, stateless key
	if a["pq_key"] != b["pq_key"] || a["output_koinu"] != b["output_koinu"] || a["record"] == b["record"] || a["record"] == a2["record"] {
		t.Fatal("expected distinct records of one key")
	}
	f1 := coreMultiFunding(t, g, 2, []Output{
		coreMultiOut(t, a, coin/100),  // 0: A
		coreMultiOut(t, a, 3*coin/2),  // 1: A again
		coreMultiOut(t, a2, 3*coin/2), // 2: A2
		coreMultiOut(t, b, coin/100),  // 3: B
		coreMultiOut(t, s, coin/100),  // 4: S
	})
	// Core relays the funding to DogeGo and mines it.
	if _, err := c.SendRawTransaction(TxHex(f1)); err != nil {
		t.Fatal(err)
	}
	id1 := TxIDHex(f1)
	waitCoreRelay(t, f, g, id1)
	mineCore(t, c, dest)
	checkAuxPayment(t, g, c, 131, id1)
	// DogeGo funds A a third time and mines it (AuxPoW); Core follows.
	g.GenerateAuxPow(1, dest)
	f2 := coreMultiFunding(t, g, 3, []Output{coreMultiOut(t, a, 3*coin/2)})
	if _, err := g.SendRawTransaction(TxHex(f2)); err != nil {
		t.Fatal(err)
	}
	id2 := TxIDHex(f2)
	waitMempool(t, f, c, id2, true)
	g.GenerateAuxPow(1, dest)
	checkAuxPayment(t, g, c, 133, id2)

	ref := func(rec map[string]any, txid string, vout int) map[string]any {
		return map[string]any{"txid": txid, "vout": vout, "record": rec["record"]}
	}
	sign := func(inputs []map[string]any, wifs []string, rec map[string]any, txid string, vout int) string {
		t.Helper()
		return mustSweep(t, g, inputs, nil, wifs, ref(rec, txid, vout), nil)["hex"].(string)
	}
	sA, sA1, sA2 := sign(in0, w0, a, id1, 0), sign(in0, w0, a, id1, 1), sign(in0, w0, a2, id1, 2)
	sB, sS, sLate := sign(in1, w1, b, id1, 3), sign(in1, w1, s, id1, 4), sign(in0, w0, a, id2, 0)
	toHeight(t, g, 140, dest) // next 141: the fundings from 131 qualify
	sameTip(t, g, c)
	sendExpectErr(t, c, sLate, "", "funding from 133 at 141")
	rejectAux(t, g, c, []*wire.Tx{decodeTx(t, sLate)}, BlockOptions{}, "funding from 133 at 141")

	// Each release signature fits only its own sweep, even for the same
	// template or the same key and output value.
	for _, pair := range [][2]string{{sA, sA1}, {sA1, sA}, {sA, sA2}, {sB, sA}, {sA, sB}, {sLate, sA}} {
		bad := decodeTx(t, pair[1])
		bad.Vin[len(bad.Vin)-1].Witness[0] = coreMultiRelease(t, pair[0])
		sendExpectErr(t, c, TxHex(bad), "", "substituted release signature")
		rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, "substituted release signature")
	}
	// Two templates of one key with the same value, merged into one sweep.
	ta, tb := decodeTx(t, sA), decodeTx(t, sB)
	for _, anchor := range []wire.TxIn{ta.Vin[1], tb.Vin[1]} {
		merged := &wire.Tx{Version: 2, LockTime: ta.LockTime, Vin: []wire.TxIn{ta.Vin[0], tb.Vin[0], anchor}, Vout: ta.Vout}
		sendExpectErr(t, c, TxHex(merged), "", "merged legacy inputs")
		rejectAux(t, g, c, []*wire.Tx{merged}, BlockOptions{}, "merged legacy inputs")
	}
	// Two valid sweeps of the same coin (A and A2) in one block.
	rejectAux(t, g, c, []*wire.Tx{decodeTx(t, sA), decodeTx(t, sA2)}, BlockOptions{}, "two sweeps of one coin")

	// A through Core, B through DogeGo. S spends B's coin: a conflict.
	idA, err := c.SendRawTransaction(sA)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := g.SendRawTransaction(sB)
	if err != nil {
		t.Fatal(err)
	}
	waitCoreRelay(t, f, g, idA)
	waitMempool(t, f, c, idB, true)
	sendExpectErr(t, c, sS, "", "conflicting sweep on Core")
	sendExpectErr(t, g, sS, "", "conflicting sweep on DogeGo")
	mineCore(t, c, dest)
	checkAuxPayment(t, g, c, 141, idA)
	checkAuxPayment(t, g, c, 141, idB)
	for _, raw := range []string{sA1, sA2, sS, sLate} {
		for _, n := range []*Node{c, g} {
			sendExpectErr(t, n, raw, "", "sweep of spent coins")
		}
	}

	// The unused commitments keep their refunds, each at its own height:
	// 431 for the fundings from 131, 433 for the one from 133.
	toHeight(t, g, 429, dest)
	sameTip(t, g, c)
	g.GenerateAuxPow(1, dest) // 430
	sameTip(t, g, c)
	var r1, r2, rLate map[string]any
	g.Call(&r1, "createpstbrefund", ref(a, id1, 1), coin/50)
	g.Call(&r2, "createpstbrefund", ref(a2, id1, 2), coin/50)
	// Another funding under the first refund's signature.
	bad := decodeTx(t, r1["hex"].(string))
	bad.Vin[0].PrevIdx = 2
	sendExpectErr(t, c, TxHex(bad), "", "refund signature for another funding")
	rejectAux(t, g, c, []*wire.Tx{bad}, BlockOptions{}, "refund signature for another funding")
	rid1, err := c.SendRawTransaction(r1["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	rid2, err := g.SendRawTransaction(r2["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	waitCoreRelay(t, f, g, rid1)
	waitMempool(t, f, c, rid2, true)
	if err := g.RPC.Call(nil, "createpstbrefund", ref(a, id2, 0), coin/50); err == nil {
		t.Fatal("refund of the later funding at 431")
	}
	mineCore(t, c, dest)
	checkAuxPayment(t, g, c, 431, rid1)
	checkAuxPayment(t, g, c, 431, rid2)
	toHeight(t, g, 432, dest)
	sameTip(t, g, c)
	g.Call(&rLate, "createpstbrefund", ref(a, id2, 0), coin/50)
	ridLate, err := c.SendRawTransaction(rLate["hex"].(string))
	if err != nil {
		t.Fatal(err)
	}
	waitCoreRelay(t, f, g, ridLate)
	mineCore(t, c, dest)
	checkAuxPayment(t, g, c, 433, ridLate)
	for _, n := range []*Node{g, c} {
		for _, out := range []struct {
			txid string
			vout int
		}{{id1, 1}, {id1, 2}, {id2, 0}} {
			if getTxOut(t, n, out.txid, out.vout, false) != nil {
				t.Fatalf("node %d: funding %s:%d not refunded", n.Index, out.txid, out.vout)
			}
		}
	}
	sameTip(t, g, c)
}

// waitCoreRelay waits for a transaction that Core relays to DogeGo.
// Core sends transaction announcements on a random timer
// (PoissonNextSend with INVENTORY_BROADCAST_INTERVAL = 5 s, the full
// interval for an inbound peer, and DogeGo dials Core here). Measured
// delays reached 17 s, so the 15 s of waitMempool is too short for this
// direction. 60 s matches the other Core relay waits in this folder.
func waitCoreRelay(t *testing.T, f *Framework, n *Node, txid string) {
	t.Helper()
	f.WaitFor(fmt.Sprintf("node%d mempool has %s (Core relay)", n.Index, txid), 60*time.Second, func() bool {
		return inMempool(t, n, txid)
	})
}
