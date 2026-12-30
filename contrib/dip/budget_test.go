//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"testing"

	"dogego/wire"
)

// Exercise both edges of the shared budget with real signatures and a
// single AuxPoW child block. 11*2650 + 31*350 = 40,000 per transaction.
func TestCoreP2MRAuxBudget(t *testing.T) {
	f := New(t)
	g := p2mrNode(f)
	g.Start()
	c := corePeer(f, "-p2mrheight=120")
	f.ConnectNodes(g, c)
	miner := DeterministicKey(1)
	generatePSTBFunding(g, miner.Address)
	a, falcon := mustKey(t, "A", 410), mustKey(t, "C", 411)
	const per = 42
	var outs []Output
	var keys []*P2MRKey
	for i := 0; i < per*10+1; i++ {
		k := falcon
		if i < per*10 && i%per < 11 {
			k = a
		}
		keys = append(keys, k)
		outs = append(outs, Output{Value: 2 * coin, PkScript: k.PkScript()})
	}
	funding := fundOutputs(t, g, 1, miner, outs)
	mineOK(t, g, []*wire.Tx{funding}, BlockOptions{})
	toHeight(t, g, 119, miner.Address)
	sameTip(t, g, c)
	spend := func(lo, hi int) *wire.Tx {
		var in []Prev
		for i := lo; i < hi; i++ {
			in = append(in, prevOf(funding, uint32(i)))
		}
		return spendP2MR(t, in, keys[lo:hi], []Output{{Value: int64(2*(hi-lo)-1) * coin, PkScript: a.PkScript()}})
	}
	rejectAux(t, g, c, []*wire.Tx{spend(9*per, 10*per+1)}, BlockOptions{}, "transaction cost 40350")
	var exact []*wire.Tx
	for i := 0; i < 10; i++ {
		exact = append(exact, spend(i*per, (i+1)*per))
	}
	rejectAux(t, g, c, append(exact, spend(10*per, 10*per+1)), BlockOptions{}, "block cost 400350")
	raw := auxCandidate(t, g, exact, BlockOptions{})
	if reason, err := SubmitBlock(g, raw); err != nil || reason != "" {
		t.Fatalf("budget equality: %s %v", reason, err)
	}
	sameTip(t, g, c)
	if c.BestBlockHash() != BlockHashDisplay(raw) {
		t.Fatal("missing 400000-unit AuxPoW block")
	}
}
