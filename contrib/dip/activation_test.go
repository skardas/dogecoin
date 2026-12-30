//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"testing"

	"dogego/wire"
)

// Keep peers disconnected so each validates identical bytes via submitblock.
func acceptAuxBoth(t *testing.T, g, c *Node, txs []*wire.Tx, name string) {
	t.Helper()
	sameTip(t, g, c)
	raw := auxCandidate(t, g, txs, BlockOptions{})
	want := BlockHashDisplay(raw)
	for _, n := range []*Node{c, g} {
		if why, err := SubmitBlock(n, raw); err != nil || why != "" || n.BestBlockHash() != want {
			t.Fatalf("%s: node %d tip %s, want %s, result %s %v", name, n.Index, n.BestBlockHash(), want, why, err)
		}
	}
	t.Logf("%s: both accepted %s", name, want)
}

func TestCoreP2MRAuxActivation(t *testing.T) {
	f := New(t)
	g := p2mrNode(f)
	g.Start()
	c := corePeer(f, "-p2mrheight=120")
	f.ConnectNodes(g, c)
	miner := DeterministicKey(1)
	coreFunding(g, miner.Address)
	toHeight(t, g, 117, miner.Address)
	// Zero-of-zero CHECKMULTISIG isolates the dummy rule from key checks.
	ms := []byte{0, 0, 0xae}
	fund := fundOutputs(t, g, 1, miner, []Output{
		{Value: 2 * coin, PkScript: ms}, {Value: 2 * coin, PkScript: ms},
		{Value: 2 * coin, PkScript: []byte{0x51}}, {Value: 2 * coin, PkScript: []byte{0x51}},
	})
	mineOK(t, g, []*wire.Tx{fund}, BlockOptions{}) // height 118
	sameTip(t, g, c)
	f.DisconnectNodes(g, c)
	spend := func(index, sequence uint32, script ...byte) *wire.Tx {
		tx, err := UnsignedTx([]Prev{prevOf(fund, index)}, []Output{{Value: coin, PkScript: []byte{0x51}}})
		if err != nil {
			t.Fatal(err)
		}
		tx.Version = 2
		tx.Vin[0].Sequence = sequence
		tx.Vin[0].Script = script
		return tx
	}
	acceptAuxBoth(t, g, c, []*wire.Tx{spend(0, 0, 0x51), spend(2, 3)}, "pre-activation")
	rejectAux(t, g, c, []*wire.Tx{spend(1, 0, 0x51)}, BlockOptions{}, "NULLDUMMY")
	rejectAux(t, g, c, []*wire.Tx{spend(3, 3)}, BlockOptions{}, "BIP68 one block early")
	rejectAux(t, g, c, []*wire.Tx{spend(3, wire.SequenceLocktimeTypeFlag|65535)}, BlockOptions{}, "BIP68 relative time")
	acceptAuxBoth(t, g, c, []*wire.Tx{spend(1, 0, 0), spend(3, 2)}, "empty dummy and exact BIP68 age")
}
