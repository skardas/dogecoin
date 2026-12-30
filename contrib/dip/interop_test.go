//go:build regtest

package regtest

import (
	"dogego/wire"
	"os"
	"testing"
	"time"
)

func corePeer(f *Framework, extra ...string) *Node {
	f.T.Helper()
	old := f.bin
	defer func() { f.bin = old }()
	f.bin = os.Getenv("CORE_LAUNCHER")
	n := f.AddNode(NodeOptions{ExtraArgs: extra})
	n.Start()
	return n
}
func sameTip(t *testing.T, a, b *Node) {
	t.Helper()
	if err := WaitFor(15*time.Second, func() bool { return a.BestBlockHash() == b.BestBlockHash() }); err != nil {
		t.Fatalf("chain mismatch: %d %s vs %d %s", a.BlockCount(), a.BestBlockHash(), b.BlockCount(), b.BestBlockHash())
	}
	t.Log("shared tip", a.BlockCount(), a.BestBlockHash())
}
func TestCoreP2MR(t *testing.T) {
	f := New(t)
	g := p2mrNode(f)
	g.Start()
	c := corePeer(f, "-p2mrheight=120")
	f.ConnectNodes(g, c)
	miner := DeterministicKey(1)
	generatePSTBFunding(g, miner.Address)
	sameTip(t, g, c)
	var keys []*P2MRKey
	var outs []Output
	for i, pol := range []string{"A", "B", "C", "D"} {
		k := mustKey(t, pol, i+20)
		keys = append(keys, k)
		outs = append(outs, Output{Value: 10 * coin, PkScript: k.PkScript()})
	}
	fund := fundOutputs(t, g, 1, miner, outs)
	mineOK(t, g, []*wire.Tx{fund}, BlockOptions{})
	toHeight(t, g, 118, miner.Address)
	sameTip(t, g, c)
	for i, k := range keys {
		tx := spendP2MR(t, []Prev{prevOf(fund, uint32(i))}, []*P2MRKey{k}, []Output{{Value: 10*coin - coin/10, PkScript: keys[0].PkScript()}})
		if i == 0 {
			sendExpectErr(t, c, TxHex(tx), "", "preactivation")
			g.Generate(1, miner.Address)
			sameTip(t, g, c)
		}
		bad := decodeTx(t, TxHex(tx))
		item := bad.Vin[0].Witness[1]
		item[len(item)-1] ^= 1
		sendExpectErr(t, c, TxHex(bad), "", "invalid signature")
		initiator, receiver := g, c
		if i%2 == 1 {
			initiator, receiver = c, g
		}
		id, err := initiator.SendRawTransaction(TxHex(tx))
		if err != nil {
			t.Fatal(err)
		}
		if err := WaitFor(60*time.Second, func() bool {
			var ids []string
			receiver.Call(&ids, "getrawmempool")
			for _, v := range ids {
				if v == id {
					return true
				}
			}
			return false
		}); err != nil {
			t.Fatal(err)
		}
		t.Logf("policy %c relay %d -> %d", 'A'+i, initiator.Index, receiver.Index)
		if i == 2 {
			var a struct{ IsValid bool }
			c.Call(&a, "validateaddress", k.Address())
			if !a.IsValid {
				t.Fatal("invalid recipient")
			}
			c.Call(&a, "validateaddress", k.Address()+"q")
			if a.IsValid {
				t.Fatal("invalid checksum accepted")
			}
			mineCore(t, c, k.Address())
		} else {
			receiver.GenerateAuxPow(1, miner.Address)
		}
		sameTip(t, g, c)
		if !inBlock(t, g, g.BlockCount(), id) {
			t.Fatal("transaction not mined")
		}
	}
	tip := c.BestBlockHash()
	c.Call(nil, "invalidateblock", tip)
	if c.BlockCount() != 122 {
		t.Fatal("disconnect failed")
	}
	c.Call(nil, "reconsiderblock", tip)
	sameTip(t, g, c)
	var ok bool
	c.Call(&ok, "verifychain", 4, 0)
	if !ok {
		t.Fatal("verifychain failed")
	}
}

func mineCore(t *testing.T, c *Node, address string) {
	t.Helper()
	var ab map[string]any
	c.Call(&ab, "createauxblock", address)
	proof, err := SolveAuxBlock(ab["hash"].(string), ab["bits"].(string))
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	c.Call(&ok, "submitauxblock", ab["hash"], proof)
	if !ok {
		t.Fatal("AuxPoW rejected")
	}
}
