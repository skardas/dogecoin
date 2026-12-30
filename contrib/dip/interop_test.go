//go:build regtest

package regtest

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"dogego/wire"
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

// Keep first-DIP tests runnable against the standalone dip-p2mr branch.
func coreFunding(g *Node, address string) {
	first := g.Generate(1, address)[0]
	g.f.WaitFor("first funding block", DefaultTimeout, func() bool {
		return g.BlockCount() == 1 && g.BestBlockHash() == first
	})
	g.Generate(100, address)
}

func TestCoreP2MR(t *testing.T) {
	f := New(t)
	g := p2mrNode(f)
	g.Start()
	c := corePeer(f, "-p2mrheight=120")
	f.ConnectNodes(g, c)
	miner := DeterministicKey(1)
	coreFunding(g, miner.Address)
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
			if _, err := c.SendRawTransaction(TxHex(tx)); err == nil {
				t.Fatal("premature P2MR transaction accepted")
			}
			g.Generate(1, miner.Address)
			sameTip(t, g, c)
		}
		bad := *tx
		bad.Vin = append([]wire.TxIn(nil), tx.Vin...)
		bad.Vin[0].Witness = append([][]byte(nil), tx.Vin[0].Witness...)
		bad.Vin[0].Witness[1] = append([]byte(nil), tx.Vin[0].Witness[1]...)
		item := bad.Vin[0].Witness[1]
		item[len(item)-1] ^= 1
		if _, err := c.SendRawTransaction(TxHex(&bad)); err == nil {
			t.Fatal("bad signature accepted")
		}
		if i == 0 {
			rejectAux(t, g, c, []*wire.Tx{tx}, BlockOptions{NoWitnessCommitment: true}, "missing witness commitment")
			rejectAux(t, g, c, []*wire.Tx{&bad}, BlockOptions{}, "invalid signature")
		}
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
		if !blockHas(blockAt(t, g, g.BlockCount()), id) {
			t.Fatal("transaction not mined")
		}
	}
	checkDeployment(t, c, "p2mr", 120, true)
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
	restartCore(t, c, tip, "-p2mrheight=121")
}

// Build one merged-mined candidate and submit identical bytes to both nodes.
func auxCandidate(t *testing.T, n *Node, txs []*wire.Tx, opts BlockOptions) []byte {
	t.Helper()
	raw, _, err := BuildBlock(n, txs, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw[1] |= 1 // AuxPoW version bit
	proof, err := SolveAuxBlock(BlockHashDisplay(raw), "207fffff")
	if err != nil {
		t.Fatal(err)
	}
	aux, err := hex.DecodeString(proof)
	if err != nil {
		t.Fatal(err)
	}
	return append(append(raw[:80:80], aux...), raw[80:]...)
}

func rejectAux(t *testing.T, g, c *Node, txs []*wire.Tx, opts BlockOptions, name string) {
	t.Helper()
	sameTip(t, g, c)
	raw := auxCandidate(t, g, txs, opts)
	for _, n := range []*Node{c, g} {
		tip := n.BestBlockHash()
		var reason any
		err := n.RPC.Call(&reason, "submitblock", hex.EncodeToString(raw))
		if err != nil || reason == nil || reason == "" || n.BestBlockHash() != tip {
			t.Fatalf("%s: node %d unexpected response %v, %v", name, n.Index, reason, err)
		}
		t.Logf("%s: node %d rejected %v", name, n.Index, reason)
	}
}

func restartCore(t *testing.T, c *Node, tip string, changed ...string) {
	t.Helper()
	c.Stop()
	args := append([]string{"-regtest", "-datadir=" + c.DataDir}, changed...)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, os.Getenv("CORE_BIN"), args...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "DIP heights changed") {
		t.Fatalf("changed deployment not rejected: %v %s", err, out)
	}
	old := c.f.bin
	defer func() { c.f.bin = old }()
	c.f.bin = os.Getenv("CORE_LAUNCHER")
	c.Start()
	if c.BestBlockHash() != tip {
		t.Fatal("Core restart lost chain tip")
	}
}

func checkDeployment(t *testing.T, c *Node, name string, height int64, active bool) {
	t.Helper()
	var info struct {
		Softforks []struct {
			ID     string
			Height int64
			Reject struct{ Status bool }
		}
	}
	c.Call(&info, "getblockchaininfo")
	for _, d := range info.Softforks {
		if d.ID == name && d.Height == height && d.Reject.Status == active {
			return
		}
	}
	t.Fatalf("wrong deployment %s at tip %d: %+v", name, c.BlockCount(), info)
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
