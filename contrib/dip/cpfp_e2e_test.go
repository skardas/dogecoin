//go:build regtest

// SPDX-License-Identifier: MIT
package regtest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"dogego/wire"
)

// End-to-end PSTB migration with a CPFP package, once with DogeGo as the
// originating node and once with Core. The other two nodes (one DogeGo, one
// Core) only receive over P2P.
//
// Fee policy (explicit, the same on all three nodes):
//   - -minrelaytxfee=0.01 DOGE/kB (RECOMMENDED_MIN_TX_FEE, ten times the
//     default 0.001 DOGE/kB; raised, never lowered).
//   - The commitment holds 0.001 DOGE, the default -harddustlimit, which is
//     the smallest standard output value. The sweep pays all legacy coins
//     (1,000 DOGE) to the migration key, so its fee is exactly the
//     commitment value and it is below the standalone fee floor.
//   - The child pays so that the package pays 0.02 DOGE/kB: above the relay
//     floor and above the default -blockmintxfee (0.01 DOGE/kB), so the
//     default mining policy of both implementations selects the package.
//
// Steps (numbers as in the acceptance list): (1) the sweep alone is not
// relayed: sent over P2P it is refused by every node and no mempool has it
// (RPC rejection is tested with a low-priority sweep in
// TestCoreCPFPSweepAloneRPC, because Core's sendrawtransaction admits this
// high-priority sweep); (2) the child alone
// cannot enter without its parent; (3) submitpackage on the originating node;
// (4) both in its mempool; (5)+(6) both reach the DogeGo and Core remote
// mempools over P2P before any block; (8)+(9) a normal AuxPoW block mines
// both, parent first; (10) all nodes have the same tip; (11) balances and
// fees; (12) the second test swaps the roles.
func TestCoreCPFPE2EGoOrigin(t *testing.T) { xpE2E(t, false) }

func TestCoreCPFPE2ECoreOrigin(t *testing.T) { xpE2E(t, true) }

func xpE2E(t *testing.T, coreOrigin bool) {
	f := New(t)
	b := xpGo(f, xpRaisedRelay) // builder and DogeGo node
	var o, rGo, rCore *Node
	var p *xpPlan
	if coreOrigin {
		o = xpCore(f, "", xpRaisedRelay)
		rGo = b
		rCore = xpCore(f, "", xpRaisedRelay)
	} else {
		o = b
		rGo = xpGo(f, xpRaisedRelay)
		rCore = xpCore(f, "", xpRaisedRelay)
	}
	nodes := []*Node{o, rGo, rCore}
	// Star: each remote is linked only to the originating node.
	xpLink(f, rGo, o)
	xpLink(f, rCore, o)
	// Core's sendrawtransaction admits a free transaction with enough coin
	// age priority (fLimitFree=false and -relaypriority). A sweep of 1,000
	// old DOGE always has that priority. To keep the test network clean, the
	// Core sendrawtransaction check of step (1) runs on a separate Core node
	// with the same binary and policy that is unlinked after the chain.
	probe := xpCore(f, "", xpRaisedRelay)
	xpLink(f, probe, b)
	// The same check on an isolated DogeGo node (DogeGo follows Core's
	// priority rules, so it is expected to give the same answer).
	goProbe := xpGo(f, xpRaisedRelay)
	xpLink(f, goProbe, b)
	legacy := []int64{500 * coin, 300 * coin, 200 * coin} // 1,000 DOGE
	if coreOrigin {
		p = xpCorePlan(t, "E2E-core", o, xpHardDust, legacy...)
	} else {
		p = xpGoPlan(t, "E2E-go", "go", o, xpHardDust, legacy...)
	}
	xpChain(t, f, b, append(append([]*Node{}, nodes...), probe, goProbe), p)
	disconnectPair(f, probe, b)
	disconnectPair(f, goProbe, b)
	dest := newP2MRAddr(t, b, "D", false)
	xpCheckRelayFee(t, map[*Node]int64{o: xpRaisedRelay, rGo: xpRaisedRelay, rCore: xpRaisedRelay, probe: xpRaisedRelay, goProbe: xpRaisedRelay})
	pid := p.pid()
	ps := xpVsize(t, p.sweep)
	floor := xpFeeFor(xpRaisedRelay, ps)
	t.Logf("E2E-EVIDENCE origin %s, remotes %s and %s", xpName(o), xpName(rGo), xpName(rCore))
	t.Logf("E2E-EVIDENCE legacy balance %s DOGE, commitment %s DOGE (hard dust limit), sweep %s vsize %d fee %s DOGE, standalone floor at 0.01 DOGE/kB %s DOGE",
		xpDOGE(p.legacyTotal()), xpDOGE(p.commit), pid, ps, xpDOGE(p.parentFee()), xpDOGE(floor))
	if p.legacyTotal() != 1000*coin || p.parentFee() != p.commit || floor <= p.parentFee() {
		t.Fatalf("fixture: legacy %d, sweep fee %d, floor %d", p.legacyTotal(), p.parentFee(), floor)
	}
	for _, n := range nodes {
		if n.BlockCount() != 129 || len(n.RawMempool()) != 0 {
			t.Fatalf("%s: height %d, mempool %v", xpName(n), n.BlockCount(), n.RawMempool())
		}
	}

	// (1) The sweep alone is not relayed: a raw P2P peer sends it to every
	// node; every node refuses it and none has it in its mempool.
	for _, n := range nodes {
		xpP2PAlone(t, n, p.sweep, "(1) sweep alone")
	}
	for _, n := range nodes {
		xpNever(t, n, time.Second, pid)
	}
	t.Logf("E2E-EVIDENCE (1) no node has sweep %s in its mempool", pid)

	// Not part of step (1): sendrawtransaction of this sweep on the isolated
	// probe nodes. Core 0.14 admits it (sendrawtransaction uses
	// fLimitFree=false, and 1,000 old DOGE give a coin age priority above
	// AllowFree), which is expected Core behaviour. RPC rejection is tested
	// with a low-priority sweep in TestCoreCPFPSweepAloneRPC.
	coreAdmits := false
	for _, n := range []*Node{probe, goProbe} {
		_, err := n.SendRawTransaction(p.sweepHex)
		if err == nil {
			var e map[string]any
			n.Call(&e, "getmempoolentry", pid)
			t.Logf("E2E-EVIDENCE sendrawtransaction on isolated %s admitted the high-priority sweep (expected Core 0.14 behaviour): fee %s DOGE, floor %s DOGE, startingpriority %v",
				xpName(n), xpDOGE(p.parentFee()), xpDOGE(floor), e["startingpriority"])
		} else {
			t.Logf("E2E-EVIDENCE sendrawtransaction on isolated %s refused the sweep: %v", xpName(n), err)
		}
		if n == probe {
			coreAdmits = err == nil
		} else if (err == nil) != coreAdmits {
			t.Errorf("GO-FINDING: DogeGo sendrawtransaction of the high-priority sweep: admitted %v, Core admitted %v (%v)", err == nil, coreAdmits, err)
		}
	}

	// (2) The child alone, before its parent is anywhere.
	child, wallet := xpWalletChild(t, p, o, 2*xpRaisedRelay)
	cid := TxIDHex(child)
	childFee := xpInt(wallet["child_fee_koinu"])
	t.Logf("E2E-EVIDENCE createpstbcpfp on %s: %s", xpName(o), xpJSON(wallet))
	if len(child.Vin) != 1 || child.Vin[0].PrevIdx != 0 || xpPrevTxid(child) != pid {
		t.Fatalf("child does not spend sweep output 0 only")
	}
	for _, n := range nodes {
		_, err := n.SendRawTransaction(TxHex(child))
		if err == nil {
			t.Fatalf("(2) %s accepted the child alone", xpName(n))
		}
		t.Logf("E2E-EVIDENCE (2) %s sendrawtransaction child alone: %v", xpName(n), err)
	}
	for _, n := range nodes {
		xpP2PAlone(t, n, child, "(2) child alone")
	}
	for _, n := range nodes {
		xpNever(t, n, time.Second, pid, cid)
	}

	// (3) submitpackage on the originating node.
	submitted := time.Now()
	res := xpSubmit(t, o, p.sweepHex, TxHex(child))
	t.Logf("E2E-EVIDENCE (3) submitpackage on %s: %s", xpName(o), xpJSON(res))
	sum := xpExpectSuccess(t, o, res, p.commit, childFee)
	size := xpInt(sum["package_size"])
	if size < ps+xpVsize(t, child) || xpKoinu(sum["required_fee"]) <= p.commit {
		t.Fatalf("(3) package_size %d (vsizes %d + %d), required_fee %v", size, ps, xpVsize(t, child), sum["required_fee"])
	}
	t.Logf("E2E-EVIDENCE (3) package fee %s DOGE, size %d vB, feerate %s DOGE/kB, required fee %s DOGE",
		xpDOGE(xpKoinu(sum["package_fee"])), size, xpDOGE(xpKoinu(sum["package_feerate"])), xpDOGE(xpKoinu(sum["required_fee"])))

	// (4) Both in the originating mempool.
	xpWaitBoth(t, f, o, pid, cid, 5*time.Second)
	t.Logf("E2E-EVIDENCE (4) %s mempool: %v", xpName(o), o.RawMempool())

	// (5)+(6) Both reach the remote DogeGo and Core mempools over P2P. No
	// RPC submission on those nodes, and no block until both have them.
	got := map[*Node]time.Duration{}
	f.WaitFor("both remotes have sweep and child", xpRelayWait, func() bool {
		for _, n := range []*Node{rGo, rCore} {
			if _, ok := got[n]; !ok {
				if m := xpMempool(t, n); m[pid] && m[cid] {
					got[n] = time.Since(submitted)
				}
			}
		}
		return len(got) == 2
	})
	for _, n := range []*Node{rGo, rCore} {
		if fp, fc := xpEntryFee(t, n, pid), xpEntryFee(t, n, cid); fp != p.commit || fc != childFee {
			t.Fatalf("%s mempool fees %d and %d", xpName(n), fp, fc)
		}
		t.Logf("E2E-EVIDENCE (5)(6) %s got sweep %s and child %s over P2P %s after submitpackage; getrawmempool %v", xpName(n), pid, cid, got[n].Round(time.Millisecond), n.RawMempool())
		t.Logf("E2E-EVIDENCE (5)(6) %s log for the child: %s", xpName(n), strings.Join(xpLogLines(n, cid), " | "))
	}
	t.Logf("E2E-EVIDENCE (5)(6) %s log for the child: %s", xpName(o), strings.Join(xpLogLines(o, cid), " | "))
	for _, n := range nodes {
		if n.BlockCount() != 129 {
			t.Fatalf("a block appeared before relay finished: %s at %d", xpName(n), n.BlockCount())
		}
		xpNoBans(t, n)
	}

	// (8)+(9) A normal AuxPoW block from the originating node mines both.
	cb129 := xpCoinbaseValue(t, rCore, 129)
	if len(blockAt(t, rCore, 129).Tx) != 1 {
		t.Fatal("block 129 is not empty")
	}
	if coreOrigin {
		mineCore(t, o, dest)
	} else {
		o.GenerateAuxPow(1, dest)
	}
	xpSync(t, f, nodes...)
	hash := xpExpectMinedInOrder(t, 130, pid, cid, nodes...)
	for _, n := range nodes {
		if blockAt(t, n, 130).Version&0x100 == 0 {
			t.Fatalf("%s block 130 is not AuxPoW", xpName(n))
		}
		xpWaitGone(t, f, n, pid, cid)
	}
	t.Logf("E2E-EVIDENCE (8)(9) block 130 %s mined by %s: %v", hash, xpName(o), blockAt(t, o, 130).Tx)

	// (10) The same tip on both implementations.
	t.Logf("E2E-EVIDENCE (10) tip 130 %s on %s, %s and %s", o.BestBlockHash(), xpName(o), xpName(rGo), xpName(rCore))

	// (11) Balances and fees.
	for _, n := range nodes {
		out := getTxOut(t, n, cid, 0, false)
		if out == nil || int64(out.Value*1e8+0.5) != p.legacyTotal()-childFee {
			t.Fatalf("%s child output %v, want %s", xpName(n), out, xpDOGE(p.legacyTotal()-childFee))
		}
		if getTxOut(t, n, pid, 0, false) != nil || getTxOut(t, n, TxIDHex(p.commitTx), int(p.commitOut), false) != nil {
			t.Fatalf("%s: sweep output or commitment unspent", xpName(n))
		}
		for _, v := range p.legacyOut {
			if getTxOut(t, n, TxIDHex(p.legacyTx), int(v), false) != nil {
				t.Fatalf("%s: legacy coin %d unspent", xpName(n), v)
			}
		}
	}
	fees := xpCoinbaseValue(t, rCore, 130) - cb129
	if fees != p.commit+childFee {
		t.Fatalf("(11) block fees %d, want sweep fee %d + child fee %d", fees, p.commit, childFee)
	}
	if v, ok := wallet["total_migration_cost_koinu"]; ok && xpInt(v) != p.commit+childFee {
		t.Fatalf("(11) wallet total_migration_cost_koinu %v", v)
	}
	if v, ok := wallet["total_migration_cost"]; ok && xpKoinu(v) != p.commit+childFee {
		t.Fatalf("(11) wallet total_migration_cost %v", v)
	}
	if coreOrigin {
		var unspent []map[string]any
		o.Call(&unspent, "listp2mrunspent")
		found := false
		for _, u := range unspent {
			if u["txid"] == cid && xpKoinu(u["amount"]) == p.legacyTotal()-childFee {
				found = true
			}
		}
		if !found {
			t.Fatalf("(11) Core wallet does not list the migrated coin %s: %v", cid, unspent)
		}
	}
	t.Logf("E2E-EVIDENCE (11) migrated %s DOGE to %s:0; sweep fee %s (= commitment consumed) + child fee %s = %s DOGE = block fees",
		xpDOGE(p.legacyTotal()-childFee), cid, xpDOGE(p.commit), xpDOGE(childFee), xpDOGE(fees))
}

// xpPrevTxid returns the txid spent by the first input of tx.
func xpPrevTxid(tx *wire.Tx) string {
	h := tx.Vin[0].PrevHash
	b := make([]byte, 32)
	for i := 0; i < 32; i++ {
		b[i] = h[31-i]
	}
	return fmt.Sprintf("%x", b)
}

// xpP2PAlone sends tx to n from a new raw peer, checks that it does not
// enter the mempool, logs the reject message and log lines, checks the peer
// is not punished and then disconnects it (which also drops what the node
// keeps for that peer).
func xpP2PAlone(t *testing.T, n *Node, tx *wire.Tx, what string) {
	t.Helper()
	id := TxIDHex(tx)
	peer := xpDial(t, n)
	peer.sendTx(tx)
	xpNever(t, n, 3*time.Second, id)
	if !peer.connected() || peer.banscore() != 0 {
		t.Fatalf("%s: %s disconnected or punished the peer (ban score %v)", what, xpName(n), peer.banscore())
	}
	rej := peer.rejectsFor(id)
	if len(rej) == 0 {
		rej = []string{"no reject message"}
	}
	t.Logf("E2E-EVIDENCE %s over P2P: %s did not take %s; %s; log: %s", what, xpName(n), id, strings.Join(rej, "; "), strings.Join(xpLogLines(n, id), " | "))
	peer.close()
}
