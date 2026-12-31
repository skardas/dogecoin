package pstb

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"dogego/wire"
)

// Verifies Core-wallet-signed PSTB releases and refunds with the DogeGo
// verifier. Overlay into dogego/consensus/pstb and set CORE_SIGNED to the
// export of pstb_wallet.py (CORE_SIGNED_OUT).
func TestCoreWalletSignedReleasesAndRefunds(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("CORE_SIGNED"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Genesis                   string
		Commit, Activation, Delay int64
		Txs                       []struct {
			Kind   string
			Hex    string
			Height int64
			Spent  []struct {
				Height, Value int64
				Script        string
			}
		}
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	g, _ := hex.DecodeString(f.Genesis)
	var genesis [32]byte
	for i := range g {
		genesis[i] = g[31-i]
	}
	counts := map[string]int{}
	for n, rec := range f.Txs {
		raw, _ := hex.DecodeString(rec.Hex)
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			t.Fatal(err)
		}
		spent := make([]SpentOutput, len(rec.Spent))
		for i, s := range rec.Spent {
			spent[i] = SpentOutput{Height: s.Height, Value: s.Value}
			spent[i].PkScript, _ = hex.DecodeString(s.Script)
		}
		ctx := Context{Genesis: genesis, Height: rec.Height, CommitHeight: f.Commit,
			ActivationHeight: f.Activation, Delay: f.Delay}
		verify := func() error {
			if rec.Kind == "refund" {
				return VerifyRefund(ctx, tx, spent[0])
			}
			return VerifySweep(ctx, tx, spent)
		}
		if err := verify(); err != nil {
			t.Fatalf("%s %d: %v", rec.Kind, n, err)
		}
		// The sweep rules do not check ECDSA. Check the 0x02 signatures
		// here too: each one covers every outpoint, also the commitment.
		if rec.Kind != "refund" && !legacyOK(tx, spent) {
			t.Fatalf("%s %d: legacy signature", rec.Kind, n)
		}
		// Change the payment, the last output. In v3 only the migration
		// key signs it.
		tx.Vout[len(tx.Vout)-1].Value--
		if verify() == nil {
			t.Fatalf("%s %d: tampered output accepted", rec.Kind, n)
		}
		counts[rec.Kind]++
	}
	if counts["release"] < 2 || counts["refund"] < 1 {
		t.Fatalf("exported %v", counts)
	}
	t.Logf("verified Core-signed PSTB transactions: %v", counts)
}
