package p2mr

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"dogego/wire"
)

// Verifies Core-wallet-signed P2MR inputs with the DogeGo verifier.
// Overlay into dogego/consensus/p2mr and set CORE_SIGNED to the export
// of p2mr_wallet.py (CORE_SIGNED_OUT).
func TestCoreWalletSignedInputs(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("CORE_SIGNED"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Genesis string
		Txs     []struct {
			Hex   string
			Spent []struct {
				Value  int64
				Script string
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
	checked := 0
	for n, rec := range f.Txs {
		raw, _ := hex.DecodeString(rec.Hex)
		tx, err := wire.DeserializeTx(raw)
		if err != nil {
			t.Fatal(err)
		}
		spent := make([]SpentOutput, len(rec.Spent))
		for i, s := range rec.Spent {
			spent[i].Value = s.Value
			spent[i].PkScript, _ = hex.DecodeString(s.Script)
		}
		cache, err := NewSigHashCache(tx, spent)
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range spent {
			if len(s.PkScript) != 34 || s.PkScript[0] != 0x52 {
				continue
			}
			var root [32]byte
			copy(root[:], s.PkScript[2:])
			if _, err := VerifyInput(InputContext{Tx: tx, Index: i, Cache: cache, Genesis: genesis}, root); err != nil {
				t.Fatalf("tx %d input %d: %v", n, i, err)
			}
			checked++
		}
	}
	if checked < 6 {
		t.Fatalf("only %d inputs checked", checked)
	}
	t.Logf("verified %d Core-signed P2MR inputs", checked)
}
