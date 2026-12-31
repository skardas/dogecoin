# Dogecoin wallet migration vectors

Start with [PSTB](pstb.json) and find `cutover-sweep`. It spends three legacy
coins and the commitment from `fund-40`. Its fee is one koinu. In the same
block, `cpfp-child` spends a parent output and pays 10,000,000 koinu.
The transactions refer to the bundled chain. Use a fresh isolated regtest
environment. Never broadcast these fixtures on a live network.

| File | DogeGo branch | Core branch | Activation heights | Named transactions | Accepted blocks | Rejected candidates |
|---|---|---|---|---:|---:|---:|
| [P2MR](p2mr.json) | dip-p2mr | p2mr | P2MR 120 | 5 | 123 | 18 |
| [PMKB](pmkb.json) | dip-pmkb | pmkb | P2MR 120, PMKB 140 | 5 | 142 | 16 |
| [PSTB](pstb.json) | dip-pstb | pstb | P2MR 117, commit 118, enforcement 130 | 8 | 431 | 22 |

**PSTB v3** (branches `dip-pstb-v3` and `pstb-v3`) changes the legacy hash
type to 0x83 and picks the payment at release. `pstb.json` is a PSTB v2
chain, so a v3 node rejects its sweeps and `replay.py pstb` stops with a
note on the v3 branches. `audit.py` still checks the v2 data offline. v3
byte vectors are in DogeGo `core/consensus/pstb/testdata/dip3.txt`, with
an independent standard-library check in `check_v3.py`.

## Try one wallet transaction

Run from the repository root. Python 3.9+ needs only the standard library.

```sh
python3 -B wallet-vectors/audit.py
python3 - <<'PY'
import json
with open("wallet-vectors/pstb.json") as f:
    txs = json.load(f)["transactions"]
t = next(t for t in txs if t["name"] == "cutover-sweep")
print(t["txid"], t["fee_koinu"], t["pstb"]["release_digest"])
print(t["raw"])
PY
```

Decode `raw` with your wallet. Check the transaction IDs, input order,
prevout values, heights, sequences and output scripts. Rebuild the signing
messages before comparing signatures. Signers can use randomness. The
fixtures contain public data and signed transactions. No private keys are
required. The offline audit reconstructs the JSON from the blocks and checks
digests and bindings. Run the node tests for signature and consensus checks.

## Replay the chain

Use the matching branch above. For Core, build with `--enable-dip-regtest`
as described in `contrib/dip/README.md`. For DogeGo, build from `core`.
Run each example in its own repository. Replace `pstb` with `p2mr` or
`pmkb` for the other branches. Use a network-isolated environment with
loopback available, such as a container with `--network none`.

```sh
# skardas/dogecoin, branch pstb
python3 -B wallet-vectors/replay.py pstb core ./src/dogecoind

# skardas/dogego, branch dip-pstb
(cd core && go build -o ../vector-node ./cmd/dogego)
python3 -B wallet-vectors/replay.py pstb go ./vector-node
```

The runner starts a temporary node, checks genesis, sets mock time, submits
each candidate to its intended parent and checks the exact rejection and
unchanged tip. It checks every accepted block hash, then disconnects and
reconsiders the tip. PMKB also checks proof selection by vout and record,
mempool admission of both sweeps, and proof availability before, during
and after disconnecting the carrier block. A successful run prints PASS
and the expected tip. Each `*.blocks.json.gz` contains full block hex in
height order starting at 1, a txid-to-name map and invalid alternatives.

## What to compare

All amounts are integer koinu (100,000,000 per DOGE). Hex encodes bytes in
wire order except display IDs such as txid, wtxid, genesis and final_tip.
`stripped` omits witness data. `outpoint_wire` includes the output index.
`address` is provided for native P2MR programs. Use the script for other
outputs. Each negative case has the raw transaction, target height and
observed rejection per engine. A block can fail several checks. The message
identifies the first failure reported by that engine.

* **P2MR** covers A (P-521), B (SHRINCS), C (Falcon) and D (SHRINCS plus
  Falcon). Compare key commitments, root, spend digest and clause digests.
  Negatives change signatures, amounts, leaf data and control bytes.
* **PMKB** publishes at 131 and 132 through a normal transaction and a
  coinbase. Sweeps at 141 and 142 exercise multiple keys, repeated keys,
  and stateful and stateless signatures. Compare the carrier, proof,
  siblings, Merkle root, migration root R, sorted key list K, approval M,
  joint signature S, record C and payment digest. Negatives include age 9,
  malformed proofs, changed signatures, input ordering and double spending.
* **PSTB v2** uses a 40-byte body at 119, then a sweep at 130 with locktime
  129 and legacy sighash 0x81. Compare R, M0, M, the template T0, X, Y,
  commitment C and release digest. Two 72-byte bodies at 131 exercise
  release at 141 and refund at 431. Check refund root F and refund digest.
  Negatives include ages 9 and 299, incorrect sighash, locktime, sequence,
  changed payment, control data and refund redirection.

These are fixed interoperability examples signed using the Go test harness.
Core independently validates the spends. The CPFP example tests block
inclusion. It does not measure peer package relay or miner selection. This
suite does not establish exhaustive wallet, network or code coverage.
