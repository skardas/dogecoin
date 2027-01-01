# Dogecoin wallet migration vectors

Start with [PSTB](pstb.json) and find `release-plan-1`. It spends two legacy
coins and a commitment, and pays all the legacy coins to the plan's
migration key. Its fee is the commitment value, one DOGE.
The transactions refer to the bundled chain. Use a fresh isolated regtest
environment. Never broadcast these fixtures on a live network.

| File | DogeGo branch | Core branch | Activation heights | Named transactions | Accepted blocks | Rejected candidates |
|---|---|---|---|---:|---:|---:|
| [P2MR](p2mr.json) | dip-p2mr | p2mr | P2MR 120 | 5 | 123 | 18 |
| [PMKB](pmkb.json) | dip-pmkb | pmkb | P2MR 120, PMKB 140 | 5 | 142 | 16 |
| [PSTB](pstb.json) | dip-pstb-v3 | pstb-v3 | P2MR 117, commit 118, enforcement 130 | 3 | 421 | 0 |

The PSTB chain was recorded by the Core wallet test. To make it again, run
`CORE_BLOCKS_OUT=wallet-vectors/pstb.blocks.json.gz contrib/dip/wallet/pstb_wallet.py ./src/dogecoind`
on a Core build, then `python3 -B wallet-vectors/audit.py --write pstb`.
Synthetic PSTB byte vectors are in DogeGo
`core/consensus/pstb/testdata/dip3.txt`, with an independent standard-library
check in `check_v3.py`.

## Try one wallet transaction

Run from the repository root. Python 3.9+ needs only the standard library.

```sh
python3 -B wallet-vectors/audit.py
python3 - <<'PY'
import json
with open("wallet-vectors/pstb.json") as f:
    txs = json.load(f)["transactions"]
t = next(t for t in txs if t["name"] == "release-plan-1")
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
# skardas/dogecoin, branch pstb-v3
python3 -B wallet-vectors/replay.py pstb core ./src/dogecoind

# skardas/dogego, branch dip-pstb-v3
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
* **PSTB** funds three commitments at 120, sweeps two of them at 130 (two
  legacy coins and one) with locktime 129 and legacy sighash 0x81, and refunds the third at 420.
  Compare the body `C || P`, the key P, its root R, the template T0, X, C,
  Y and the release and refund digests. This chain has no rejected
  candidates yet; the node tests cover the negative cases.

The P2MR and PMKB examples were signed with the Go test harness and the PSTB
chain with the Core wallet. Both nodes independently validate the spends. This
suite does not establish exhaustive wallet, network or code coverage.
