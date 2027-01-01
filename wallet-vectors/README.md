# Dogecoin wallet migration vectors

Start with [PSTB](pstb.json) and find `release-plan-1`. It spends two legacy
coins and a commitment, and pays all the legacy coins to the plan's
migration key. Its fee is the commitment value, one DOGE.
The transactions refer to the bundled chain. Use a fresh isolated regtest
environment. Never broadcast these fixtures on a live network.

| File | DogeGo branch | Core branch | Activation heights | Named transactions | Accepted blocks | Rejected candidates |
|---|---|---|---|---:|---:|---:|
| [P2MR](p2mr.json) | dip-p2mr | p2mr | P2MR 120 | 5 | 123 | 18 |
| [PSTB](pstb.json) | dip-pstb | pstb | P2MR 117, commit 118, enforcement 130 | 3 | 421 | 0 |
| [PSTB multi](pstb-multi.json) | dip-pstb | pstb | P2MR 117, commit 118, enforcement 130 | 13 | 426 | 0 |

The PSTB chain was recorded by the Core wallet test. To make it again, run
`CORE_BLOCKS_OUT=wallet-vectors/pstb.blocks.json.gz contrib/dip/wallet/pstb_wallet.py ./src/dogecoind`
on a Core build, then `python3 -B wallet-vectors/audit.py --write pstb`.
The PSTB multi chain comes from
`CORE_BLOCKS_OUT=wallet-vectors/pstb-multi.blocks.json.gz contrib/dip/wallet/pstb_multi_wallet.py ./src/dogecoind`,
then `python3 -B wallet-vectors/audit.py --write pstb-multi`.
Synthetic PSTB byte vectors are in DogeGo
`core/consensus/pstb/testdata/dip.txt`, with an independent standard-library
check in `check.py`.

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
Run each example in its own repository. Replace `pstb` with `pstb-multi` for
the second PSTB chain, or with `p2mr` for the P2MR branches. Use a network-isolated environment with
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
reconsiders the tip. A successful run prints PASS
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
* **PSTB** funds three commitments at 120, sweeps two of them at 130 (two
  legacy coins and one) with locktime 129 and legacy sighash 0x81, and refunds the third at 420.
  Compare the body `C || P`, the key P, its root R, the template T0, X, C,
  Y and the release and refund digests. This chain has no rejected
  candidates yet; the node tests cover the negative cases.
* **PSTB multi** uses one migration key for several plans and several
  commitments per plan. `release-same-key-same-value` and
  `release-replacement-larger-commitment` pay the same key P the same value
  (12 DOGE) in two separate sweeps, each with its own C and release digest.
  The second one replaced a waiting sweep of its plan with a larger
  commitment (funded at 123). `refund-unused-commitment` and
  `refund-small-commitment` refund the other two commitments of that plan
  after its sweep. `release-stateful-plan-1`, `-2` and `-3` are three plans of
  one stateful key, each at a new position; `refund-stateless-after-exhaustion`
  is signed by that key after all nine positions were used. Also included:
  `release-value-3` with its child `cpfp-child` (CPFP in one block),
  `refund-cancelled-plan` and `refund-later-funding` (a plan cancelled by a
  shared coin, refunded at 420 and 425) and `refund-overlapping-plan`. The
  audit also checks these links.

## Legacy key coverage (wallet policy)

[coverage/pstb-coverage.json](coverage/pstb-coverage.json) holds synthetic
cases for Legacy Key Migration Safety: does a migration cover every known
coin of the same legacy key (both P2PKH address forms), was the key already
exposed, what is the group status, and how are many coins split into sweeps.
It is in its own folder because it is not a transaction vector file. There
are no real keys: public keys come from fixed test seeds, outpoints are
hashes of labels. The rules are listed in the file's `rules` object.
`python3 -B wallet-vectors/coverage/coverage.py` recomputes every expected
value with the standard library only. Core (`lkms_tests`) and DogeGo must reproduce all
of them. These are wallet rules only: nodes still accept every
consensus-valid sweep, also one that leaves coins of its key behind.

The P2MR examples were signed with the Go test harness and the PSTB
chain with the Core wallet. Both nodes independently validate the spends. This
suite does not establish exhaustive wallet, network or code coverage.
