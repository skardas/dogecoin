# Legacy P2MR wallet and AuxPoW on isolated regtest

Use fresh directories, disposable keys and the liboqs-enabled build. Never fund these scripts on a public chain. Old nodes check stack cleanup and can accept unauthorized spends. The experiment leaves mainnet and testnet activation disabled. No SegWit deployment, witness discount or address encoding is required.

## Wallet workflow

The four wallet RPCs require the legacy regtest profile. Use either `-legacyp2mrheight=90` or `-legacyp2mrdeployment=60:80`. For the voting fixture add `-signallegacyp2mr=1` to the miner. Enable `-txindex` on the node collecting historical evidence. Keep RPC access private.

1. Generate independent keys on an external signer. Keep a separate backup of the secret keys and ordered policy. Construct 1–16 leaves. Each is an AND of distinct suites ordered by ID. Leaves are alternatives. Encode each key as the hex of the suite byte followed by the public key. Version 1 accepts K (50), F (53) and S (54). Version 2 adds P (52). These IDs are hex. Registration always requires stateless SHRINCS. Spending defaults to stateless SHRINCS. A classical-only branch bypasses PQ protection for the whole tree.
2. Call `legacyp2mrpolicy version leaves`. Check the full script, tree, network and every challenge on the signer. Split each interval of n leaves after the first ceil(n/2), recursively. Sort the two hashes at each branch. Preserve the original leaf order for indices and backups. Sign the raw 32-byte challenge using the suite's message rules. Compute O as SHA256 of the ordered concatenation of all versioned 32-byte leaf hashes. Check registration_version = 2 and ordered_leaves_hash = O. For each signer the challenge is SHA256 of ASCII DogePQ/WalletRegistration/v2 concatenated with the genesis hash in wire order, raw output script, O, versioned leaf hash and key commitment. There are no length prefixes. Swapping siblings can preserve the output script but changes O and every challenge. Obtain fresh proofs for pending v1 requests. Existing wallet records need no conversion.
3. Call `legacyp2mrpolicy version leaves proofs` using the same nested array shape. The node checks all proofs and writes the public tree and watch record together. An identical registration is idempotent. A different leaf order for a registered script is rejected. Registration neither proves control of an existing coin nor changes consensus. `listlegacyp2mr` reveals hidden branches. Treat all policy responses and backups as confidential. Back up wallet.dat with `backupwallet` after registration. Restore offline into a separate datadir with the same profile and use `-rescan` on an unpruned node. A key dump alone omits these records. A wallet backup alone cannot sign.
4. Check `active` and `requires_pq`. Use `fundlegacyp2mr scriptPubKey amount` with an unlocked funding wallet. Inspect the signed hex, recipient, fee and change before calling `sendrawtransaction`. Construction does not reserve the inputs. Wait for confirmation and verify `gettxout` reports `p2mrenforced=true`. Watch balances appear in `listunspent` with `spendable=false`. An ordinary P2PKH funding transaction exposes the public key.
5. Call `spendlegacyp2mr txid vout leaf address fee`. This sweeps one confirmed, unlocked, non-coinbase input to one output. The leaf index starts at zero. Check leaf_index, leaf_hash and leaf_requires_pq independently of the whole policy and the destination. Use a canonical address without surrounding whitespace. Amounts and the absolute fee use DOGE. To roll into another registered policy, use `p2mr:<script hex>` in place of the address. Check `destination_requires_pq`. The signed destination must match the intended recipient independently of the node.
6. Parse the unsigned transaction and verify the prevout, amount, fee, destination, tree, version, genesis, sequence and locktime on the signer. Recompute the signing messages. Never sign an RPC digest blindly. Repeat the same call with a final flat JSON array of detached signatures in leaf order. Verify the returned transaction independently before broadcasting. The node checks the envelope, signatures and minimum relay fee. Mempool admission and chain status can still change. Recheck coverage after every reorg.

The executable example in [p2mr-wallet-aux.py](../qa/rpc-tests/p2mr-wallet-aux.py) builds and signs with independent Python encoders. Its disposable keys and test signer are unsuitable for custody.

## P5 external SHRINCS signer

Use only isolated regtest and disposable keys. The wallet accepts an externally
generated stateful S spend if started with `-legacyp2mrstateful=1` alongside
either legacy activation option. Omit it to keep the P3 wallet default.
This setting never changes the profile marker, network rules, fees or voting.
The detached signature's actual size and mode still determine its costs.

Preview `spendlegacyp2mr` before asking the signer to reserve an index.
Check `shrincs_stateful_allowed` and independently verify the transaction and
signing messages. Finalization returns `shrincs_mode` (none, stateful or
stateless) and the whole input's `p2mrcost`. A second validator with default
wallet settings can relay and validate both signature modes.

The [test signer](../qa/rpc-tests/test_framework/legacy_signer.py) uses
`LegacySigner.create(journal, checkpoint)` for a fresh random 48-byte seed
and one unbalanced depth-eight key. Keep the checkpoint outside the journal
restore set. All users of this key must share the same current checkpoint.
Keep the seed, expected public key and ordered descriptor separately.
The node receives neither seed nor counter.

Both private SQLite files bind the counter to the public key, shape and
file role with HMAC-SHA256. Lock the checkpoint first, then the journal
with BEGIN IMMEDIATE. Check both records and require equal counters before
every reservation and retirement. Stage both updates, commit the journal
first and the checkpoint last with DELETE journaling and synchronous=EXTRA.
Only then sign. A crash between commits leaves unequal counters and blocks
further reservations. Do not repair them. Nine reservations exhaust the
stateful path. Retirement burns all remaining indices.

Use `LegacySigner.resume(journal, checkpoint, seed, expected_pk)` only with
current files. Missing, corrupt or inconsistent state stops signing. For
a P4 seed or any doubt about freshness, disable all old instances and use
`LegacySigner.recover(seed, expected_pk)` for stateless signing only. Never
bootstrap a checkpoint from an old journal. Restoring wallet.dat cannot
restore either counter. Matching old snapshots of both files or independent
clones of both defeat this check. The fixture has no hardware monotonic
counter, distributed lock, constant-time signer or power-loss certification.

## Pool behavior and verification

Both mining RPCs use one registry with separate refresh timers for each payout and the wallet. A mempool update can refresh a job once it is older than 60 seconds. Work for the same parent remains available until eviction. In legacy mode both RPCs reject a stale parent even before the next job request. Success requires validation and active-chain membership at the time of the check. The legacy profile retains 64 jobs in issuance order. Request new work on an unknown hash or a new tip. Wallet jobs consume a reserved payout key when issued. Monitor the wallet keypool or use explicit payout scripts. Malformed or trailing proof bytes are rejected. These cache and proof parsing changes also affect ordinary mining RPC users. The extra metadata and 64-job cap apply only to the legacy profile.

Read `legacyp2mr` on each job. The vote is taken from that coinbase. Active jobs report positive-cost spends in block order, their sum and both limits. Zero-cost parents may be required. Always rebuild dependencies and recompute limits when changing the block. Submit against the exact issued hash.

Run in the isolated environment built by [run.sh](../contrib/pq-docker/run.sh), with DOGECOIND pointing to the candidate and DOGECOIND_LEGACY to unmodified v1.14.9.

```sh
cd /src/qa/rpc-tests
python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
P2MR_LEGACY_SIGNALING=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
python3 -Bu p2mr-journal.py
P2MR_STATEFUL=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
P2MR_STATEFUL=1 P2MR_LEGACY_SIGNALING=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
python3 pq_pool_evidence.py --legacy-p2mr "$FULL_DATADIR" "$LEGACY_DATADIR" "$AUX_HASH" "$TXID"
```

The last command needs dogecoin-cli on PATH and two running nodes at a common tip. It checks historical coverage, matching block bytes and the Dogecoin header hash. It relies on the validators for consensus checks. The local test constructs synthetic Scrypt parents. Before deployment obtain independent pool evidence, test with real pool software under sustained load, review the cryptographic backends and costs on multiple architectures, and audit signer recovery and chain transitions. There is no private legacy migration or public activation in this change.

## Review of Core PRs #1 and #2

The review covers the changes from 11a9b61 to 97678e6 and the fixes on
this branch. It is a local source review and regression run. It does not
certify the cryptographic libraries or any public deployment.

| Area | Finding and disposition | Regression |
|---|---|---|
| Registration | Sorted sibling hashes leave the script unchanged on a sibling swap. Reordering valid v1 proofs could change the wallet's leaf indices. Registration v2 authenticates all leaf hashes in order and rejects conflicting registrations. | Swap the first two of three leaves and their proofs, check equal scripts, distinct challenges and rejection. Repeat the original registration. |
| Spend review | A policy-wide PQ flag could not describe the selected branch. Spend responses now include the leaf index, hash and PQ requirement. Reject noncanonical address spellings. | Reconstruct each selected leaf externally, check both classical and PQ paths and reject a destination with trailing whitespace. |
| P-521 | Check the field modulus before point decoding and require high-S rejection during legacy startup. These tighten backend checks without changing the intended signature format. | Test the modulus, scalar bounds, wrong message, malformed sizes and high S. Reject unavailable verifier builds before chainstate creation. |
| AuxPoW | The registry previously retired old-parent jobs only on a new work request. Legacy submission now checks the parent immediately and verifies connection to the active chain before reporting success. | Submit the prior job and an alternate payout job before requesting new work. Verify both submission routes reject them. |

Previous registration signatures must be regenerated for an unregistered
policy. Already stored descriptors, spend digests and consensus activation
parameters are unchanged by this review. Recheck the active chain after a
reorganization even when submission returned success.

## Validation record and release gates

Linux x86-64, liboqs 0.12.0, isolated regtest, upstream v1.14.9 observer. Results describe the local test run on 14 December 2026.

| Check | Observed result | Remaining uncertainty |
|---|---|---|
| Unit binary | 273 cases passed, including independent hash constants, both envelope truncation loops and the 1,650-byte relay boundary | No independent implementation audit |
| Strict relay and block connection | 31 spends under each activation mode, depth-eight KPFS at 9,641 scriptSig bytes, 1,425 units | CPU charges remain provisional across architectures |
| Work limits | 20,000 and 200,000 accepted, 20,050 and 200,050 rejected, overflow mined next | Peak verification latency under sustained load |
| Wallet | Five confirmed spends in each profile, including a registered rollover, restoration from a pre-funding backup, disconnect to 88 and reconsideration to 91 | Power-cut durability, wallet database fault handling and hardware recovery |
| AuxPoW | Heights 60, 90 and 91 mined locally per profile. Default jobs at 91 contained 3,525 units. P4 jobs used 3,050 units for stateful KS, KP, PF, stateful S and recovered stateless KPFS. All five peers compared the same serialized blocks at 89–91 | No operator or production parent-chain evidence |
| Existing paths | Ordinary getauxblock, createauxblock, wallet backup, sustained voting and witness boundary regressions passed | No public-network rollout or negotiation test |

For a targeted coverage run, start with a fresh, completed liboqs build. Instrument the two objects in the disposable build only. Run the suites above, including `p2mr-legacy.py` in both modes, sustained voting, the legacy budget test and the existing regressions. Stop all test nodes before running gcov.

```sh
cd /src/src
touch wallet/rpclegacy.cpp rpc/mining.cpp
make CXXFLAGS="-O0 -g0 --coverage -fprofile-update=atomic" LDFLAGS="--coverage" dogecoind
# Run the tests, then return to /src/src.
gcov -b wallet/libdogecoin_wallet_a-rpclegacy.gcno rpc/libdogecoin_server_a-mining.gcno
```

Before the registration v2 and stale-job fixes, the PR #2 development run of gcov reported 256/258 lines in `wallet/rpclegacy.cpp` (99.22%). The two unexecuted lines are persistence and watch registration failures. For the whole `rpc/mining.cpp` translation unit it reported 338/602 lines (56.15%), including unrelated mining RPCs. These percentages cover lines only. The production review still needs branch and failure-path testing.
