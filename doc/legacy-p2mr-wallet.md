# Legacy P2MR wallet and AuxPoW on isolated regtest

Use fresh directories, disposable keys and the liboqs-enabled build. Never fund these scripts on a public chain. Old nodes check stack cleanup and can accept unauthorized spends. The experiment leaves mainnet and testnet activation disabled. No SegWit deployment, witness discount or address encoding is required.

## Wallet workflow

The five wallet RPCs require the legacy regtest profile. Use either `-legacyp2mrheight=90` or `-legacyp2mrdeployment=60:80`. For the voting fixture add `-signallegacyp2mr=1` to the miner. Enable `-txindex` on the node collecting historical evidence. Keep RPC access private.

1. Generate independent keys on an external signer. Keep a separate backup of the secret keys and ordered policy. Construct 1–16 leaves. Each is an AND of distinct suites ordered by ID. Leaves are alternatives. Encode each key as the hex of the suite byte followed by the public key. Only version 1 is accepted. Use K (50), P (52), F (53) and S (54). These IDs are hex. Registration always requires stateless SHRINCS. Spending prefers stateful SHRINCS only when the external signer can safely reserve a slot. A classical-only branch bypasses PQ protection for the whole tree.
2. Call `legacyp2mrpolicy 1 leaves`. Check the full script, tree, network and every challenge on the signer. Split each interval of n leaves after the first ceil(n/2), recursively. Sort the two hashes at each branch. Preserve the original leaf order for indices and backups. Sign the raw 32-byte challenge using the suite's message rules. Compute O as SHA256 of the ordered concatenation of all versioned 32-byte leaf hashes. Check registration_version = 1 and ordered_leaves_hash = O. For each signer the challenge is SHA256 of ASCII DogePQ/LegacyRegistration/v1 concatenated with the genesis hash in wire order, raw output script, O, versioned leaf hash and key commitment. There are no length prefixes. Swapping siblings can preserve the output script but changes O and every challenge. Use fresh regtest data and register each policy with fresh proofs.
3. Call `legacyp2mrpolicy 1 leaves proofs` using the same nested array shape. The node checks all proofs and writes the public tree and watch record together. An identical registration is idempotent. A different leaf order for a registered script is rejected. Registration neither proves control of an existing coin nor changes consensus. `listlegacyp2mr` reveals hidden branches. Treat all policy responses and backups as confidential. Back up wallet.dat with `backupwallet` after registration. Restore offline into a separate datadir with the same profile and use `-rescan` on an unpruned node. A key dump alone omits these records. A wallet backup alone cannot sign.
4. Check `active` and `requires_pq`. Use `fundlegacyp2mr scriptPubKey amount` with an unlocked funding wallet. The output at `vout` goes to the selected tree. If present, `change_warning` identifies ordinary change. For protected change, verify `change_policy`, `change_vout` and `change_amount`. Check it separately from the policy warning. Inspect the signed hex, recipient, fee and change before calling `sendrawtransaction`. Construction does not reserve the inputs. Wait for confirmation and verify `gettxout` reports `p2mrenforced=true`. Watch balances appear in `listunspent` with `spendable=false`. An ordinary P2PKH funding transaction exposes the public key.
5. Call `spendlegacyp2mr txid vout leaf address fee`. This sweeps one confirmed, unlocked, non-coinbase input to one output. The leaf index starts at zero. Check leaf_index, leaf_hash and leaf_requires_pq independently of the whole policy and the destination. Use a canonical address without surrounding whitespace. Amounts and the absolute fee use DOGE. To roll into another registered policy, use `p2mr:<script hex>` in place of the address. Check `destination_requires_pq`. The signed destination must match the intended recipient independently of the node.
6. Parse the unsigned transaction and verify the prevout, amount, fee, destination, tree, version, genesis, sequence and locktime on the signer. Recompute the signing messages. Never sign an RPC digest blindly. Repeat the same call with a final flat JSON array of detached signatures in leaf order. Verify the returned transaction independently before broadcasting. The node checks the envelope, signatures and minimum relay fee. Mempool admission and chain status can still change. Recheck coverage after every reorg.

The executable example in [p2mr-wallet-aux.py](../qa/rpc-tests/p2mr-wallet-aux.py) builds and signs with independent Python encoders. Its disposable keys and test signer are unsuitable for custody.

### Payments and protected change

Use `paylegacyp2mr inputs payments fee change_address [signatures]` for a partial payment or for several P2MR inputs or recipients. The absolute fee and all amounts are in DOGE. The node never broadcasts or reserves the inputs.

- Supply 1–100 distinct `[txid, vout, leaf]` rows. Each input must be confirmed, covered, registered, unlocked and available. Coinbase outputs are excluded. The leaf index starts at zero.
- Supply 1–100 ordered `[address, amount]` rows. Ordinary addresses and registered P2MR destinations work by default. For an unknown recipient, independently verify the checksummed regtest address and append `true` to that row only. Raw scripts always require registration.
- For an exact payment pass an empty string as `change_address`. Otherwise supply a registered tree that requires PQ on **every** path. The wallet appends the entire remainder as the last output and rejects insufficient change. Verify the change root against your own backup and confirm you control its signers. Registration alone cannot prove this.
- Inspect every entry in `inputs` and `outputs`. The signer must independently reconstruct all amounts, scripts, outpoints and selected leaves, then recompute each message before signing. Repeat the call with one signature array per input in the original order. Each row uses suite order. Changing the payment, fee or input order requires new signatures.

For example, two 10 DOGE inputs can pay 5.8 DOGE to an ordinary address and 4 DOGE to an unregistered recipient. With a fee of 0.2 DOGE, the registered PQ change receives 10 DOGE. The [two-wallet regtest](../qa/rpc-tests/p2mr-payments.py) signs this example and spends the change. Its fee is a test value.

`fundlegacyp2mr target amount [allow_unknown] [change_address]` spends ordinary wallet coins. Use `false` for the third argument to request protected change for a known target. Omitting the change address keeps ordinary wallet behavior. With an explicit PQ change address the wallet rejects a positive remainder too small to return safely. Use `true` only after confirming an external recipient's `p2mr1:` identifier through a trusted channel. An unknown recipient returns `policy_known=false`, a warning and a null PQ classification. The wallet does not register the recipient or learn its hidden branches.

### Checking the fee before signing

`legacyp2mrpolicy` reports `future_sweeps` for every leaf and `minimum_funding` for the entire tree. The model spends one input to a 46-byte P2MR output. It uses the maximum signature size for each suite, including stateless SHRINCS. Unknown roots use the largest v1 envelope. The required funding covers the maximum current minimum fee across those paths plus the larger of the two dust thresholds. It leaves enough for a non-dust output at today's local relay floor. Future fee changes, another protected payment's own funding floor and miner selection may require more.

The sweep and payment previews return `max_bytes`, `max_p2mrcost`, `minimum_fee` and `recommended_fee`. The wallet reserves space and cost for stateless recovery even if a shorter signature is expected. It rejects transactions at or above the standard weight limit or over the transaction verification budget. The minimum includes local relay and mempool policy and applicable dust fees. A fee below the recommendation can delay confirmation. Verify `signed_bytes` and `p2mrcost` after finalization.

### Regtest address and restoration check

The wallet displays `regtest_address` only for a registered, watched policy when
the next block can protect new outputs. Pass it in place of the hex script to
`fundlegacyp2mr` or as the destination in `spendlegacyp2mr`. It identifies a regtest root. The payment and funding RPCs also accept
external identifiers with explicit consent. General send RPCs do
not support it. The payload is `p2mr1:` followed by Base58Check of
`44 4d 52 01 02 || R` with the raw 32-byte root. Only network byte 02 is
accepted. A checksum does not establish registration, branch safety or
coverage. Never publish a list of the hidden leaves.

Use [the stateless profile](../contrib/pq-docker/stateless-regtest.conf)
with a fresh offline regtest directory and disposable keys. It disables
stateful wallet signing and peer connections. A separately configured
signer must enforce stateless signing too. Consensus still checks both modes.
Do not restore a previous counter or initialize a fresh one for an old key.

For a rehearsal, keep the original output of `listlegacyp2mr` in a private
file. After inspecting the complete wallet policy on a trusted device,
calculate and save its fingerprint separately. Restore the file created by
`backupwallet` in a fresh directory, run `-rescan`, then check a fresh listing.

```sh
python3 contrib/pq-docker/legacy_backup.py original.json
python3 contrib/pq-docker/legacy_backup.py restored.json --expect "$TRUSTED_FINGERPRINT"
```

The checker reconstructs commitments, ordered leaf hashes, classical bypasses,
script and active address from the public descriptors. It tolerates differences
in listing order and current activation status. A lost or replaced fingerprint
cannot authenticate the listing. This does not test control of the signing
keys. Reconcile the new outpoints after rescan and test signing separately.

### Choosing a hybrid policy

Provide the full tree explicitly. The wallet reports `wallet_preset` from that tree. It never adds a branch or changes an existing script. In the examples below, replace each placeholder with the corresponding public key in hex and keep the suite byte.

| Wallet choice | Version | Leaves | Stateless spend | Verification units |
|---|---|---|---:|---:|
| KS, suggested | 1 | `[["50<K>","54<S>"]]` | 6,121 bytes | 800 |
| PS, optional | 1 | `[["52<P>","54<S>"]]` | 6,223 bytes | 3,400 |

Both signatures are mandatory. Generate independent keys. PS replaces secp256k1 with P-521 while keeping SHRINCS mandatory. Both curves are classical. The figures cover one input with a single leaf and one P2PKH output. The output itself has no PQ requirement. Verification units measure the regtest budget. Actual fees and CPU time need separate measurements.

All other trees report `custom`. Check `requires_pq` across the entire tree. The zero-based indices in `classical_only_leaves` identify every path that permits K, P or KP alone. Any such path rules out a PQ-protected label. If you cannot verify all paths and the coin's enforcement status, leave protection unconfirmed.

For example, `[[P,S],[P]]` has `classical_only_leaves=[1]`. Spending through leaf 0 reports `leaf_requires_pq=true` and `requires_pq=false`. Policy preview, registration, listing and funding return `warning` for this tree. Both spend calls return `input_warning` for the source and independently report `warning` if the destination permits a non-PQ spend. Always check ordinary funding change separately.

Run the comparison from `qa/rpc-tests` with the legacy test build and `DOGECOIND` set.

```sh
P2MR_WALLET_PRESETS=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
```

## External SHRINCS signer

Use disposable keys on isolated regtest. Registration always uses stateless S.
For spends, preview and finalization return the same local policy for the chosen leaf.

| `shrincs_policy` | `shrincs_stateful_allowed` | Action |
|---|---|---|
| `none` | false | The chosen leaf has no SHRINCS key. |
| `prefer_stateful_if_safe` | true | Default for S. Use stateful only with a trustworthy, rollback-resistant reservation. |
| `stateless` | false | Set `-legacyp2mrstateful=0` to require stateless S locally. |

The value 1 permits both modes. It never forces stateful signing. Neither the
RPC nor the node can attest to the external signer's storage. Verify the
transaction and fee independently. Missing guard, recovery or exhaustion
means stateless. On conflicting records or a partially committed reservation,
stop and recover statelessly from the verified seed. Never repair a counter
from a backup. Recheck fees for the larger signature before broadcasting.
Finalization reports the actual mode in `shrincs_mode` and full input units in
`p2mrcost`. Both modes remain valid under consensus on all nodes.

The [test signer](../qa/rpc-tests/test_framework/legacy_signer.py) uses
`LegacySigner.create(journal, checkpoint)` for a fresh random 48-byte seed
and one unbalanced depth-eight key. Keep the checkpoint outside the journal
restore set. All users of this key must share the same current checkpoint.
Keep the seed, expected public key and ordered descriptor separately.
The node receives neither seed nor counter.

Both private SQLite files bind the counter to the public key, shape and
file role with HMAC-SHA256. Lock the checkpoint first, then the journal
with BEGIN IMMEDIATE. Check both records and require equal counters before
every reservation and retirement. Stage both updates. For stateful signing,
advance the independent guard for this public key using compare-and-advance.
The guard also records retirement. Commit the journal
first and the checkpoint last with DELETE journaling and synchronous=EXTRA.
Only then sign. A crash between commits leaves unequal counters and blocks
further reservations. Do not repair them. Nine reservations exhaust the
stateful path. Retirement burns all remaining indices.

Use `LegacySigner.resume(journal, checkpoint, seed, expected_pk)` only with
current files. Missing, corrupt or inconsistent state stops signing. For
any doubt about freshness, disable all old instances and use
`LegacySigner.recover(seed, expected_pk)` for stateless signing only. Never
bootstrap a checkpoint from an old journal. Restoring wallet.dat cannot
restore either counter. Matching old snapshots of both files or independent
clones of both defeat a two-file check. The test uses TestCounterGuard to
simulate an independent monotonic store. Never create one from a snapshot or
a resumed key. The in-memory test double has no hardware monotonic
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
P2MR_WALLET_UPGRADE=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
P2MR_STATEFUL=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
P2MR_STATEFUL=1 P2MR_LEGACY_SIGNALING=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
python3 pq_pool_evidence.py --legacy-p2mr "$FULL_DATADIR" "$LEGACY_DATADIR" "$AUX_HASH" "$TXID"
```

The last command needs dogecoin-cli on PATH and two running nodes at a common tip. It checks historical coverage, matching block bytes and the Dogecoin header hash. It relies on the validators for consensus checks. The default test constructs synthetic Scrypt parents. The optional local integration below uses two Litecoin Core nodes. Before deployment obtain independent pool evidence, test with real pool software under sustained load, review the cryptographic backends and costs on multiple architectures, and audit signer recovery and chain transitions. There is no private legacy migration or public activation in this change.

The upgrade fixture uses a disposable v1.14.9 wallet with a confirmed P2PKH
payment. It restores a backup in a fresh upgraded directory, checks the public
key disclosure and ordinary change, then spends the KS output to P2MR again.
It uses fixed activation and no external pool. Legacy startup checks K/P/F/S.
This branch implements only the legacy profile. The experimental witness
height switches fail at startup. While legacy rules are active the node
announces new tip blocks after validation, since unmodified peers cannot
detect an invalid P2MR signature. This local relay policy cannot protect an
old node receiving blocks directly from another source.

For both compatibility checks, pass two clean checkouts to the runner.
The first is v1.14.9. The second is [the upstream snapshot](https://github.com/dogecoin/dogecoin/commit/13ab626ec4d18fdf4e6c82eac8b84e8831cbc667)
used for this port. The second run repeats activation isolation, legacy
spending and wallet/AuxPoW tests against that unmodified node.

    bash contrib/pq-docker/run.sh /path/to/v1.14.9 /path/to/upstream

## Local merged mining and verifier checks

These are expected job costs for the current fixture. A fresh Litecoin operator run is still required. The optional test starts two fresh Litecoin Core 0.21.4 regtest nodes and the [unmodified P2Pool MM adapter](https://github.com/frstrtr/p2pool-merged-v36/blob/b91879d574383566843b3c65a87cb9ba163ed31e/mm-adapter/adapter.py) on loopback. Five Dogecoin nodes include two unmodified v1.14.9 observers. Python fills the miner role. No production pool, share accounting, Stratum client or public funds are involved.

| DOGE height | LTC height | Local check |
|---:|---:|---|
| 60 | 2 | Rebuild a two-payout coinbase from the adapter template, preserve any vote and submit a full block through `submitblock`. |
| 90 | 3 | Five funding transactions via the wallet-backed `getauxblock` job. |
| 91 | 4 | Fixed height uses `createauxblock` and `submitauxblock` for 9,975 units. Signaling uses a new two-payout block with 9,500 units, including stateful S and stateless recovery, via `submitblock`. |

The pinned adapter drops top-level vote fields and both cost limits when it rebuilds multi-address templates. The test-side pool client checks the node template against the adapter's height, parent, version, target, bits, payout amount, rules and complete ordered transaction list before restoring fields. Conflicting metadata fails. The client verifies the job target against compact bits in both `target` and Namecoin-compatible `_target` mode. A pool changing the transaction set must recalculate limits and dependencies. This test client does not patch the external adapter. Deployments need equivalent checks or native support.

Each parent coinbase commits to the actual child header using a four-slot auxiliary tree. A single Scrypt result meets both targets. The two Litecoin nodes must agree on the header. Legacy AuxPoW RPCs return code -22 for undecodable streams. A truncated submission leaves the original job usable. Confirmations on Litecoin are optional evidence. Dogecoin does not consult the Litecoin chain for consensus. Disconnecting the parent on the second Litecoin node makes the evidence check fail until reconsideration, with the Dogecoin tip unchanged.

### Reproduce the local integration

Use Linux x86-64 and the existing Ubuntu 20.04 test image. Prepare an offline fixtures directory. Save the [official Litecoin archive](https://download.litecoin.org/litecoin-0.21.4/linux/litecoin-0.21.4-x86_64-linux-gnu.tar.gz) as `litecoin.tar.gz` and the adapter linked above as `adapter.py` from its raw source. Verify the [release checksums](https://download.litecoin.org/litecoin-0.21.4/SHA256SUMS.asc). The runner checks the pinned hashes and installs only the listed wheels into a temporary directory.

```sh
python3 -m pip download --only-binary=:all: --no-deps --require-hashes \
  --platform manylinux2014_x86_64 --python-version 38 --implementation cp --abi cp38 \
  -r contrib/pq-docker/legacy-pool-requirements.txt -d "$FIXTURES/wheels"
# Use the built source and unmodified v1.14.9 trees from the existing runner.
docker run --rm --network none -v "$SRC:/src:ro" -v "$BASE:/base:ro" -v "$FIXTURES:/fixtures:ro" \
  -e DOGECOIND=/src/src/dogecoind -e DOGECOIND_LEGACY=/base/src/dogecoind \
  doge-pq-test bash /src/contrib/pq-docker/legacy-pool.sh /fixtures
```

For a recorded job, place `dogecoin-cli` and `litecoin-cli` on PATH. Use full local regtest data directories and the actual port. Parent evidence requires the Litecoin regtest genesis, matching 80-byte header, positive confirmations, active height mapping and stable tip. The result cannot identify a pool operator.

```sh
python3 qa/rpc-tests/pq_pool_evidence.py --legacy-p2mr \
  --litecoin-datadir "$LTC_DATADIR" --litecoin-rpcport "$LTC_PORT" \
  "$FULL_DATADIR" "$LEGACY_DATADIR" "$AUX_HASH" "$TXID"
```

### Local cryptographic checks

The QA verifier repeats ECDSA verification using affine Python arithmetic and public generator coordinates supplied by the curve library. The Falcon-padded-1024 check decodes coefficients, hashes to a point and computes the negacyclic product directly, independently of liboqs verification. See the Falcon reference [encoding](https://falcon-sign.info/impl/codec.c.html), [sampling and bounds](https://falcon-sign.info/impl/common.c.html) and [verification](https://falcon-sign.info/impl/vrfy.c.html). The Python SHRINCS verifier shares the test signer's reference implementation. Use these slow checks only on public test data.

Each wallet run checks 11 registration signatures and 11 spend signatures. It rejects changed messages and compares native script rejection of 11 same-length mutations. The startup suite also checks secp256k1 high-S and Falcon padding before opening a legacy chain. The full native unit binary passed 275 cases. The separate SHRINCS differential run matched 17 valid and 187 invalid vectors with ASan and UBSan enabled for the driver and verifier. These are local results. Independent review and sustained operator testing remain open.

## Release checks after the wallet upgrade review

Run in the isolated Linux test image after building both nodes. Keep the two
node paths set as above. Use disposable keys only.

```sh
cd /src
src/test/test_dogecoin --run_test=wallet_tests/legacy_policy_atomic_retry
src/test/test_dogecoin --run_test=p2mr_tests/p2mr_profile_benchmark
cd qa/rpc-tests
P2MR_WALLET_UPGRADE=1 P2MR_ENCRYPTED_BACKUP=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
P2MR_POOL_CHURN=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
P2MR_POOL_CHURN=1 P2MR_LEGACY_SIGNALING=1 P2MR_STATEFUL=1 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src
P2MR_LEGACY_SIGNALING=sustained python3 -Bu p2mr-legacy.py --srcdir=/src/src
```

The database test uses an in-memory Berkeley DB environment. It injects
a conflicting record, checks transaction rollback and repairs a missing
watch record only for the same descriptor. Disk and power failures still
need separate tests. The encrypted upgrade checks wrong passphrase, unlock
and relock. Wallet encryption protects the ordinary keys. The external
signer's secrets need their own protection.

The optional churn test rotates 65 payouts through a 64-job cache with
five pending spends. It checks eviction, cache hits and unchanged costs
over 1,040 sequential requests before submitting fresh work. Compare RPC
percentiles only under the same conditions. For the verifier, keep all
PQBENCH rows and record CPU, architecture, compiler, build flags and
library versions. KPFS times four sequential checks. Zero S depth means
the stateless vector for rows containing S. These measurements cannot
establish public fee or validation limits.

### Settlement drill

From the test image in `qa/rpc-tests`, with both daemon paths configured,
run `P2MR_SETTLEMENT=1 P2MR_SOAK_BLOCKS=2048 python3 -Bu p2mr-wallet-aux.py --srcdir=/src/src`.
Three upgraded nodes and an unmodified observer check one KS deposit,
duplicate inventory updates, disconnect and reconsideration, then a stateless
withdrawal. Two confirmations are a test parameter. The following blocks
alternate between two AuxPoW RPCs and two miners with one peer restart.
They measure low-load job handling, not payment throughput. The Linux
snapshot reports node zero CPU ticks, resident bytes and non-log file sizes
at each endpoint. It is not a peak-memory or disk I/O measurement.
