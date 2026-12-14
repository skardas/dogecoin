# DogePQ P2MR regtest prototype — tests and measurements

## Legacy P5 external signer

See the [wallet guide](legacy-p2mr-wallet.md#p5-external-shrincs-signer)
for opt-in stateful spend finalization, checkpoint and journal tests and stateless recovery.
The wallet and signer are separate. The P5 tests exercise both output templates
under fixed height and voting without changing consensus.

## Optional P-521 on fresh legacy regtest chains

The 45-byte output retains the original 18 pushes and K/F/S rules. An
extended 46-byte output inserts one extra OP_DROP before the final OP_1.
Only that exact template accepts 19 pushes, up to four distinct suites
and P (private ID 0x52). The two extra hash tags are DogePQ/LegacyLeaf/v2
and DogePQ/LegacySpend/v2. Do not mix v1 and v2 roots or signatures.
The witness profile is unchanged. Use fresh data directories and upgraded
validators. Old nodes do not enforce the new template. Never fund it on a
public network.

P verifies low-S ECDSA on secp521r1 over SHA-512 of the 32-byte signer
message using the test image's OpenSSL library. Use compressed SEC1 keys
(67 bytes) and two big-endian scalars (66 bytes each). P costs 500
provisional units. The maximum KPFS leaf costs 1,425 and occupies 9,641
scriptSig bytes with stateless S at depth eight. P is classical, not PQ.

The Python harness signs the new policies. KP, PF, PS and PFS require
every listed key. For OR, commit separate leaves before funding. The test
spends each side of P OR K, P OR F, P OR S and P OR (F AND S).
Any classical-only path removes the PQ requirement. No production wallet,
mainnet deployment or witness activation is included.

## Legacy signaling on pq-legacy-p2mr

Use a fresh regtest directory per deployment. Start both validators with
`-legacyp2mrdeployment=40:80` and add `-signallegacyp2mr=1` only to voting
miners. Never combine this option with fixed heights. Start and exclusive
expiry must span 1–100 complete periods of 20 blocks. A voting miner
adds a zero-value Dogecoin coinbase output with exact script
`6a09446f676550512f7632` during voting. Old v1 votes do not count. Base version stays 4. Multiple matching
outputs count once. Use a fresh directory when switching from the old
version-bit profile. Pools constructing their own coinbase can read
`legacyp2mrvotescript` and `legacyp2mrvoting` from `getblocktemplate`.
Only an actual mined coinbase output counts.

Check `getblockchaininfo.legacyp2mrdeployment` for the next candidate.
The first completed period with at least 15 signals locks in for 10 blocks.
For this example H is 70 or 90. If both periods miss, the deployment fails.
Reorganizations can change H or remove it. Wait for
`nextblockrules.legacy_p2mr` before funding, then check `gettxout.p2mrenforced`.
These are private test parameters. No public activation is configured.

Run `P2MR_LEGACY_SIGNALING=1 python3 qa/rpc-tests/p2mr-legacy.py --srcdir="$PWD/src"`
in the same environment as P1. This also tests local Scrypt submissions via
both AuxPoW RPCs, expiry, alternate histories, restart and reindex.
Set P2MR_LEGACY_SIGNALING=sustained to exercise 57 votes within the old
observer's 100-block warning window. Both runs inspect its debug log.

## Historical P1 baseline (18 pushes)

Run `qa/rpc-tests/p2mr-legacy.py` with the prototype as DOGECOIND and an unmodified v1.14.9 binary as DOGECOIND_LEGACY. The Docker runner includes it. Use fresh regtest data and `-legacyp2mrheight=90` alone. The two witness height options conflict with this mode. No public activation or opcode assignment exists.

The exact output is PUSH32 R, NOP10, DROP, nine 2DROP instructions and OP_1. Never fund it outside the experiment. Legacy nodes accept the stack cleanup without verifying any PQ signature. The new profile requires exactly eighteen minimal pushes carrying depth, control, path, body and ordered key/signature pairs. Only K/F/S are allowed. Both the leaf and signature digest have an additional legacy domain tag. The internal decoded stack never goes on the wire as witness.

The test covers seven policies with eleven signed spends, two strict nodes, one unchanged observer, scriptSig and block checks, template costs, reindex and reorganization. The wallet only signs funding. Test keys and authorization data come from the Python harness.

P1 retains the legacy P0 wire format and data-directory identifier. It rejects envelopes above the derived 9,407-byte maximum early and checks suite ordering while decoding. The process-local, bounded positive cache covers only legacy P2MR signatures. Its key separates the profile, suite, signed message, length-prefixed public key and signature. Hits never bypass structural checks or cost accounting.

The full P1 C++ test binary passed 267 cases. Run `P2MR_LEGACY_BUDGET=1 python3 qa/rpc-tests/p2mr-budget.py --srcdir="$PWD/src"` in the configured image. The budget test uses a 990,000-byte miner target and disables the priority area to exercise the PQ ceiling. It checks 20,000 and 200,000 units inclusive, rejection at +50, repeated proposals, a zero-cost ordinary payment, rollback and mining the overflow transaction in the next block. The second node uses the minimum signature cache. The Docker cross-check runs the witness and legacy profiles separately.

## Witness P1 baseline


**Branch:** `pq-regtest-p2mr` (base: `1.14-maint` = tag `v1.14.9`, commit `e0a1c157`)
**Status:** regtest-only research prototype. Not reviewed. Mainnet and testnet consensus activation remains disabled.
`SegwitHeight` and `P2MRHeight` stay at `INT_MAX` there, and the new options are refused outside regtest.

This branch implements stages 1 and 2 of the DogePQ DIP
([skardas/dip-pq](https://github.com/skardas/dip-pq), `DIP-PQ-Migration-and-Spending.md`):
native witness (v0) and pay-to-Merkle-root (P2MR, witness v2) spending. Stage 3 (direct P2PKH
migration with a STARK proof) is **not** implemented, because no proving backend has been selected.

**This revision requires a fresh isolated regtest datadir, even after an earlier P1 build.** The pq-profile marker binds the genesis, heights, witness-only dummy rule, suite set and signature contexts. The lock is checked before reindex. Do not reuse the P0 chain, wallet or cached blocks. The old empty-context S signatures fail under P1. The private transport trailer now ends in 02. Neither public network interprets it.

## 1. What changed

| Area | File(s) | Change |
|---|---|---|
| Activation | `consensus/params.h`, `chainparams.*`, `init.cpp` | `SegwitHeight`, `P2MRHeight` per consensus copy; `-segwitheight`, `-p2mrheight` (regtest only, `p2mr > segwit`). |
| Stage 1 | `validation.cpp` | `IsWitnessEnabled()` is height-based. The witness **commitment check now uses the same predicate** as script flags (it used `VersionBitsState` directly). Commitment generation also uses it. NULLDUMMY applies inside native and wrapped witness v0. Legacy multisig keeps the global relay policy and prior consensus rules. |
| Stage 2 | `validation.cpp` | `SCRIPT_VERIFY_P2MR` in block and mempool flags. Per-input boundary: a coin created **below** `P2MRHeight` keeps old witness-v2 semantics (DIP 5.3). |
| Mining and reporting | `rpc/mining.cpp`, `rpc/blockchain.cpp` | Fixed-height regtest exposes `nextblockrules` in `getblockchaininfo`. Templates report active segwit and p2mr rules. In stage 2 declare both segwit and p2mr for a witness template. A partial declaration fails before cache lookup. Declaring neither requests a stripped template. |
| Interpreter | `script/interpreter.*`, `script_error.*` | P2MR witness parsing, leaf/branch/key commitments, `DogePQ/Spend/v1` digest with a cached base midstate (O(1) per input), five specific errors. No fallback to unknown-version success. P2SH-wrapped 32-byte v2 programs are rejected under the stage 2 flag. |
| Verifiers | `script/pqverify.*`, `script/sigcache.*`, `pubkey.*` | K: secp256k1 ECDSA through libsecp256k1, using `CPubKey::VerifyCompactStrict` (33-byte compressed key, 64-byte r‖s, high-S **rejected** rather than normalised, DER refused). F: Falcon-padded-1024. H: SPHINCS+-SHA2-128s-simple (liboqs 0.12.0). The liboqs verifiers are kept out of `libdogecoinconsensus`. |
| Policy | `script/standard.*`, `policy/policy.cpp` | `witness_v2_p2mr` output type, standard only once witness is enabled. |
| Tests | `src/test/p2mr_tests.cpp`, `qa/rpc-tests/p2mr-pq.py`, `qa/rpc-tests/test_framework/p2mr.py` | Unit tests (consensus path, DIP Appendix B vectors, timings) and an end-to-end regtest run with real wallet transactions and an independent Python implementation of the spec. |
| Reproduction | `contrib/pq-docker/` | Docker images and `run.sh`. |

### Suite identifiers (private test fixtures only)

| Byte | Suite | Status in this prototype |
|---|---|---|
| `0x50` | K · ECDSA secp256k1 over SpendMsg (64-byte compact, low-S) | Implemented (libsecp256k1, bundled with v1.14.9). Replaces the P-521 fixture `0x51`, which is retired. |
| `0x53` | F · Falcon-padded-1024 | Implemented (liboqs 0.12.0) |
| `0x54` | S · SHRINCS | Native C++ verification for both modes. Draft 0.2.0 pinned for regtest only. |
| `0x55` | H · SPHINCS+-SHA2-128s-simple | Separate comparison suite. Never substituted for S. |

### SHRINCS verification

[Draft 0.2.0 and reference](https://github.com/SHRINCS/shrincs-bip/tree/aba7b302fbd97059a52f06c3feb2acde9d3f56e0) are pinned for the private profile. The C++ verifier in `src/script/shrincs.cpp` uses Core SHA-256. It checks the complete signature with the 32-byte message and the exact ASCII spending context `dogecoin/p2mr/v1`. The stateful path checks the exact index width and range, WOTS+C digit sum and FXMSS path. Stateless verification reconstructs the FORS roots and five XMSS layers. Both modes bind the other root.

The reference signer in `qa/rpc-tests/test_framework/shrincs_reference.py` is test-only. Its original type metadata is omitted for Python 3.8. The 53 top-level functions match the upstream syntax trees. Never use it for production signing. The [generator](../qa/rpc-tests/p2mr-vectors.py) uses the pinned Python reference to reproduce [the JSON vectors](../src/test/data/p2mr_p1.json) and their C++ fixtures in `src/script/shrincs_vectors.h`. The C++ tests check signatures at depths 1, 9, 64, 65 and 255 plus stateless verification, and reject altered messages, roots, paths, lengths and an out-of-range index.

### P1 domains, upgrades and recovery

* `VerifyShrincsPoP` takes a synthetic or independently established migration digest M, builds the §4.2 destination message and enforces indicator 255 and `dogecoin/migration-pop/v1`. It cannot establish ownership of a legacy coin. Spending and PoP signatures over the same message fail in the opposite domain. The EMPTY and POP_STATEFUL fixtures must fail the respective Dogecoin rules.
* Ordinary 0xd0 leaves retain their exact format. Reserved 0xd2 requires S, a 32-byte extension commitment in the body and a separate bounded extension item. Current consensus does not authenticate this item. Wallets must not fund reserved leaves. The dedicated two-node test rejected malformed paths, a bad signature, excess data and unknown versions. The default peer declined relay but validated the block. The C++ test exercises the full control byte range on both signed fixtures.
* `p2mr-recovery.py` exercises reservation ordering, exhaustion, retirement, a synthetic sibling path and stateless recovery with disposable keys. This is an in-memory model. Power loss, persistent counter storage, concurrent devices and hardware recovery still need production testing.

## 2. How to reproduce

```sh
git clone -b v1.14.9 https://github.com/dogecoin/dogecoin.git ../dogecoin-base   # unmodified v1.14.9
contrib/pq-docker/run.sh ../dogecoin-base
```

Environment of the recorded run: Docker 29.9.3 on Apple Silicon (`aarch64` Linux VM, 8 vCPU),
Ubuntu 20.04, GCC 9, liboqs 0.12.0, Python 3.8 (python3-cryptography 2.8 signs K independently).

## 3. Results

* Prototype C++ tests: **265/265 pass**, including nine P2MR cases.
* End-to-end regtest test: **55/55 pass** (`qa/rpc-tests/p2mr-pq.py`).

Heights used: native witness from **150**, P2MR from **200**. Four nodes run:
node0 (upgraded miner, `-promiscuousmempoolflags=2049`), node1 (upgraded, default policy),
node2 (**unmodified v1.14.9**, `-bip9params=segwit:0:0`, which behaves like mainnet and does not
advertise `NODE_WITNESS`) and node3 (**unmodified v1.14.9**, regtest defaults, which advertises `NODE_WITNESS`).

The regression suite also checks fixed-height RPC reporting before activation and at both boundaries, template cache changes across clients with and without segwit, and the wrapped-v2 rule in the C++ consensus test. These checks are assertions within the tests, not additional numbered cases.

Additional regression tests run outside the 55 cases.

- `p2mr-boundaries.py` checks 24 multisig block proposals at the stage 1 boundary, funding guards, false roots, confirmed coverage and profile restarts. Check `gettxout` for `creationheight` and `p2mrenforced` before treating a confirmed 32-byte v2 program as covered.
- `p2mr-matrix.py` checks K, F, S, KF, KS, FS, KFS and the comparison policies H, KH, FH, SH, KFH, KSH, FSH. It covers both S modes, for 21 signed spends and 44 one-signature mutations.
- The cross-check build simulates missing liboqs and failed descriptor creation. Either must stop startup before chainstate opens. F and H reuse the immutable descriptors checked at startup.

### 3.1 Test cases (real transactions, broadcast and mined)

An unmodified wallet signs the historical H−1 lookalike. Upgraded wallets refuse early P2MR funding. Every spend is signed by the independent Python implementation (`test_framework/p2mr.py`)
and checked by the C++ node. Negative cases are submitted to node1 and the node's own error text is shown.

| # | Case | Result | Node message / detail |
|---|---|---|---|
| 1 | A1 witness tx before stage 1 rejected | PASS | 64: no-witness-yet |
| 2 | B1 native P2WPKH fund+spend after stage 1 | PASS |  |
| 3 | B3 pre-stage-2 v2 spend is non-standard on default policy | PASS | 64: non-mandatory-script-verify-flag (Witness version reserved for soft-fork upgrades) |
| 4 | C0 identical v2 program created at H-1 and H | PASS | heights 199 and 200 |
| 5 | C1 coin created at H: empty witness rejected by P2MR rule | PASS | 16: P2MR witness malformed (arity, leaf body or control block) |
| 6 | C2 coin created at H-1 keeps legacy unknown-version semantics (mined) | PASS |  |
| 7 | C3 spend single-leaf K | PASS |  |
| 8 | C3 spend single-leaf F | PASS |  |
| 9 | C3 spend single-leaf H | PASS |  |
| 10 | C3 spend single-leaf KF | PASS |  |
| 11 | C3 spend single-leaf KH | PASS |  |
| 12 | C3 spend single-leaf FH | PASS |  |
| 13 | C3 spend single-leaf KFH | PASS |  |
| 14 | S altered S stateless | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 15 | AuxPoW getauxblock S stateless | PASS | chain 98, height 217, full 6435 B, stripped 530 B |
| 16 | S spend S stateless | PASS | 5777 signature bytes |
| 17 | S altered KS stateful | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 18 | AuxPoW getauxblock KS stateful | PASS | chain 98, height 219, full 1338 B, stripped 530 B |
| 19 | S spend KS stateful | PASS | 548 signature bytes |
| 20 | S altered KS stateless | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 21 | AuxPoW createauxblock/submitauxblock KS stateless | PASS | chain 98, height 221, full 6557 B, stripped 520 B |
| 22 | S spend KS stateless | PASS | 5777 signature bytes |
| 23 | S altered FS stateful | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 24 | AuxPoW createauxblock/submitauxblock FS stateful | PASS | chain 98, height 223, full 4308 B, stripped 520 B |
| 25 | S spend FS stateful | PASS | 548 signature bytes |
| 26 | S altered KFS stateful | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 27 | AuxPoW createauxblock/submitauxblock KFS stateful | PASS | chain 98, height 225, full 4440 B, stripped 520 B |
| 28 | S spend KFS stateful | PASS | 548 signature bytes |
| 29 | C4 OR(K,H) tree spend via K path | PASS |  |
| 30 | C4 OR(K,H) tree spend via H path | PASS |  |
| 31 | C5 5-leaf tree, KH leaf at depth 2 | PASS |  |
| 32 | C6 fund and spend in the same block | PASS |  |
| 33 | C7a witnesses swapped between inputs | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 34 | C7b two P2MR inputs, index-bound signatures | PASS |  |
| 35 | N1 missing one signature (KFH, 2 of 3) | PASS | 16: P2MR witness malformed (arity, leaf body or control block) |
| 36 | N2 extra witness item | PASS | 16: P2MR witness malformed (arity, leaf body or control block) |
| 37 | N3 substituted K key | PASS | 16: mandatory-script-verify-flag-failed (P2MR key does not match leaf key commitment) |
| 38 | N4 signed wrong input amount | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 39 | N5 signed wrong input index | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 40 | N6 signed for another chain (genesis) | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 41 | N7 control block not a multiple of 32 bytes | PASS | 16: P2MR witness malformed (arity, leaf body or control block) |
| 42 | N8 wrong control byte (0xc0) | PASS | 16: P2MR witness malformed (arity, leaf body or control block) |
| 43 | N9 high-s secp256k1 signature (n - s) | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 44 | N10 SPHINCS+ signature bit flip | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 45 | N11 secp256k1 signature r bit flip | PASS | 16: mandatory-script-verify-flag-failed (P2MR signature verification failed) |
| 46 | N12 extra wrong sibling (root mismatch) | PASS | 16: mandatory-script-verify-flag-failed (P2MR Merkle path does not reconstruct the output root) |
| 47 | N13 SHRINCS wrong length for indicator | PASS | 16: P2MR suite unknown/disabled or key/signature length wrong |
| 48 | N14 reordered suites in leaf body | PASS | 16: P2MR witness malformed (arity, leaf body or control block) |
| 49 | N15 rejected spends absent from mempools | PASS |  |
| 50 | R1 invalidate block H: tip below activation | PASS |  |
| 51 | R2 reconsider: original tip restored | PASS |  |
| 52 | R3 reindex replays every P2MR block to the same tip | PASS |  |
| 53 | L1 unmodified v1.14.9 without NODE_WITNESS (mainnet-like) follows the chain | PASS | height 237 |
| 54 | L2 unchanged v1.14.9 advertising NODE_WITNESS follows stripped blocks | PASS | height 237 |
| 55 | L3 full and stripped representations at activation | PASS |  |

Malformed witness structures fail before signature verification with RPC rejection code 16. Invalid signatures on covered coins also fail with code 16. The historical lookalike retains its policy-only rejection. Both structural checks and signature rules apply to covered inputs during block validation.

### 3.2 Transaction sizes (measured on the regtest transactions above)

Each transaction has one P2PKH output. Weight = 3 × stripped + total, as in BIP 141, with Dogecoin's
`MAX_BLOCK_WEIGHT = 4,000,000` and `MAX_BLOCK_BASE_SIZE = 1,000,000`. "Txs per block" is the weight
bound alone. Section 3.8 imposes a second ceiling. CPU is single-threaded signature verification at the median timings of 3.3.

| Spend (1 output) | Inputs | Total bytes | Stripped | Witness | Weight | vsize | Txs by weight alone | Verify CPU per tx (µs, median) | CPU at weight ceiling |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| P2WPKH (witness v0, secp256k1) | 1 | 194 | 85 | 109 | 449 | 113 | 8908 | 29 | 0.26 s |
| P2MR K (single leaf) | 1 | 224 | 85 | 139 | 479 | 120 | 8350 | 29 | 0.24 s |
| P2MR F (single leaf) | 1 | 3204 | 85 | 3119 | 3459 | 865 | 1156 | 62 | 0.07 s |
| P2MR H (single leaf) | 1 | 8017 | 85 | 7932 | 8272 | 2068 | 483 | 267 | 0.13 s |
| P2MR KF (single leaf) | 1 | 3336 | 85 | 3251 | 3591 | 898 | 1113 | 91 | 0.10 s |
| P2MR KH (single leaf) | 1 | 8149 | 85 | 8064 | 8404 | 2101 | 475 | 297 | 0.14 s |
| P2MR FH (single leaf) | 1 | 11129 | 85 | 11044 | 11384 | 2846 | 351 | 329 | 0.12 s |
| P2MR KFH (single leaf) | 1 | 11261 | 85 | 11176 | 11516 | 2879 | 347 | 358 | 0.12 s |
| P2MR S stateless | 1 | 5954 | 85 | 5869 | 6209 | 1553 | 644 | — | — |
| P2MR KS stateful | 1 | 857 | 85 | 772 | 1112 | 278 | 3597 | — | — |
| P2MR KS stateless | 1 | 6086 | 85 | 6001 | 6341 | 1586 | 630 | — | — |
| P2MR FS stateful | 1 | 3837 | 85 | 3752 | 4092 | 1023 | 977 | — | — |
| P2MR KFS stateful | 1 | 3969 | 85 | 3884 | 4224 | 1056 | 946 | — | — |
| P2MR OR(K,H) via K path | 1 | 256 | 85 | 171 | 511 | 128 | 7827 | 29 | 0.23 s |
| P2MR OR(K,H) via H path | 1 | 8049 | 85 | 7964 | 8304 | 2076 | 481 | 267 | 0.13 s |
| P2MR KH leaf in 5-leaf tree (path 2) | 1 | 8213 | 85 | 8128 | 8468 | 2117 | 472 | 297 | 0.14 s |
| P2MR K x2 inputs | 2 | 402 | 126 | 276 | 780 | 195 | 5128 | 59 | 0.30 s |

Stateful S spends here use a 548-byte depth-1 signature. Dashes indicate no measurement in the earlier timing run.

### 3.3 Signature verification cost (`p2mr_falcon_padding_and_timing`, 101 runs; medians within 7% over 4 runs)

| Suite | Public key (B) | Signature (B) | Verify median (µs) | Verify p99 (µs) | Relative to secp256k1 |
|---|---:|---:|---:|---:|---:|
| secp256k1 ECDSA, DER (legacy P2PKH path) | 33 | 70–72 (DER) | 29.3 | 49.4 | 1.0× |
| K · secp256k1 ECDSA, 64-byte compact, strict low-S (libsecp256k1) | 33 | 64 | 29.3 | 54.4 | 1.0× |
| F · Falcon-padded-1024 (liboqs) | 1793 | 1280 | 61.9 | 112.5 | 2.1× |
| H · SPHINCS+-SHA2-128s-simple (liboqs) | 32 | 7856 | 267.3 | 339.6 | 9.1× |

**Implication.** K costs the same as today's secp256k1 verification, Falcon about 2× and the SPHINCS+ stand-in about 9× per signature. The extrapolated signature times for these examples are under a second per block. They do not bound total validation cost or worst-case inputs. An earlier revision used P-521 through OpenSSL, which measured 1,261 µs per verification (44× secp256k1), or about 8.7 s per block of P-only spends. That is why the classical leg is now secp256k1.

### 3.4 Compatibility with unmodified v1.14.9 nodes

| Node | Behaviour observed | Height at end |
|---|---|---|
| node2: v1.14.9 without NODE_WITNESS | Stripped blocks | 237 / 237 |
| node3: v1.14.9 with NODE_WITNESS | Stripped blocks | 237 / 237 |

In the baseline, node3 fetched full witness blocks and stopped at 149. The upgraded fixed-height regtest nodes suppress NODE_WITNESS and append exactly `44 4f 47 45 50 51 57 02` after the relay byte in VERSION. Only a complete match of the remaining payload enables witness downloads. This uses no new service bit. Capability is learned per connection and cannot be inferred from addr. Upgraded peers negotiate witness downloads and compact blocks v2 with each other. Both legacy configurations receive stripped blocks. L3 verifies the full and stripped block representations independently of chain height. A separate late-join test synchronized all four nodes to the same hash after 237 blocks had already been mined. The block at height 150 measured 264 bytes on both upgraded nodes and 228 bytes on both legacy nodes in that test.

This is a private experiment. No public service bit has been assigned. Legacy clients still reject full witness blocks. These results do not establish recovery of previously invalidated chains or safety on heterogeneous public networks.

### 3.5 Additional checks

* `shrincs-differential.py` compares the native verifier against the pinned Python implementation. All 17 valid and 187 invalid cases agreed. The corpus covers all eight leaves of a balanced depth-3 tree, unbalanced paths through depth 255, stateless signing, modified keys and messages, truncation, padding and bit flips. Both implementations share the same draft. This comparison cannot establish its security.
* Five SHRINCS spends were mined using local Scrypt AuxPoW on chain ID 98. Two used `getauxblock` and three used `createauxblock` with `submitauxblock`. The fixture builds a synthetic parent. No external pool participated.

### 3.6 Reproducing the checks for external review

Run from `qa/rpc-tests` in the built test image with the paths from `contrib/pq-docker/run.sh`.

```sh
python3 p2mr-vectors.py
python3 p2mr-recovery.py
python3 p2mr-upgrade.py --srcdir=/src/src
python3 p2mr-transport.py --srcdir=/src/src
python3 shrincs-differential.py --sanitize --export /tmp/shrincs.jsonl
sha256sum /tmp/shrincs.jsonl
```

Ten loopback handshakes passed. The fixed-height node offered compact versions 2 then 1 for an exact marker, including a fresh connection after fallback. It offered only version 1 for absent, truncated, unknown, extended or duplicated markers even when the peer set NODE_WITNESS. Default regtest offered versions 2 and 1 with and without the marker.

The verifier and driver compiled with AddressSanitizer and UndefinedBehaviorSanitizer completed all 204 cases without diagnostics. The linked Core crypto archive was built normally. The deterministic JSON Lines corpus has SHA-256 `b223802b62592e632df9477705707dee5ea6313e566586a2c65f0d5a0113d891`. Each row contains hex key, message and signature bytes in verification order and a boolean expected result. Use the spending context in each row. Reviewers should compare against their own implementation, add unpublished cases and report the source commit, compiler flags and discrepancies. Test keys are disposable.

### 3.7 Collecting evidence from a pool deployment

Run the operator's pool software against isolated regtest nodes. Use an upgraded node with `-txindex` and a separate v1.14.9 node receiving stripped data. Put `dogecoin-cli` on PATH. Once both nodes have synchronized, pass the auxiliary hash returned to the pool and the known witness spend ID from that job.

```sh
python3 pq_pool_evidence.py "$FULL_DATADIR" "$LEGACY_DATADIR" "$AUX_HASH" "$TXID" > job.json
```

The collector uses read-only RPCs. It requires regtest, an active chain ID 98 AuxPoW block, the selected witness transaction, matching ordered transaction IDs, stripped legacy transactions and a common tip. It recomputes the witness commitment from the full node's wtxids and coinbase reserve. The five synthetic jobs exercise this same observation function. The collector trusts the local RPC data and cannot identify the operator, prove the signature suite, verify parent-chain inclusion or characterize rejected jobs. Record job IDs, software builds, submit results, stale work, restart and reorg logs separately. Have the operator sign the redacted evidence and include the source revision. Do not share node credentials or wallet data.

### 3.8 Regtest work limits

The profile requires K, F, S and the H comparison backend. The image pins liboqs source commit `f4b96220e4bd208895172acc4fedb5a191d9f5b1`. A finite P2MR height requires liboqs 0.12.0 and startup known-answer checks for each suite, including both S modes. H stays on regtest. Use fresh P1 datadirs for these tests.

Check all witness shapes before hashing commitments. Charge K 50, F 125, stateful S 200, stateless S 750 and H 550. The limits are 1,425 per input, 20,000 per transaction and 200,000 per block inclusive. Legacy sigops and byte limits apply independently. Templates expose `p2mrcost` on each transaction and `p2mrcostlimit` and `p2mrtxcostlimit` on the template. The separate counter applies from stage 2 and excludes earlier lookalikes.

Run `bash contrib/pq-docker/cross-check.sh` inside the built test image. The script relinks temporary binaries and leaves the normal build intact. A verifier built without liboqs refused activation. The alternate verifier objects built at -O0 agreed with the normal -O2 node on the signed budget test. Setting DOGECOIND_LEGACY also runs the 55 cases with the alternate peer. The two legacy nodes followed to 237. All builds here used ARM64.

The standalone `p2mr-budget.py` checks eviction of both pending funding and its child when the candidate height falls below activation. It funds 4,001 K outputs, checks 400 inputs per spend at the transaction limit and 4,000 inputs at the block limit, rejects an extra K check in both cases and verifies that the miner defers overflow to the next block.

### 3.9 Verifier benchmark

Run `src/test/test_dogecoin --run_test=p2mr_tests/p2mr_profile_benchmark`. Each cell shows median / p95 / p99 elapsed microseconds over 101 repetitions of fixed vectors in one ARM64 Docker run. Hybrid rows time sequential verifier calls. Negative cases change only the last check's message or flip the last signature byte. Depth refers to the signer tree. The whole isolated test process peaked at 47,164 KiB RSS. This includes the test harness. No native x86-64 measurements were available.

| Policy | S depth | Valid | Wrong message | Altered signature |
|---|---|---:|---:|---:|
| K | — | 26.7 / 33.2 / 39.4 | 30.0 / 37.2 / 45.1 | 26.5 / 31.0 / 37.5 |
| F | — | 63.8 / 82.5 / 92.7 | 63.7 / 72.6 / 77.8 | 3.6 / 3.6 / 3.7 |
| H | — | 283.6 / 298.9 / 304.8 | 261.4 / 271.8 / 282.5 | 285.0 / 299.1 / 306.0 |
| S | 1 | 53.6 / 59.1 / 66.9 | 1.4 / 1.5 / 1.5 | 53.6 / 55.4 / 60.7 |
| KS | 1 | 80.4 / 93.0 / 97.4 | 26.4 / 28.2 / 33.9 | 80.4 / 92.0 / 99.5 |
| KFS | 1 | 140.0 / 166.2 / 171.4 | 92.1 / 102.9 / 108.7 | 144.3 / 155.2 / 158.3 |
| S | 9 | 52.1 / 57.6 / 86.7 | 1.3 / 1.4 / 1.4 | 53.8 / 57.3 / 61.0 |
| S | 64 | 65.0 / 69.5 / 85.4 | 1.4 / 1.4 / 1.4 | 67.0 / 72.1 / 73.8 |
| S | 65 | 67.2 / 76.8 / 80.6 | 1.4 / 1.5 / 1.5 | 67.2 / 76.3 / 88.0 |
| S | 255 | 101.4 / 108.3 / 113.8 | 1.3 / 1.4 / 1.4 | 101.4 / 111.5 / 118.8 |
| KS | 255 | 134.4 / 146.2 / 148.2 | 28.1 / 28.4 / 40.6 | 134.6 / 147.0 / 166.0 |
| KFS | 255 | 198.6 / 212.7 / 222.0 | 92.1 / 100.7 / 112.6 | 198.9 / 213.2 / 243.4 |
| S | stateless | 335.0 / 365.8 / 389.1 | 337.5 / 349.3 / 368.9 | 336.6 / 349.0 / 375.1 |
| KS | stateless | 363.3 / 378.5 / 388.6 | 364.8 / 381.2 / 413.9 | 361.1 / 376.6 / 385.5 |
| KFS | stateless | 426.8 / 448.2 / 510.3 | 430.9 / 477.4 / 491.7 | 426.6 / 454.9 / 484.9 |

A wrong message can fail early. Mutating a late path byte can cost as much as a valid check. Timing tails vary across runs. The P1 timings include the new spending context. The fixed weights are provisional and do not bound wall time.

## 4. Not implemented / open

* Stage 3 migration (STARK verifier, `MIGRATE_V1`, destination PoP). Also, `MAX_STANDARD_VERSION` is 2 in v1.14.9, so a new transaction version is non-standard until policy changes.
* Independent review of SHRINCS, production signer state management and verification cost limits.
* Public transport negotiation, interoperability testing and upgrade procedures.
* Calibrate public work limits on additional CPUs and mixed workloads. Preserve the independent legacy sigops ceiling.
* A signature cache for witness P2MR signatures. Legacy P1 has its own cache domain.
* Address encoding, wallet support, descriptors and a production P2MR rule name. The regtest template uses `p2mr` provisionally.
* Replay separation after a stage-3 hard fork: the spend digest commits only to the genesis hash.
* BIP9-style signalling. Dogecoin's miner always sets base version 4 (`miner.cpp` L156–L158) and the chain ID occupies bits 16–31, so BIP9's top-bits pattern never matches (`versionbits.cpp` L155). The prototype uses fixed heights.
