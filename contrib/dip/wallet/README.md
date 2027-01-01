# DIP wallet guide

This guide covers the Core wallet's post-quantum (DIP-P2MR) features in a
build configured with `--enable-dip-regtest`. Every scenario below runs on
regtest; mainnet and testnet have no activation height, so P2MR addresses
cannot be issued there.

Commands are shown with `dogecoin-cli -regtest`; the same calls work from the
GUI debug console. Amounts are in DOGE.

## Contents

1. [Build](#1-build)
2. [Policies](#2-policies)
3. [Receiving](#3-receiving)
4. [Spending with sendp2mr](#4-spending-with-sendp2mr)
5. [Spending with raw transactions](#5-spending-with-raw-transactions)
6. [Stateful SHRINCS](#6-stateful-shrincs)
7. [Mnemonic seed](#7-mnemonic-seed)
8. [Encryption, backup and recovery](#8-encryption-backup-and-recovery)
9. [GUI](#9-gui)
10. [DogeGo interoperability](#10-dogego-interoperability)
11. [Tests](#11-tests)
12. [Limits](#12-limits)

## 1. Build

```sh
./autogen.sh
./configure --enable-dip-regtest --with-incompatible-bdb --without-miniupnpc --disable-bench
make -j4
```

Falcon needs liboqs 0.12.0 (Falcon-padded-1024). Either install it with
pkg-config support, or build it with the depends system:

```sh
make -C depends DIP=1          # needs cmake
./configure --prefix=$PWD/depends/<host> --enable-dip-regtest ...
```

Add `--with-gui=qt5` for the GUI. Start a node with an activation height,
for example `dogecoind -regtest -p2mrheight=120`. The height is recorded in
`regtest/dip-heights` and must stay the same for the life of the chain.

## 2. Policies

Each P2MR address commits to one policy. All clauses of the policy must sign.

| Policy | Keys | Input size (approx.) | Use |
|---|---|---|---|
| A | P-521 | 340 bytes | Smallest, classical (not post-quantum) |
| B | SHRINCS | 5,970 bytes stateless, under 2,000 stateful | Hash-based |
| C | Falcon-padded-1024 | 3,220 bytes | Lattice-based |
| D | SHRINCS and Falcon-1024 | 9,080 bytes | Default, both signatures required |

New receiving addresses default to `D` in Core and DogeGo. Select `B` explicitly
for SHRINCS alone. Only B and D accept stateful signing. An existing position
marker consumes that position. A storage failure stops signing and reports an
error. Exhaustion still switches to stateless signing.

## 3. Receiving

Addresses can be issued once the activation block is confirmed:

```sh
dogecoin-cli -regtest getnewp2mraddress            # policy B
dogecoin-cli -regtest getnewp2mraddress D
dogecoin-cli -regtest getnewp2mraddress B '{"stateful":true}'
```

The result holds the address (`dcrt1z...` on regtest, `tdge1z...` testnet,
`doge1z...` mainnet), the root, the scriptPubKey `5220<root>` and the public
keys. Before activation the call fails with "P2MR is not active".

Payments to the wallet's P2MR keys are tracked like other payments: they show
in `getbalance`, `listtransactions` and the GUI history.

```sh
dogecoin-cli -regtest listp2mraddresses             # all keys, with purpose
dogecoin-cli -regtest listp2mrunspent               # unspent, >= 1 confirmation
dogecoin-cli -regtest listp2mrunspent 0             # include unconfirmed
dogecoin-cli -regtest listp2mrunspent 1 true        # scan the UTXO set instead
```

Use the UTXO-set scan after restoring an old wallet.dat whose transactions
were never seen, or rescan with `-rescan`.

`sendtoaddress` does not accept P2MR addresses. To pay one from legacy coins,
use the GUI Send tab (it accepts P2MR addresses) or a raw transaction:

```sh
RAW=$(dogecoin-cli -regtest createrawtransaction '[]' '{"dcrt1z...":10}')
FUNDED=$(dogecoin-cli -regtest fundrawtransaction $RAW | jq -r .hex)
SIGNED=$(dogecoin-cli -regtest signrawtransaction $FUNDED | jq -r .hex)
dogecoin-cli -regtest sendrawtransaction $SIGNED
```

## 4. Spending with sendp2mr

`sendtoaddress`, `sendmany` and `fundrawtransaction` never select P2MR
coins. `sendp2mr` pays from P2MR coins only:

```sh
dogecoin-cli -regtest sendp2mr '{"nXyz...legacy":5}'
dogecoin-cli -regtest sendp2mr '{"dcrt1z...":5, "nAbc...":1}'
```

It selects the largest coins first, sizes the fee for the stateless witness
(the worst case) and sends change above the dust limit to a new policy B key
(purpose `change`). The result is `{txid, fee, hex}`. Errors:

- `Insufficient P2MR funds`: the confirmed P2MR coins do not cover the
  amount and fee.
- `walletpassphrase`: an encrypted wallet must be unlocked.
- `dust` or `-maxtxfee`: an amount is too small, or the fee is too high.

These checks run before a change key or a stateful position is used.

## 5. Spending with raw transactions

`signrawtransaction` signs P2MR inputs together with legacy inputs. It needs
every previous output, from the UTXO set, the wallet or the `prevtxs`
argument:

```sh
RAW=$(dogecoin-cli -regtest createrawtransaction \
  '[{"txid":"<p2mr txid>","vout":0},{"txid":"<legacy txid>","vout":1}]' \
  '{"dcrt1z...":19.9}')
dogecoin-cli -regtest signrawtransaction $RAW
```

Each signature is checked with the node's own verifier before it is
returned. A witness that is already complete and valid is kept. If a
previous output is missing, the result has `complete: false` and an error
naming it.

## 6. Stateful SHRINCS

SHRINCS keys can sign in a stateful mode that makes the signature about 5 KB
smaller (548 to 660 bytes instead of 5,777), at most nine times per key. Enable it per key:

```sh
dogecoin-cli -regtest getnewp2mraddress B '{"stateful":true}'
```

`listp2mraddresses` reports `stateful_remaining`. Once it reaches zero, the
key keeps working in the stateless mode.

A stateful position must never be used twice. Before each signature the
wallet writes the next position to wallet.dat and creates a marker file in
`<datadir>/shrincs-reservations/`. If an older wallet.dat is restored into the
same data directory, used positions are skipped. A backup restored on another
machine does not have the markers: keep stateful keys out of backups you may
restore elsewhere, or use stateless keys (the default).

## 7. Mnemonic seed

By default P2MR keys come from new wallet keys, so wallet.dat backups cover
them. A wallet can instead derive them from a BIP39 mnemonic (DogePQ seed v1).
The same mnemonic gives the same P2MR addresses in Core and in DogeGo.

Create a new mnemonic (shown once; write it down):

```sh
dogecoin-cli -regtest setp2mrseed
# {"mnemonic": "word1 ... word24", "account": 0, "recovered": 0, "next": {}}
```

Recover from an existing mnemonic, with an optional BIP39 passphrase:

```sh
dogecoin-cli -regtest setp2mrseed "word1 ... word24"
dogecoin-cli -regtest setp2mrseed "word1 ... word12" "passphrase" '{"account":1,"gap":50}'
dogecoin-cli -regtest setp2mrseed "word1 ... word24" "" '{"rescan":false}'
```

Recovery derives the receive and change keys of all four policies (and, in
PSTB builds, the policy B PSTB migration keys), rescans the chain and
repeats until `gap` (default 20) unused keys follow the last used one. `next` reports the next
index for each `policy/purpose`, and later `getnewp2mraddress` calls
continue from there.

Derivation path, per clause:

```
m/44'/3'/account'/5'/policy'/purpose'/index'/clause'
policy:  A=0 B=1 C=2 D=3
purpose: receive=0 change=1 pstb-migration=3 (2 and 4 are reserved: older drafts used them)
clause:  position in the policy (D: SHRINCS=0, Falcon=1)
```

Each key has a `seed_path` in `listp2mraddresses`. Notes:

- A wallet takes one seed, set once. Keys created before stay valid but are
  not recoverable from the mnemonic.
- The mnemonic accepts 12, 15, 18, 21 or 24 English words; case and spacing
  do not matter. The passphrase must be ASCII.
- The account key is stored with the wallet keys, so encryption covers it.
- Recovered keys are stateless. Stateful positions cannot be recovered from
  a mnemonic.
- **Stateful keys are not recovered from the seed.** The old wallet may have
  signed with a key statefully, even in a transaction that never confirmed.
  So a restored wallet never makes a recovered or look-ahead key stateful: a
  new stateful key always gets a new index, past every recovered and
  look-ahead index. Stateless keys go on from `next` and skip the indexes of
  stateful keys. A later restore may need a larger `gap` to find coins at
  such a stateful key.
- PSTB builds also recover the PSTB migration keys, so coins moved by a
  sweep or a refund are found again. The plans themselves live only in
  wallet.dat.

Shared test vector: `abandon abandon abandon abandon abandon abandon abandon
abandon abandon abandon abandon about`, no passphrase, account 0, the first
receive key of each policy:

| Policy | Root |
|---|---|
| A | `6869cd2c305de5ad8d58e6bac86270d4d7113c4a0b884538f5b1801de829e669` |
| B | `3f30f79d5ebb1b6cfed5fffe6e75583b96ad7fd37ff355883d69708383e96c41` |
| C | `f00fe2adc29d2f471bab82ffe6fd8f947f39323f533c3f08d58ef9b1376c5535` |
| D | `8849ffb9a7551832779a6f067619074d79a41d66a2d66c0b705ae3e36688ca01` |

## 8. Encryption, backup and recovery

Post-quantum secrets are derived from ordinary wallet keys ("anchors"), one
per clause. wallet.dat holds only the public keys, the stateful position and
the seed state in separate records.

- `encryptwallet`, `walletpassphrase` and `walletlock` cover P2MR signing,
  key creation and the seed. A locked wallet refuses `getnewp2mraddress`,
  `sendp2mr`, `setp2mrseed` and P2MR signing.
- `backupwallet` and copies of wallet.dat include everything needed to sign.
  Back up after creating keys unless a mnemonic seed is set.
- `-salvagewallet` keeps the DIP records.
- With a mnemonic seed, a lost wallet.dat is recovered with `setp2mrseed`
  in a new wallet (section 7).

## 9. GUI

File > Post-quantum addresses lists the P2MR keys with their policy, purpose,
remaining stateful signatures and unspent amount. Choose a policy, optionally
allow stateful SHRINCS, and click New address (enabled once P2MR is active;
before that the dialog shows the start block and how many blocks are left,
and it updates when blocks arrive). Changing the policy clears the stateful
tick. Policy A (P-521) is classical, not quantum safe. Copy address copies
the selected address. After a seed restore the list hides the unused
look-ahead keys; the wallet still watches them. Builds without DIP support
do not show the menu entry.

Paying and spending:

- The Send tab pays P2MR addresses from ordinary coins. P2MR recipients are
  not added to the address book. The Send tab never selects P2MR coins. Its
  balance shows only what it can spend: no P2MR coins and no locked coins
  (in PSTB builds also no coins that the PSTB rules refuse). It updates on
  every new block.
- **Send from P2MR...** spends the wallet's confirmed P2MR coins, the same as
  `sendp2mr`. Enter a P2MR or Dogecoin address and an amount; the dialog shows
  the fee before anything is signed. Change goes to a new policy B key. After
  an error the dialog stays open with your values.

The top row of the dialog shows whether the wallet has seed words. Both
buttons ask for the wallet passphrase if the wallet is encrypted, and both
are disabled once seed words are set (a wallet takes one set).

- **Create seed...** creates 24 seed words (account 0, no BIP39
  passphrase) and shows them once in a numbered grid. OK is enabled only after you tick "I have
  written down the seed words". From then on New address derives keys
  from them. This is `setp2mrseed` without arguments.
- **Restore from seed...** takes 12 to 24 seed words, an optional ASCII
  passphrase, the account and the gap (default 20), then derives the receive
  and change keys of every policy (in PSTB builds also the PSTB migration
  keys), and rescans the chain. A message reports how many used keys were found. After an
  error (for example a wrong word) the dialog stays open with your values.
  This is `setp2mrseed "words" "pass" {"account":n,"gap":n,"rescan":true}`.

The seed is kept in wallet.dat as the account key (encrypted with the
wallet), not as words; it cannot be shown again later.

## 10. DogeGo interoperability

DogeGo (`dip-p2mr`) verifies transactions signed by Core and the reverse.
`p2mr_xverify_test.go` checks Core-signed inputs with the DogeGo verifier:

```sh
CORE_SIGNED_OUT=/tmp/core.json python3 -B contrib/dip/wallet/p2mr_wallet.py ./src/dogecoind
cp contrib/dip/wallet/p2mr_xverify_test.go ../dogego/core/consensus/p2mr/zz_core_xverify_test.go
(cd ../dogego/core && CORE_SIGNED=/tmp/core.json go test -vet=off -run TestCoreWalletSignedInputs ./consensus/p2mr/)
rm ../dogego/core/consensus/p2mr/zz_core_xverify_test.go
```

DogeGo's `setp2mrseed` takes the same arguments. A mnemonic set in either
implementation yields the same addresses; DogeGo's recovery counts a key as
used when it holds an unspent output.

## 11. Tests

```sh
src/test/test_dogecoin --run_test=dipsign_tests             # signers, BIP39, seed vectors
python3 -B contrib/dip/wallet/p2mr_wallet.py ./src/dogecoind # policies, sendp2mr, salvage
python3 -B contrib/dip/wallet/seed_wallet.py ./src/dogecoind # mnemonic create and recover
```

## 12. Limits

- Regtest only. No mainnet or testnet activation height is assigned.
- `sendtoaddress`, `sendmany` and `fundrawtransaction` neither pay P2MR
  addresses nor spend P2MR coins; use the GUI, raw transactions and
  `sendp2mr`.
- `sendp2mr` has no coin control and always sizes the fee for stateless
  signatures.
- One signer per key: multi-party P2MR (MuSig-style) signing is not
  supported.
- Falcon keys depend on liboqs 0.12.0 key generation; the wallet checks each
  derived key against the stored public key.
