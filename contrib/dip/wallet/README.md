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
13. [PSTB migration](#13-pstb-migration)
14. [Legacy key migration safety](#14-legacy-key-migration-safety)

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
- `From block <H_S> new P2PKH outputs are not allowed`: from the PSTB height
  pay P2MR addresses only.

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
same data directory, used positions are skipped.

A backup restored on another machine or into another data directory does not
have the markers, and it cannot know which positions the old copy used after
the backup. So the wallet checks where wallet.dat was used last (a random id
in wallet.dat and a file in `<datadir>/shrincs-wallets/`). If wallet.dat comes
from somewhere else, all its stateful keys sign statelessly from then on:
`stateful_remaining` becomes 0 and no position is ever used twice. Their
coins stay spendable. Stateless keys (the default) are not affected.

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
src/test/test_dogecoin --run_test=dippstb_tests             # PSTB parameters and wallet helpers
python3 -B contrib/dip/wallet/p2mr_wallet.py ./src/dogecoind # policies, sendp2mr, salvage
python3 -B contrib/dip/wallet/seed_wallet.py ./src/dogecoind # mnemonic create and recover
python3 -B contrib/dip/wallet/pstb_wallet.py ./src/dogecoind # PSTB plan, release, refund
python3 -B contrib/dip/wallet/pstb_multi_wallet.py ./src/dogecoind # one key, many commitments
src/test/test_dogecoin --run_test=lkms_tests                 # coverage rules, shared vectors, batches
python3 -B contrib/dip/wallet/lkms_wallet.py ./src/dogecoind # legacy key migration safety
python3 -B contrib/dip/wallet/lkms_recovery_wallet.py ./src/dogecoind # reorg, refund, capacity, importmulti
python3 -B wallet-vectors/coverage/coverage.py                # the same vectors, standard library only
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

## 13. PSTB migration

Builds of the `pstb` branch protect the wallet's P2PKH coins under
DIP-PSTB (`DIP-PSTB.md`). The legacy keys sign the coins over
to a new migration key in this wallet. The sweep has one output, at that
key's P2MR address; you pay on from there with `sendp2mr`. Start the node with `-p2mrheight=117 -pstbcommitheight=118
-pstbheight=130` (P2MR, then the commitment height H_C, then the mandatory
height H_S at least N blocks later). N is 10 on regtest, 144 on testnet and
1440 on mainnet; the refund delay is 30 N.

1. Prepare a plan from H_C. The wallet makes a migration key and
   signs each legacy input now (0x81, locktime H_S-1, sequence 0xfffffffe).
   Plans made after H_S also work (DIP-PSTB: existing coins have no
   deadline). Then fund the commitment from P2MR coins or through a sponsor,
   and the sweep waits N blocks after the funding.
   The one output pays all the coins to the migration key. The commitment
   holds the hash of this signed template:

   ```sh
   dogecoin-cli -regtest pstbprepare '["<txid>:<vout>","<txid>:<vout>"]' 1
   dogecoin-cli -regtest pstbprepare '["<txid>:<vout>"]' 1 '{"stateful":true}'
   ```

   The result holds the `plan` id, the commitment `address` and
   `scriptPubKey`, `locktime`, `input_total`, the `migration_root`. The wallet creates one policy B key
   (purpose `pstb-migration`); it signs the release and the refund. The inputs are
   locked (`listlockunspent`), also after a restart.

2. Fund the commitment address with the commitment amount (the second
   argument), best before H_S. Use P2MR coins or a sponsor if you can:
   funding from a P2PKH address shows that address's public key, and a coin
   at the same address would lose its protection. From H_S P2PKH coins cannot
   pay the commitment. The wallet watches every plan's commitment, so it also
   sees a funding that a sponsor made. A funded commitment counts in the
   wallet balance until the sweep (as its fee) or the refund spends it:

   ```sh
   RAW=$(dogecoin-cli -regtest createrawtransaction '[]' '{"dcrt1z...commitment":1}')
   FUNDED=$(dogecoin-cli -regtest fundrawtransaction $RAW | jq -r .hex)
   dogecoin-cli -regtest sendrawtransaction $(dogecoin-cli -regtest signrawtransaction $FUNDED | jq -r .hex)
   ```

3. Release: once H_S is reached and the funding has N confirmations, add
   the commitment to the signed template and broadcast. The migration key
   signs the sweep. The fee is the commitment value. `ready` says whether
   this node accepts it in the next block. The coins arrive at the migration
   key's address (purpose `pstb-migration` in `listp2mrunspent`). Without an
   outpoint the wallet takes the oldest commitment that is ready:

   ```sh
   dogecoin-cli -regtest pstbrelease <plan> <funding txid>:<vout>
   dogecoin-cli -regtest pstbrelease <plan>
   ```

4. Or refund: 30 N blocks after the funding confirmed, return the commitment
   to the migration key's own address, minus `fee`. `null` takes the oldest
   commitment that can be refunded:

   ```sh
   dogecoin-cli -regtest pstbrefund <plan> <funding txid>:<vout> 0.01
   dogecoin-cli -regtest pstbrefund <plan> null 0.01
   ```

### One migration key for several plans

By default every plan gets a new migration key. This is best for privacy:
plans with different keys are not linked. DIP-PSTB also allows one key for
many commitments, even when two templates have the same output value. Give
an existing policy B address of this wallet (a `pstb-migration` key from
`listpstbplans`, or a `getnewp2mraddress B` address):

```sh
dogecoin-cli -regtest pstbprepare '["<txid>:<vout>"]' 1 '{"migration_address":"dcrt1z..."}'
dogecoin-cli -regtest pstbprepare '["<txid>:<vout>"]' 1 '{}' dcrt1z...     # the same
```

- The wallet checks the address before any legacy key signs: it must be a
  P2MR address of this network, a key of this wallet and policy B (one
  SHRINCS key). Errors: `not a legacy address`, `not a P2MR address of this
  network`, `not a key of this wallet`, `policy B address`.
- The key keeps its own setting. Leave out `stateful`, or give the same value
  (`The stateful option does not match the migration key`).
- A stateful key shares its nine positions between all its plans, refunds
  and payments. The counter is kept per key, written to wallet.dat before
  each signature and never reset. A stateful key with no positions left
  cannot start a new plan (`no stateful signatures left`). Its existing plans
  still release and refund: the key then signs statelessly (a larger
  signature), never with a used position.
- The same coins, the same key and the same template give the same plan and
  the same commitment address again (`existing` is true). Another order of
  the coins, or `output_value` (a smaller output; the rest adds to the fee),
  makes another template for the same coins.
- Each sweep has its own release signature over the whole transaction. A
  signature for one commitment or plan does not work for another, and the
  legacy inputs of two plans cannot be merged into one sweep.

### Several commitments (fundings)

A commitment address can be paid more than once, by you or by a sponsor.
Each payment is its own commitment with its own outpoint, value, release
height max(H_S, h + N) and refund height h + 30 N. `listpstbplans` shows them
in `fundings`:

| Field | Meaning |
|---|---|
| `txid`, `vout`, `outpoint` | the commitment output |
| `amount` | its value: the sweep fee if this one is used |
| `height` | confirmation height, 0 while unconfirmed |
| `release_height`, `refund_height` | first block of the release and of the refund |
| `status` | `unconfirmed`, `waiting`, `ready`, `refund-waiting`, `refundable`, `unusable` (paid before H_C), `sweep-pending`, `refund-pending`, `swept`, `refunded`, `spent` |
| `can_release`, `can_refund` | valid in the next block |
| `spent_by` | the transaction that spends it |

Only one commitment can be used by the sweep. The others are not lost: when
the plan is released, or cancelled because another plan moved a shared coin,
they show `refund-waiting` and then `refundable`. Refund each one on its own.

- Plans may share legacy coins. When one of them is released, the others show
  `cancelled`, and their commitments stay refundable.
- While a sweep or refund waits in the mempool, the wallet refuses (before
  signing) any other sweep or refund that spends one of its coins:
  `Already sent, waiting for confirmation`. This also covers another plan that
  shares a coin.
- Fee: if a sent sweep waits too long, fund a larger commitment for the same
  plan, wait N blocks, then replace the waiting sweep:
  `pstbrelease <plan> <new funding> '{"replace":true}'`. Only a sweep of the
  same plan can be replaced, and only with a clearly higher fee. Until the
  new sweep confirms, the replaced one still counts in the wallet, so other
  releases of these coins stay refused (`abandontransaction` clears it if
  needed). Or pay more
  with a child transaction (CPFP): spend the unconfirmed sweep output with
  `createrawtransaction` and `signrawtransaction`.
- Before signing, the wallet also refuses a release for a commitment that
  can never work: one confirmed before H_C, or one that is not younger than
  every legacy coin of the plan. `pstbrelease` still signs a release that is
  only too early (it returns `ready: false`), as before; each such call uses
  a signature. The GUI signs only when the release is valid.
- After a restart, a reorganization or a restore, the commitments and their
  status are found again from the wallet transactions and the chain. A
  mnemonic seed finds the migration keys and their coins, not the plans.

In the GUI, File > Migrate legacy coins (PSTB)... does the same steps.
New plan has a Migration key list: "New migration key (best for privacy)" is
the default; the other lines are the wallet's policy B keys, with "stateless"
or "stateful, N of 9 left". A stateful key with nothing left cannot be
chosen. A used key keeps its own stateful setting. The details box lists
every commitment of the plan with its heights and status. If more than one
commitment can be released or refunded, Release and Refund ask which one.
Fund commitment can pay a plan again. The
top line shows the phase and how many blocks are left. Each plan is a row
with its legacy coins, commitment and status: waiting for funding, funded
(release from block X), ready to release, refund from block X (N blocks),
refund available, sent (waiting for confirmation), done, cancelled (a legacy
coin was spent by another transaction) or refunded (the commitment went back
to the migration key; Fund, Release and Refund are off and the legacy coins
are unlocked for a new plan). The box under the table shows the selected plan in full: plan
id, commitment address, migration key and its address, stateful or
stateless, legacy coins and funding. The
New plan lists the confirmed
legacy coins (all ticked) and the commitment, which is also the sweep fee;
it signs the legacy inputs. New plan stays on after H_S. Fund
commitment pays the commitment from the wallet's post-quantum coins and
shows the transaction id. If there
are none, it asks before it uses legacy coins, because that shows a public
key; from H_S it refuses, because legacy coins cannot pay. The dialog also
finds a funding by a sponsor, and Release works the same way. Release asks you to
confirm the amount and the fee. Release and Refund
sign and broadcast; the buttons are enabled only when the result is valid in the
next block, and stay disabled while a release or refund waits for
confirmation. The status is computed from block heights, so no signature is
spent to check it. The dialog updates when a block arrives. After an error,
New plan and Refund stay open with your values. `listpstbplans` lists the
same plans in the console.

From H_S the normal Send tab refuses P2PKH coins before it signs: "From
block H_S legacy (P2PKH) coins can move only with a PSTB plan." They do not
count in its balance.

The RPCs do not broadcast. Each call signs again, so with a stateful release
key every call uses a new position (check `stateful_remaining`). A call is
refused (`Already sent`) without signing while a transaction that spends the
plan's coins is in the wallet or the mempool. `listpstbplans` shows each
plan's `status`, with the same meaning as the dialog: open (waiting for
funding), funded (the release is not valid yet), ready (the release is valid
in the next block), pending, released, cancelled or refunded. A refunded plan
also shows `refund` and `refund_amount`, and it stays refunded even if a new
plan later spends its freed legacy coins. The sweep
and refund outputs are ordinary wallet P2MR coins, spendable with
`sendp2mr`. Errors you may see: `not protected yet` (before H_C),
`commitment` (the outpoint is not this plan's commitment) and `Unknown PSTB
plan`. A mnemonic seed recovers the migration keys and their coins but
not the plan record: back up wallet.dat after `pstbprepare`.

Test and cross-check with DogeGo (`dip-pstb`):

```sh
python3 -B contrib/dip/wallet/pstb_wallet.py ./src/dogecoind
CORE_SIGNED_OUT=/tmp/pstb.json python3 -B contrib/dip/wallet/pstb_wallet.py ./src/dogecoind
cp contrib/dip/wallet/pstb_xverify_test.go ../dogego-pstb/core/consensus/pstb/zz_core_xverify_test.go
(cd ../dogego-pstb/core && CORE_SIGNED=/tmp/pstb.json go test -vet=off -run TestCoreWalletSignedReleasesAndRefunds ./consensus/pstb/)
rm ../dogego-pstb/core/consensus/pstb/zz_core_xverify_test.go
```

## 14. Legacy key migration safety

A sweep shows the public key of every legacy key it spends. Both address
forms of a key (compressed and uncompressed) share that key. Any other coin of
the key that is not in a migration with an older commitment is then exposed.
The wallet checks this before the legacy keys or the migration key sign. These
are wallet rules only: nodes still accept every consensus-valid sweep, and the
rules cannot stop another wallet that holds the same keys.

```sh
dogecoin-cli -regtest getlegacymigrationinfo              # all legacy keys of the wallet
dogecoin-cli -regtest inspectpstbcoverage '["<address or txid:vout>"]'
dogecoin-cli -regtest preparepstbgroup '["<address>"]' '{"fee_rate":0.01}'
dogecoin-cli -regtest listpstbgroups
dogecoin-cli -regtest getpstbgroup <group_id>
dogecoin-cli -regtest releasepstbgroup <group_id> '{"dry_run":true}'
dogecoin-cli -regtest releasepstbgroup <group_id>
dogecoin-cli -regtest cancelpstbgroup <group_id>
```

- Coverage is `complete`, `incomplete` or `unknown`. It is `unknown` while
  the node is not synced, after an import without a rescan from the start
  (`importprivkey`, `importaddress`, `importpubkey`, `importmulti`; a restart
  with `-rescan` clears it), with pruned history, or for a watch-only address
  without a public key. An `importmulti` rescan counts only if it starts at
  the beginning of the chain.
- Exposure is `known_exposed` (a spend in this wallet's history shows the
  key), `unknown`, or `no_known_exposure`: no known exposure in the history
  this wallet has.
- `pstbprepare` adds every other eligible coin of the same keys to the plan by
  default (result `coverage.added_inputs`). It refuses a plan that would leave
  a coin uncovered: locked with `lockunspent`, watch-only, unconfirmed. Use
  `{"allow_incomplete":true}` to keep only the given coins.
- `pstbrelease` refuses before signing if a coin of the plan's keys is in no
  active plan, or only in plans without a usable confirmed commitment, or if
  coverage is unknown. `{"allow_incomplete":true}` signs anyway and the result
  says so. `{"allow_high_fee":true}` allows a fee above `-maxtxfee`
  (`pstbrefund` takes the same option as a fourth argument).
- A group splits many coins into sweeps that fit the standard weight, the
  verification budget and the sigops limit, in (height, txid, vout) order.
  Every batch needs its own commitment. `releasepstbgroup` releases only when
  every batch is ready and stores each signed sweep before it sends any; after
  a crash the stored sweeps are sent again as they are.
- Coins of a plan or group are under a migration lock (separate from
  `lockunspent`, kept across restarts). Other coins of a protected key are
  listed but not spendable by the normal send functions.
- The GUI (File > Migrate legacy coins) shows the keys, coins, coverage,
  exposure, groups, batches, blocks left and the estimated fee. It shows the
  warning "This migration does not cover all known coins controlled by the same
  legacy key. Releasing it may expose the remaining coins." An incomplete
  release needs an explicit "Release anyway". "Release group" stays disabled
  until the whole group is ready.
- There is no external signer in this wallet: a watch-only coin is reported as
  uncovered (`watch_only`).
