# Dogecoin Core and DogeGo interoperability on regtest

This Linux experiment implements [P2MR](https://github.com/skardas/dips/blob/7ea26be/DIP-P2MR.md)
and PSTB v3 (`DIP-PSTBv3.md`, a draft based on
[PSTB v2](https://github.com/skardas/dips/blob/7ea26be/DIP-PSTB.md)). In v3
the legacy keys sign before the commitment with ALL|ANYONECANPAY (0x81).
The sweep has exactly one output: it pays all the coins to the plan's new
migration key. The commitment holds the hash of the signed template, so it
proves possession of the legacy keys. The owner pays on from the migration
key with an ordinary P2MR spend.
Use disposable data directories and test coins only. Public networks have no activation.

Core builds the commitment and release digests from its own UTXO view,
checks legacy scripts, enforces both height boundaries and validates blocks.
DogeGo creates the plans used by the interoperability tests. The Core wallet
can also sign plans, releases and refunds (see [wallet signing](#wallet-signing)).
Core has no package submission RPC. For CPFP, DogeGo accepts the
package and Core verifies both transactions in the resulting block.
The harness exchanges full witness blocks with compact block negotiation disabled.

## Build and test

Core verifies signatures without Go or DogeGo. The optional regtest build uses
OpenSSL (tested with 1.1.1) for P-521, the C++ SHRINCS verifier in
`src/script/shrincs.cpp` and liboqs 0.12.0 with Falcon-padded-1024 enabled.
Expose liboqs via pkg-config and the runtime library path, or build it with
`make -C depends DIP=1` (static, Falcon-padded-1024 only; needs cmake). A scheduled node
checks the library version and runs known-answer tests before opening the
chain. A default build cannot enable the experimental schedule.

Use a clean build tree when switching profiles. Run `make clean` before
reconfiguring a tree built with different compiler flags. From the Core
root, with the normal build dependencies installed, run

```sh
./autogen.sh
./configure --enable-dip-regtest --without-gui --disable-wallet --without-miniupnpc --disable-bench
make -j4
src/test/test_dogecoin
```

Only the interoperability suite needs Python 3, Go (tested with 1.26.3)
and [DogeGo dip-pstb at e3354bf](https://github.com/skardas/dogego/commit/e3354bf342bbd2276c9045f856124f925512f856)
in the adjacent dogego directory. DogeGo creates and signs test transactions.

```sh
contrib/dip/test.sh ../dogego/core
```

Payment RPCs wait for a confirmed P2MR activation block. Relay and mining
check the candidate block height. Early v2 outputs remain possible in
manually constructed blocks and have no P2MR protection before activation.

Run in an isolated network with loopback enabled. The runner uses disposable
RPC credentials and adds tests via a Go overlay without editing DogeGo.
It runs the Core unit suite, the relevant Go package tests and all regtests.
Pass `'^TestCore'` as a second argument to restrict the regtest portion to
cross-node cases. Set `CORE_P2MR_BIN` to an absolute path to a separately
built `p2mr` daemon to use that binary for first-DIP peers. By default the
runner uses the same binary with PSTB disabled on those peers.

## Regtest schedules

Start a fresh chain when moving from the earlier profile. From the first
P2MR block, both implementations enforce BIP68 and BIP147 NULLDUMMY,
including on transactions without witnesses. Both PSTB phases inherit
these rules. Every sweep also requires strict DER with hash type 0x02
even if the ordinary BIP66 height has not been reached.

Use identical flags on Core and DogeGo. Start Core with `-regtest` and
DogeGo with `-network=regtest`.

- For P2MR alone use `-p2mrheight=120`.
- For migration use `-p2mrheight=117 -pstbcommitheight=118 -pstbheight=130`.

Core saves the heights in `regtest/dip-heights` before opening the block
index. An omitted or changed height fails startup. Use a new directory
for each schedule. Never postpone mandatory enforcement after signing.
Inspect `getblockchaininfo.softforks` for current enforcement on Core.
Mempool and mining decisions use the next height.

In the migration example, protected funding starts at 118. Ordinary legacy
payments continue through 129. From 130 every exact P2PKH spend requires
a sweep. New exact P2PKH outputs, including change and mining payouts, are
forbidden. Switch mining to a supported address before that block.
A commitment confirmed at 119 can fund a sweep at 130. A commitment at
131 must wait until 141. Coinbase maturity also applies. A refund is
signed by the plan's migration key and requires a 300-block delay from confirmation.

## Coverage

- Identical AuxPoW candidates submitted to disconnected nodes at the
  P2MR and PSTB boundaries. The tests check both tips, relative locks,
  empty and nonempty multisig dummy items, DER framing and hash type.
- All four P2MR policies, relay in both directions, AuxPoW from both nodes,
  invalid signatures, missing witness commitments and shared budget boundaries.
- Protected and premature funding on competing chains, legacy signature
  locks, activation, mempool removal, first-block migration, disconnect,
  reconsideration, compatible P2MR-only peers and restart.
- Mature and early sweeps, 695 and 696 legacy inputs, a fee-paying child,
  independent refunds during and after preparation, and conflicting spends.

For the upstream AuxPoW RPC tests, use a separate wallet-enabled Core build
with Berkeley DB and the Python dependencies in [qa/README.md](../../qa/README.md).
Run each of `auxpow.py`, `createauxblock.py` and `getauxblock.py` from
`qa/rpc-tests` with `--srcdir` pointing to that build's `src` directory.
These upstream tests use ordinary regtest settings.

## Wallet signing

See [wallet/README.md](wallet/README.md) for every wallet scenario, including
mnemonic seeds (`setp2mrseed`).

A DIP build with the wallet enabled (drop `--disable-wallet`; BDB 5.x needs
`--with-incompatible-bdb`) signs P2MR inputs in C++ without DogeGo.
`getnewp2mraddress "A"|"B"|"C"|"D"` creates an address once the activation
block is confirmed. The wallet tracks payments to its P2MR keys: they count
in the balance and history and `listp2mrunspent` lists them
(`listp2mrunspent 1 true` scans the UTXO set instead, for coins received
before a restore). `sendtoaddress` and `fundrawtransaction` never select
P2MR coins. `sendp2mr {"address":amount,...}` pays from P2MR coins only,
sends change to a new policy B key and sizes the fee for the stateless
witness. `signrawtransaction` signs P2MR inputs together with legacy inputs
and needs every previous output. Each signature is checked with the node's
verifier before it is returned. The GUI lists the keys and creates
addresses under File > Post-quantum addresses.

Post-quantum secrets are derived from ordinary wallet keys (one per clause),
so `encryptwallet`, `walletlock` and wallet.dat backups cover them. Only
public keys and the stateful SHRINCS position are stored separately.
Signing is stateless by default. `{"stateful":true}` allows nine stateful
SHRINCS signatures per key; the position is flushed to wallet.dat and
reserved in `<datadir>/shrincs-reservations` before each use, so restoring an
older wallet.dat into the same data directory skips used positions. Restoring
a backup on another machine can still reuse a position: keep stateful keys
out of backups you might restore there, or leave stateful signing off.
`-salvagewallet` keeps the DIP records.
Falcon keys depend on the liboqs 0.12.0 key generation and are checked
against the stored public key on every use.

```sh
python3 -B contrib/dip/wallet/p2mr_wallet.py ./src/dogecoind
```

### PSTB wallet

`pstbprepare ["txid:vout",...] commitment` makes a plan: it creates a
migration key, signs each legacy input now (ALL|ANYONECANPAY, locktime
H_S−1, sequence 0xfffffffe) to one output at that key's address, and returns
the commitment address. Fund it with `commitment` DOGE (any positive value
is valid; it is the sweep's fee), best from P2MR coins.
`pstbrelease "plan" "txid:vout"` adds the commitment input and the migration
key signs the sweep. `pstbrefund "plan" "txid:vout" fee`
signs the refund with the migration key; it pays to that key's own address.
Neither broadcasts; `ready` reports whether this node accepts the result in
the next block. Every call signs again, so with a stateful key each call
uses a new position. The refund and sweep outputs are wallet P2MR coins.

```sh
python3 -B contrib/dip/wallet/pstb_wallet.py ./src/dogecoind
```
