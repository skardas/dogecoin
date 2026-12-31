# P2MR regtest experiment

Use fresh disposable data directories. This is a Linux development build for
DIP-P2MR (skardas/dips 7ea26be). Mainnet and testnet activation is unavailable.
The regtest switch is -p2mrheight=120 (example). Changing the height requires
a fresh chain. Core computes the transaction digests and validates UTXOs.
The Core wallet signs P2MR inputs natively (see [wallet signing](#wallet-signing)). The harness uses
full witness blocks. Compact block negotiation is suppressed for this profile.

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
and [DogeGo dip-p2mr at 2ca9b2d](https://github.com/skardas/dogego/commit/2ca9b2d4f739bfe50383d5e7e38b30f259821623)
in the adjacent dogego directory. DogeGo creates and signs test transactions.

```sh
contrib/dip/test.sh ../dogego/core
```

Payment RPCs wait for a confirmed P2MR activation block. Relay and mining
check the candidate block height. Early v2 outputs remain possible in
manually constructed blocks and have no P2MR protection before activation.

Run in an isolated network with loopback enabled. The overlay adds tests
without modifying the Go checkout. The launcher uses disposable RPC credentials.
Use a clean Linux checkout of the pinned Go branch (`dip-p2mr`) so its
regtest helpers match this overlay. To run just the cross-node tests, select
`'^TestCore'` as the second argument to `test.sh`.

Core records the schedule in `regtest/dip-heights` on first startup and
reports current enforcement in `getblockchaininfo.softforks`. An omitted or
changed height fails startup. The interoperability tests exercise all four
policies, both relay directions, AuxPoW on both nodes, invalid signature and
witness commitment rejection, transaction and block budget boundaries,
disconnect/reconsider, chain verification and restart.

Use a fresh chain for this revision. At H_P the regtest profile enforces
BIP68 relative locks and BIP147 NULLDUMMY. The activation test disconnects
the nodes and submits each identical AuxPoW candidate to both validators.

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
