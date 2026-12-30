# P2MR regtest experiment

Use fresh disposable data directories. This is a Linux development build for
DIP-P2MR (skardas/dips 7ea26be). Mainnet and testnet activation is unavailable.
The regtest switch is -p2mrheight=120 (example). Changing the height requires
a fresh chain. Core computes the transaction digests and validates UTXOs.
The Core wallet does not generate or manage PQ keys. The harness uses
full witness blocks. Compact block negotiation is suppressed for this profile.

## Build and test

Core verifies signatures without Go or DogeGo. The optional regtest build uses
OpenSSL (tested with 1.1.1) for P-521, the C++ SHRINCS verifier in
`src/script/shrincs.cpp` and liboqs 0.12.0 with Falcon-padded-1024 enabled.
Expose liboqs via pkg-config and the runtime library path. A scheduled node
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
and [DogeGo dip-p2mr at 418c228](https://github.com/skardas/dogego/commit/418c228817cf7ab866d9c0ec0d6948b2f3d1df58)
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
