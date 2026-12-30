# P2MR regtest experiment

Use fresh disposable data directories. This is a Linux development build for
DIP-P2MR (skardas/dips 7ea26be). Mainnet and testnet activation is unavailable.
The regtest switch is -p2mrheight=120 (example). Changing the height requires
a fresh chain. Core computes the transaction digests and validates UTXOs.
DogeGo supplies the signature primitives through a c-archive and signs the
test transactions. This is not independent verification of those libraries.
The Core wallet does not generate or manage PQ keys. The harness uses
full witness blocks. Compact block negotiation is suppressed for this profile.

With the standard Core build dependencies, Python 3 and Go as required by
skardas/dogego at a531af71b6d935e1b54634c5415bb13d6b313b09, run from the Core root

```sh
go_root=$(cd ../dogego/core && pwd)
contrib/dip/build-verifier.sh "$go_root"
./autogen.sh
./configure --without-gui --disable-wallet --without-miniupnpc --disable-bench CXXFLAGS="-O0 -g0 -DENABLE_DIP_REGTEST"
make -j4 LIBS="$PWD/src/libdip.a -ldl -lpthread"
contrib/dip/test.sh "$go_root"
```

Run in an isolated network with loopback enabled. The overlay adds tests
without modifying the Go checkout. The launcher uses disposable RPC credentials.
Use a clean Linux checkout of the pinned Go branch (`dip-p2mr`) so its
regtest helpers match this overlay. To run just the cross-node tests, select
`^TestCore` in the last command of the runner.

Core records the schedule in `regtest/dip-heights` on first startup and
reports current enforcement in `getblockchaininfo.softforks`. An omitted or
changed height fails startup. The interoperability tests exercise all four
policies, both relay directions, AuxPoW on both nodes, invalid signature and
witness commitment rejection, transaction and block budget boundaries,
disconnect/reconsider, chain verification and restart.

Use a fresh chain for this revision. At H_P the regtest profile enforces
BIP68 relative locks and BIP147 NULLDUMMY. The activation test disconnects
the nodes and submits each identical AuxPoW candidate to both validators.
