# P2MR regtest experiment

Use fresh disposable data directories. This is a Linux development build for
DIP-P2MR (skardas/dips 9ac2023). Mainnet and testnet activation is unavailable.
The regtest switch is -p2mrheight=120 (example). Changing the height requires
a fresh chain. Core computes the transaction digests and validates UTXOs.
DogeGo supplies the signature primitives through a c-archive and signs the
test transactions. This is not independent verification of those libraries.
The Core wallet does not generate or manage PQ keys. The harness uses
full witness blocks. Compact block negotiation is suppressed for this profile.

With the standard Core build dependencies, Python 3 and Go as required by
skardas/dogego at 8dea5dda5bb2fab11edf232346871b8bb640af78, run from the Core root

```sh
go_root=$(cd ../dogego-pstb/core && pwd)
contrib/dip/build-verifier.sh "$go_root"
./autogen.sh
./configure --without-gui --disable-wallet --without-miniupnpc --disable-bench CXXFLAGS="-O0 -g0 -DENABLE_DIP_REGTEST"
make -j4 LIBS="$PWD/src/libdip.a -ldl -lpthread"
src/test/test_dogecoin
d=$(mktemp -d)
(cd "$go_root" && go build -o "$d/dogego" ./cmd/dogego)
contrib/dip/build-interop.sh "$go_root" "$d/test"
export CORE_LAUNCHER="$PWD/contrib/dip/core-node.sh" CORE_BIN="$PWD/src/dogecoind"
export DOGEGO_REGTEST_BIN="$d/dogego"
"$d/test" -test.run '^TestCore' -test.v
```

Run in an isolated network with loopback enabled. The overlay adds tests
without modifying the Go checkout. The launcher uses disposable RPC credentials.
