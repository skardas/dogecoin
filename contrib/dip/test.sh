#!/bin/sh
# Run from a configured DIP build, with both checkouts available.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
go_root=$(cd "${1:?DogeGo core directory required}" && pwd)
tmp=$(mktemp -d)
trap 'rm -f "$tmp/dogego" "$tmp/interop"; rmdir "$tmp"' EXIT

cd "$root"
export CORE_LAUNCHER="$root/contrib/dip/core-node.sh" CORE_BIN="$root/src/dogecoind"
export DOGEGO_REGTEST_BIN="$tmp/dogego"
src/test/test_dogecoin
(cd "$go_root" && go build -o "$DOGEGO_REGTEST_BIN" ./cmd/dogego &&
 go test -count=1 -timeout 10m ./consensus/... ./wallet/p2mrkeys ./wallet/pstbrecords ./mempool ./rpc ./node)
contrib/dip/build-interop.sh "$go_root" "$tmp/interop"
"$tmp/interop" -test.v -test.timeout 20m -test.run "${2:-.}"
