#!/usr/bin/env bash
# PQ prototype: build images, build both trees, run unit + regtest tests.
# Usage: contrib/pq-docker/run.sh <path-to-unmodified-v1.14.9-checkout>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
BASE="$(cd "${1:?path to unmodified v1.14.9 tree}" && pwd)"
docker build -t doge-pq-build -f "$HERE/Dockerfile.build" "$HERE"
docker build -t doge-pq-oqs   -f "$HERE/Dockerfile.oqs"   "$HERE"
docker build -t doge-pq-test  -f "$HERE/Dockerfile.test"  "$HERE"
CONF='--without-gui --without-miniupnpc --with-incompatible-bdb --disable-bench'
docker run --rm -v "$BASE":/src doge-pq-oqs bash -c "cd /src && ./autogen.sh && ./configure $CONF && make -j\$(nproc)"
docker run --rm -v "$SRC":/src doge-pq-oqs bash -c "cd /src && ./autogen.sh && ./configure $CONF CPPFLAGS=-DENABLE_LIBOQS LIBS=-loqs && make -j\$(nproc) && ./src/test/test_dogecoin"
docker run --rm --network none -v "$SRC":/src -v "$BASE":/base -e DOGECOIND=/src/src/dogecoind -e DOGECOIND_LEGACY=/base/src/dogecoind \
  -e P2MR_REPORT=/src/p2mr-report.json doge-pq-test bash /src/contrib/pq-docker/check-regtest.sh
