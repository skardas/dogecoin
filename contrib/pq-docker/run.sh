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
  -e P2MR_REPORT=/src/p2mr-report.json doge-pq-test bash -c "cd /src/qa/rpc-tests && python3 p2mr-recovery.py && python3 p2mr-journal.py && P2MR_WALLET_PRESETS=1 python3 p2mr-wallet-aux.py --srcdir=/src/src && P2MR_WALLET_UPGRADE=1 python3 p2mr-wallet-aux.py --srcdir=/src/src && P2MR_ENCRYPTED_BACKUP=1 P2MR_WALLET_UPGRADE=1 python3 p2mr-wallet-aux.py --srcdir=/src/src && python3 p2mr-vectors.py && python3 shrincs-differential.py --sanitize && python3 p2mr-legacy.py --srcdir=/src/src && P2MR_LEGACY_SIGNALING=1 python3 p2mr-legacy.py --srcdir=/src/src && P2MR_LEGACY_SIGNALING=sustained python3 p2mr-legacy.py --srcdir=/src/src && python3 p2mr-wallet-aux.py --srcdir=/src/src && P2MR_LEGACY_SIGNALING=1 python3 p2mr-wallet-aux.py --srcdir=/src/src && P2MR_STATEFUL=1 python3 p2mr-wallet-aux.py --srcdir=/src/src && P2MR_STATEFUL=1 P2MR_LEGACY_SIGNALING=1 python3 p2mr-wallet-aux.py --srcdir=/src/src && P2MR_LEGACY_BUDGET=1 python3 p2mr-budget.py --srcdir=/src/src && python3 p2mr-boundaries.py --srcdir=/src/src && python3 p2mr-isolation.py --srcdir=/src/src && python3 p2mr-vote-storage.py --srcdir=/src/src && python3 p2mr-matrix.py --srcdir=/src/src && python3 p2mr-upgrade.py --srcdir=/src/src && python3 p2mr-transport.py --srcdir=/src/src && bash /src/contrib/pq-docker/cross-check.sh && python3 p2mr-late-join.py --srcdir=/src/src"
