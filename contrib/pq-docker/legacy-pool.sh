#!/usr/bin/env bash
# Optional. Run inside an offline Linux x86-64 doge-pq-test container after both builds.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fixtures="$(cd "${1:?expected path to the offline fixtures}" && pwd)"
: "${DOGECOIND_LEGACY:?set the path to unmodified Dogecoin v1.14.9}"
: "${DOGECOIND:?set the path to the legacy experiment}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$fixtures"
sha256sum -c - <<'SHA'
857fc41091f2bae65c3bf0fd4d388fca915fc93a03f16dd2578ac3cc92898390  litecoin.tar.gz
8929f11913847c1e2f37995f01ae863fee1a9a691b06b73dfe3b8b7624bc6bf8  adapter.py
SHA
tar -xzf litecoin.tar.gz -C "$tmp" --strip-components=2 \
    litecoin-0.21.4/bin/litecoind litecoin-0.21.4/bin/litecoin-cli
python3 -m pip install --no-index --no-deps --require-hashes --find-links="$fixtures/wheels" \
    --target="$tmp/packages" -r "$here/legacy-pool-requirements.txt"
export PYTHONPATH="$tmp/packages"
export LITECOIND="$tmp/litecoind" P2POOL_ADAPTER="$fixtures/adapter.py"
cd "$here/../../qa/rpc-tests"
P2MR_LEGACY_SIGNALING=0 P2MR_STATEFUL=0 P2MR_NAMECOIN=0 \
    python3 -Bu p2mr-wallet-aux.py --srcdir="$(dirname "$DOGECOIND")" --portseed=101
P2MR_LEGACY_SIGNALING=1 P2MR_STATEFUL=1 P2MR_NAMECOIN=1 \
    python3 -Bu p2mr-wallet-aux.py --srcdir="$(dirname "$DOGECOIND")" --portseed=103
