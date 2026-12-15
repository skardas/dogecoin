#!/usr/bin/env bash
# Inside the network-isolated image, with both binary paths set by run.sh.
set -euo pipefail
: "${DOGECOIND:?missing candidate}" "${DOGECOIND_LEGACY:?missing baseline}"
export PYTHONUNBUFFERED=1
cd /src/qa/rpc-tests
python3 p2mr-recovery.py
python3 p2mr-journal.py
python3 p2mr-payments.py --srcdir=/src/src
P2MR_SETTLEMENT=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
P2MR_WALLET_PRESETS=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
P2MR_WALLET_UPGRADE=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
P2MR_ENCRYPTED_BACKUP=1 P2MR_WALLET_UPGRADE=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
python3 p2mr-vectors.py
python3 shrincs-differential.py --sanitize
python3 p2mr-legacy.py --srcdir=/src/src
P2MR_LEGACY_SIGNALING=1 python3 p2mr-legacy.py --srcdir=/src/src
P2MR_LEGACY_SIGNALING=sustained python3 p2mr-legacy.py --srcdir=/src/src
python3 p2mr-wallet-aux.py --srcdir=/src/src
P2MR_LEGACY_SIGNALING=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
P2MR_STATEFUL=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
P2MR_STATEFUL=1 P2MR_LEGACY_SIGNALING=1 python3 p2mr-wallet-aux.py --srcdir=/src/src
P2MR_LEGACY_BUDGET=1 python3 p2mr-budget.py --srcdir=/src/src
python3 p2mr-boundaries.py --srcdir=/src/src
python3 p2mr-isolation.py --srcdir=/src/src
python3 p2mr-vote-storage.py --srcdir=/src/src
python3 p2mr-matrix.py --srcdir=/src/src
python3 p2mr-upgrade.py --srcdir=/src/src
python3 p2mr-transport.py --srcdir=/src/src
bash /src/contrib/pq-docker/cross-check.sh
python3 p2mr-late-join.py --srcdir=/src/src
