#!/usr/bin/env bash
# Run inside the test image against the configured, built source tree.
set -euo pipefail
cd "$(dirname "$0")/../../src"
export PQ_TMP="$(mktemp -d)"
trap 'rm -rf "$PQ_TMP"' EXIT
# Simulate a local descriptor allocation failure before any chain is opened.
cat > "$PQ_TMP/unavailable.cpp" <<'CPP'
#include <oqs/oqs.h>
#include <cstdlib>
#include <cstring>
extern "C" OQS_SIG* __real_OQS_SIG_new(const char*);
extern "C" OQS_SIG* __wrap_OQS_SIG_new(const char* name)
{
    if (std::getenv("PQ_ONLY_FALCON") && std::strcmp(name, OQS_SIG_alg_falcon_padded_1024) == 0)
        return __real_OQS_SIG_new(name);
    return nullptr;
}
CPP
# Override only the verifier objects, leaving the normal build untouched.
make -s -f Makefile -f - pq_variants <<'MAKE'
PQ_CXX = $(CXX) $(DEFS) $(DEFAULT_INCLUDES) $(libdogecoin_server_a_CPPFLAGS) $(CPPFLAGS) $(libdogecoin_server_a_CXXFLAGS) $(CXXFLAGS) -O0
PQ_LINK = $(LIBTOOL) --quiet --tag=CXX --mode=link $(CXX) $(dogecoind_CXXFLAGS) $(dogecoind_LDFLAGS) $(LDFLAGS)
pq_variants:
	$(PQ_CXX) -c $(PQ_TMP)/unavailable.cpp -o $(PQ_TMP)/unavailable.o
	$(PQ_LINK) -Wl,--wrap=OQS_SIG_new -o $(PQ_TMP)/unavailable $(dogecoind_OBJECTS) $(PQ_TMP)/unavailable.o $(dogecoind_LDADD) $(LIBS)
	$(PQ_CXX) -UENABLE_LIBOQS -c script/pqverify.cpp -o $(PQ_TMP)/missing.o
	$(PQ_LINK) -o $(PQ_TMP)/missing $(dogecoind_OBJECTS) $(PQ_TMP)/missing.o $(dogecoind_LDADD)
	$(PQ_CXX) -c script/pqverify.cpp -o $(PQ_TMP)/verify.o
	$(PQ_CXX) -c script/shrincs.cpp -o $(PQ_TMP)/shrincs.o
	$(PQ_LINK) -o $(PQ_TMP)/alternate $(dogecoind_OBJECTS) $(PQ_TMP)/verify.o $(PQ_TMP)/shrincs.o $(dogecoind_LDADD) $(LIBS)
MAKE
for variant in missing unavailable; do
    if timeout 15 "$PQ_TMP/$variant" -regtest -datadir="$PQ_TMP" -segwitheight=70 -p2mrheight=80 >"$PQ_TMP/log" 2>&1; then
        exit 1
    fi
    grep 'P2MR regtest requires' "$PQ_TMP/log"
    test ! -e "$PQ_TMP/regtest/chainstate"
    if timeout 15 "$PQ_TMP/$variant" -regtest -datadir="$PQ_TMP" -legacyp2mrheight=90 >"$PQ_TMP/legacy-log" 2>&1; then
        exit 1
    fi
    grep 'P2MR regtest requires' "$PQ_TMP/legacy-log"
    test ! -e "$PQ_TMP/regtest/chainstate"
done
# The missing witness-only comparison suite must not disable legacy startup.
mkdir "$PQ_TMP/no-h"
if PQ_ONLY_FALCON=1 timeout 30 "$PQ_TMP/unavailable" -regtest -datadir="$PQ_TMP/no-h" \
        -segwitheight=70 -p2mrheight=80 -stopafterblockimport >"$PQ_TMP/no-h.log" 2>&1; then
    exit 1
fi
grep 'P2MR regtest requires' "$PQ_TMP/no-h.log"
test ! -e "$PQ_TMP/no-h/regtest/chainstate"
# Query a running daemon. -stopafterblockimport can request shutdown
# during startup, so its exit status alone cannot establish readiness.
PQ_ONLY_FALCON=1 timeout 60 "$PQ_TMP/unavailable" -regtest -datadir="$PQ_TMP/no-h" \
    -legacyp2mrheight=90 -listen=0 -rpcport=19283 >"$PQ_TMP/no-h-legacy.log" 2>&1 &
pid=$!
# This CLI reads the cookie before its first -rpcwait attempt.
for i in {1..100}; do
    if [[ -s "$PQ_TMP/no-h/regtest/.cookie" ]] || ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.1
done
cli=(./dogecoin-cli -regtest -datadir="$PQ_TMP/no-h" -rpcport=19283)
if ! timeout 30 "${cli[@]}" -rpcwait getblockchaininfo | grep -q '"legacy_p2mr": false'; then
    tail -30 "$PQ_TMP/no-h-legacy.log"
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
    exit 1
fi
"${cli[@]}" stop
wait "$pid"
test -d "$PQ_TMP/no-h/regtest/chainstate"
echo "Without H, witness startup failed and legacy startup succeeded"
export DOGECOIND_ALT="$PQ_TMP/alternate"
export DOGECOIND="$PWD/dogecoind"
cd ../qa/rpc-tests
python3 -B -u p2mr-budget.py --srcdir="$PWD/../../src"
P2MR_LEGACY_BUDGET=1 python3 -B -u p2mr-budget.py --srcdir="$PWD/../../src"
if [[ -n "${DOGECOIND_LEGACY:-}" ]]; then
    python3 -B -u p2mr-pq.py --srcdir="$PWD/../../src"
fi
