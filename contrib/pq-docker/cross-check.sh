#!/usr/bin/env bash
# Run inside the test image against the configured, built source tree.
set -euo pipefail
cd "$(dirname "$0")/../../src"
export PQ_TMP="$(mktemp -d)"
trap 'rm -rf "$PQ_TMP"' EXIT
# Simulate a local descriptor allocation failure before any chain is opened.
cat > "$PQ_TMP/unavailable.cpp" <<'CPP'
#include <oqs/oqs.h>
extern "C" OQS_SIG* __wrap_OQS_SIG_new(const char*) { return nullptr; }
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
export DOGECOIND_ALT="$PQ_TMP/alternate"
export DOGECOIND="$PWD/dogecoind"
cd ../qa/rpc-tests
python3 -B -u p2mr-budget.py --srcdir="$PWD/../../src"
P2MR_LEGACY_BUDGET=1 python3 -B -u p2mr-budget.py --srcdir="$PWD/../../src"
if [[ -n "${DOGECOIND_LEGACY:-}" ]]; then
    python3 -B -u p2mr-pq.py --srcdir="$PWD/../../src"
fi
