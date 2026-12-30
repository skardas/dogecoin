#!/bin/sh
set -eu
# Adapter for the DogeGo regtest harness, only with disposable data directories.
while [ "$#" -gt 0 ]; do
 case "$1" in
 -datadir) dir=$2; shift;;
 -rpc) rpc=${2##*:}; shift;;
 -port) port=$2; shift;;
 -p2mrheight=*) height=$1;;
 -pstbcommitheight=*) commit=$1;;
 -pstbheight=*) mandatory=$1;;
 esac
 shift
done
mkdir -p "$dir"
if [ -z "${mandatory:-}" ] && [ -n "${CORE_P2MR_BIN:-}" ]; then CORE_BIN=$CORE_P2MR_BIN; fi
exec "$CORE_BIN" -datadir="$dir" -regtest -server -rpcuser=regtest -rpcpassword=regtest \
 -rpcport="$rpc" -port="$port" -bind=127.0.0.1 -listen=1 -dnsseed=0 -discover=0 -connect=0 \
 -txindex=1 -printtoconsole -debug=net -debug=mempool -acceptnonstdtxn=0 \
 "$height" ${commit:-} ${mandatory:-}
