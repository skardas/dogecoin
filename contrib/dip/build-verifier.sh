#!/bin/sh
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "${1:?pass the DogeGo core directory}"
CGO_ENABLED=1 go build -buildmode=c-archive -o "$root/src/libdip.a" "$root/contrib/dip/verify.go"
