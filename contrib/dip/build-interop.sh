#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "${1:?DogeGo core directory}"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/overlay.json"; rmdir "$tmp"' EXIT
python3 - "$here" > "$tmp/overlay.json" <<'PY'
import sys,pathlib,json
print(json.dumps(dict(Replace={str(pathlib.Path('regtest',p.name).resolve()):str(p) for p in pathlib.Path(sys.argv[1]).glob('*_test.go')})))
PY
go test -overlay="$tmp/overlay.json" -vet=off -c -tags regtest -o "$2" ./regtest
