#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "${1:?DogeGo core directory}"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/overlay.json"; rmdir "$tmp"' EXIT
python3 - "$here" > "$tmp/overlay.json" <<'PY'
import sys,pathlib,json
overlay = {}
for source in pathlib.Path(sys.argv[1]).glob('*_test.go'):
    target = pathlib.Path('regtest', 'dogecoin_core_' + source.name).resolve()
    if target.exists():
        sys.exit('refusing to replace ' + str(target))
    overlay[str(target)] = str(source)
print(json.dumps(dict(Replace=overlay)))
PY
go test -overlay="$tmp/overlay.json" -vet=off -c -tags regtest -o "$2" ./regtest
