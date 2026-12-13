#!/usr/bin/env bash
# No fnpack, publishing, firmware downloads, NAT/OVS changes, or VM starts.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $# == 0 || ( $# == 1 && $1 == --offline ) ]] || exit 2
export GOTOOLCHAIN=local GOPROXY=off
python3 -OB tools/check-docs.py
python3 -OB tests/test_docs.py
python3 -OB tests/test_fpk.py
python3 -OB tests/test_openwrt_metadata.py
for script in packaging/fpk/{*.sh,src/cmd/*}; do bash -n "$script"; done
for script in internal/panel/static/*.js; do node --check "$script"; done
go vet ./...
go test -count=1 -race -timeout 4m ./...
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags '-s -w' \
    -o "$temp/router-manager" ./cmd/router-manager
mode=${1:---socket}
if [[ $mode == --socket ]]; then
    python3 tools/check-preview.py "$temp/router-manager"
    python3 -OB tools/check-cache-stop.py "$temp/router-manager"
else
    echo 'SKIP: no manager loopback smoke requested'
fi
bash packaging/fpk/build.sh "$temp/router-manager" "--check-${mode#--}"
