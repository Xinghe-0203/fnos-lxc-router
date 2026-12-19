#!/usr/bin/env bash
# No fnpack, publishing, firmware downloads, NAT/OVS changes, or VM starts.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $# == 0 || ( $# == 1 && $1 == --offline ) ]] || exit 2
export GOTOOLCHAIN=local GOPROXY=off
python3 -OB tools/check-docs.py
python3 -OB tests/test_docs.py
python3 -OB tests/test_fpk.py
python3 -IB tests/test_operator_kit.py
python3 -OB tests/test_openwrt_metadata.py
python3 -OB tests/test_vm_closeout.py
python3 -IB tests/test_legacy_copy.py
python3 -IB tests/test_helper_pair.py
python3 -IB packaging/fpk/test_fresh_pair.py
python3 -IB packaging/fpk/test_manual_profile.py
python3 -IB tests/test_return_inventory.py
python3 -IB tests/test_return_witness.py
# Cross-package native preparation runs only with both locally pinned fixtures.
python3 -IB tests/test_istore_native.py
for script in packaging/fpk/{*.sh,src/cmd/*}; do bash -n "$script"; done
for script in internal/panel/static/*.js; do node --check "$script"; done
node --test tests/ruby_cache_ui.js tests/openclash_inventory_ui.js tests/local_review.test.js tests/dashboard_expiry.test.js
go vet ./...
go test -count=1 -race -timeout 12m ./...
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
build_manager() {
    GOENV=off GOWORK=off GOFLAGS= CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 \
        go build -trimpath -buildvcs=false -ldflags "$2" -o "$1" ./cmd/router-manager
}
build_manager "$temp/router-manager" '-s -w'
# A valid Linux/amd64 executable with the exact UI but a different build ID
# must not reach packaging or be accepted merely because the UI is current.
build_manager "$temp/other-manager" '-s -w -buildid=different-build-fixture'
if bash packaging/fpk/build.sh "$temp/other-manager" --check-offline >"$temp/check.log" 2>&1; then
    echo 'unexpected acceptance of a different manager build' >&2
    exit 1
fi
grep -Fq 'manager differs from source rebuild' "$temp/check.log" || {
    cat "$temp/check.log" >&2
    exit 1
}
# No fnpack, credentials or optional hooks should be needed on a build worker.
mkdir -m700 "$temp/handoff" "$temp/unpacked"
TMPDIR="$temp/handoff" FNPACK=/missing-fnpack FNOS_VALIDATOR=/missing-validator \
    bash packaging/fpk/build.sh "$temp/router-manager" --prepare-signer >"$temp/handoff.log" ||
    { cat "$temp/handoff.log" >&2; exit 1; }
inputs=("$temp/handoff"/fnos-router-signer-input.*.tar)
[[ ${#inputs[@]} == 1 && -f ${inputs[0]} && $(stat -c %a "${inputs[0]}") == 600 ]]
grep -Fxq "$(sha256sum -- "${inputs[0]}")" "$temp/handoff.log"
env -u TAR_OPTIONS tar --no-same-owner --same-permissions -xf "${inputs[0]}" -C "$temp/unpacked"
python3 -OB packaging/fpk/verify.py "$temp/unpacked" "$temp/router-manager"
python3 -OB tests/test_fpk_return.py
FNPACK=/missing-fnpack FNOS_VALIDATOR=/missing-validator \
    bash packaging/fpk/build-manual.sh "$temp/router-manager" --check-offline
mode=${1:---socket}
if [[ $mode == --socket ]]; then
    python3 tools/check-preview.py "$temp/router-manager"
    python3 -OB tools/check-cache-stop.py "$temp/router-manager"
else
    echo 'SKIP: no manager loopback smoke requested'
fi
bash packaging/fpk/build.sh "$temp/router-manager" "--check-${mode#--}"
