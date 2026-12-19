#!/usr/bin/env bash
# Opt-in private profile only. Never change the stock build implicitly and
# never sign, distribute, install or start a privileged service from here.
set -euo pipefail
umask 077
export LC_ALL=C
[[ $EUID != 0 && $# == 2 && -f $1 && $2 =~ ^--(check-offline|prepare-signer|build-unsigned)$ ]] ||
    { echo "usage (non-root): $0 TESTED_MANAGER --check-offline|--prepare-signer|--build-unsigned" >&2; exit 2; }
root=$(cd "$(dirname "$0")" && pwd -P)
manager=$(realpath -e -- "$1")
tmp=$(realpath -e -- "${TMPDIR:-/tmp}")
mkdir -p "$root/.work"
work=$(mktemp -d "$root/.work/manual.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/stock"
# Rebuild the ordinary package, run its non-root offline smoke and require
# that the caller's tested manager matches this checkout byte for byte.
TMPDIR="$work" bash "$root/build.sh" "$manager" --prepare-signer > "$work/stock.log" ||
    { cat "$work/stock.log" >&2; exit 1; }
inputs=("$work"/fnos-router-signer-input.*.tar)
[[ ${#inputs[@]} == 1 && -f ${inputs[0]} && ! -L ${inputs[0]} ]]
grep -Fxq "$(sha256sum -- "${inputs[0]}")" "$work/stock.log"
env -u TAR_OPTIONS tar --no-same-owner --same-permissions -xf "${inputs[0]}" -C "$work/stock"
version=$(awk '$1=="version"{print $3}' "$work/stock/manifest")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
build() {
    (cd "$root/../.."
    GOENV=off GOWORK=off GOFLAGS= GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
        CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 \
        go build -trimpath -buildvcs=false -ldflags "-s -w $3" -o "$work/$1" "$2")
    local elf
    elf=$(readelf -hld "$work/$1")
    [[ $elf == *'ELF64'* && $elf == *'X86-64'* && $elf != *INTERP* && $elf != *'(NEEDED)'* ]]
}
build router-root-service ./cmd/router-root-service ''
svc=$(sha256sum -- "$work/router-root-service" | cut -d' ' -f1)
mgr=$(sha256sum -- "$work/stock/app/server/router-manager" | cut -d' ' -f1)
build router-root-ctl ./packaging/fpk "-X main.managerDigest=$mgr -X main.serviceDigest=$svc -X main.version=$version"
profile() {
    python3 -IB "$root/manual_profile.py" "$1" "$work/stock" "$manager" "$work" "$2"
}
stage="$work/manual"
profile stage "$stage"
for hook in main install_{init,callback} uninstall_{init,callback} upgrade_{init,callback} config_{init,callback}; do
    bash -n "$stage/cmd/$hook"
done
# Never exercise real root hooks or accept a non-root caller.
for action in status start restart stop; do
    if env -i TRIM_APPNAME=fnos-router TRIM_RUN_UID=0 TRIM_RUN_GID=0 "$stage/cmd/main" "$action" 2>/dev/null; then
        echo 'manual hook accepted an unprivileged caller' >&2
        exit 1
    fi
done
if [[ $2 == --check-offline ]]; then
    echo 'Manual profile offline only: no fnOS, root, socket or network lifecycle tested.'
    exit 0
fi
if [[ $2 == --prepare-signer ]]; then
    input=$(mktemp --tmpdir="$tmp" 'fnos-router-manual-signer-input.XXXXXXXX.tar')
    trap 'rm -rf -- "$work"; rm -f -- "$input"' EXIT
    env -u TAR_OPTIONS tar --format=ustar --sort=name --mtime=@0 --numeric-owner \
        --owner=0 --group=0 -cf "$input" -C "$stage" .
    echo 'Manual unsigned signer input only; NOT an FPK or signing attestation:'
    sha256sum -- "$input"
    trap 'rm -rf -- "$work"' EXIT
    exit 0
fi
tool=${FNPACK:-"$root/.work/fnpack"}
if [[ ! -x $tool && -z ${FNPACK:-} ]]; then tool=fnpack; fi
fnpack=$(command -v "$tool") || { echo 'set FNPACK to the official fnpack binary' >&2; exit 1; }
fnpack=$(realpath "$fnpack")
[[ $(sha256sum "$fnpack" | cut -d' ' -f1) == f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269 ]] ||
    { echo 'expected official fnpack 1.3.4 Linux amd64' >&2; exit 1; }
(cd "$stage" && umask 022 && "$fnpack" build --nosign)
chmod 600 "$stage/fnos-router.fpk"
profile check "$stage/fnos-router.fpk"
mkdir -p "$root/dist"
name="fnos-router-$version-x86-manual-unsigned.fpk"
mv -T -- "$stage/fnos-router.fpk" "$root/dist/$name"
cd "$root/dist"
sha256sum -- "$name" | tee "$name.sha256"
