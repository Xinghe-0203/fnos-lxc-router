#!/usr/bin/env bash
# Build only from an explicit allowlist. Never copy the workspace, downloaded
# artifacts, provisioning tools or runtime secrets into the FPK staging tree.
set -euo pipefail
export LC_ALL=C
root=$(cd "$(dirname "$0")" && pwd -P)
[[ ( $# == 1 || ( $# == 2 && $2 =~ ^(--check-(offline|socket)|--prepare-signer)$ ) ) && -f $1 ]] ||
    { echo "usage: $0 /path/to/linux-amd64/router-manager [--check-offline|--check-socket|--prepare-signer]" >&2; exit 2; }
if [[ ${2:-} == --prepare-signer ]]; then
    [[ $EUID != 0 ]] || { echo 'prepare signer input as a non-root user' >&2; exit 1; }
    export TMPDIR
    TMPDIR=$(realpath -e "${TMPDIR:-/tmp}")
fi
manager=$(realpath "$1")
header=$(readelf -h "$manager")
[[ $header == *'ELF64'* && $header == *'X86-64'* ]] ||
    { echo 'expected a Linux x86_64 binary' >&2; exit 1; }
if [[ $(readelf -d "$manager") == *'(NEEDED)'* ]]; then
    echo 'build router-manager with CGO_ENABLED=0' >&2
    exit 1
fi
mkdir -p "$root/.work"
if [[ $# == 1 ]]; then
    tool=${FNPACK:-"$root/.work/fnpack"}
    if [[ ! -x $tool && -z ${FNPACK:-} ]]; then tool=fnpack; fi
    fnpack=$(command -v "$tool") || { echo 'set FNPACK to the official fnpack binary' >&2; exit 1; }
    fnpack=$(realpath "$fnpack")
    [[ $(sha256sum "$fnpack" | cut -d' ' -f1) == f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269 ]] ||
        { echo 'expected official fnpack 1.3.4 Linux amd64, see packaging/fpk/README.md' >&2; exit 1; }
fi
stage=$(mktemp -d "$root/.work/stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
cd "$stage"
mkdir -p app/{server,ui/images} config cmd wizard
# Comparing the packaged executable only to the caller's input cannot detect
# a stale backend whose embedded panel is unchanged. Stage an offline rebuild
# of THIS checkout, and require the caller's tested artifact to match it.
(
    cd "$root/../.."
    GOENV=off GOWORK=off GOFLAGS= GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
        CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 \
        go build -trimpath -buildvcs=false -ldflags '-s -w' \
        -o "$stage/app/server/router-manager" ./cmd/router-manager
)
cmp -s -- "$manager" app/server/router-manager || {
    echo 'manager differs from source rebuild; rebuild with the documented Go toolchain and flags' >&2
    exit 1
}
chmod 755 app/server/router-manager
# Only the manager is installed as an executable. Keep the independent
# operator tools in one data file; pin its digest across fnpack and smoke.
kit_sha=$(python3 -IB "$root/operator_kit.py" app/server/router-manager app/server/operator-kit.tar)
[[ $kit_sha =~ ^[a-f0-9]{64}$ ]] || exit 1
for item in manifest config/{privilege,resource} app/ui/config wizard/{install,upgrade,uninstall}; do
    install -m644 "$root/src/$item" "$item"
done
for item in cmd/{main,install_callback,upgrade_init,uninstall_init}; do
    install -m755 "$root/src/$item" "$item"
done
for item in cmd/{install_init,config_init,config_callback,upgrade_callback,uninstall_callback}; do
    printf '#!/bin/bash\nexit 0\n' > "$item"
    chmod 755 "$item"
done
for item in cmd/*; do bash -n "$item"; done
install -m644 "$root/assets/ICON.png" ICON.PNG
install -m644 "$root/assets/ICON_256.png" ICON_256.PNG
cp ICON.PNG app/ui/images/icon_64.png
cp ICON_256.PNG app/ui/images/icon_256.png
# Archive members have canonical modes even with a restrictive caller umask.
# The private top-level staging directory remains 0700.
chmod 755 app app/server app/ui app/ui/images config cmd wizard
chmod 644 app/ui/images/icon_64.png app/ui/images/icon_256.png
python3 -IB "$root/verify.py" "$stage" "$manager" "$kit_sha"
if [[ ${2:-} == --prepare-signer ]]; then
    # Deliver the application tree only. Never ask for keys, run fnpack,
    # invoke an external validator or publish an installer from this path.
    bash "$root/smoke.sh" "$stage" --offline
    python3 -IB "$root/verify.py" "$stage" "$manager" "$kit_sha"
    input=$(mktemp --tmpdir="$TMPDIR" 'fnos-router-signer-input.XXXXXXXX.tar')
    trap 'rm -rf -- "$stage"; rm -f -- "$input"' EXIT
    env -u TAR_OPTIONS tar --format=ustar --sort=name --mtime=@0 --numeric-owner \
        --owner=0 --group=0 -cf "$input" -- .
    echo 'Unsigned signer input only; NOT an FPK or proof of signing. Input SHA-256:'
    sha256sum -- "$input"
    trap 'rm -rf -- "$stage"' EXIT
    exit 0
fi
if [[ $# == 2 ]]; then
    bash "$root/smoke.sh" "$stage" "--${2#--check-}"
    exit 0
fi
mkdir -p "$root/dist"
if [[ -n ${FNOS_VALIDATOR:-} ]]; then python3 "$FNOS_VALIDATOR" "$stage"; fi
# fnpack also creates the nested app.tgz itself. Normalize that archive
# member without changing the caller's umask or publishing its output.
(umask 022; "$fnpack" build --nosign)
chmod 600 fnos-router.fpk
python3 -IB "$root/verify.py" fnos-router.fpk "$manager" "$kit_sha"
version=$(awk '$1=="version"{print $3}' manifest)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'unsafe version' >&2; exit 1; }
name="fnos-router-$version-x86-preview-unsigned.fpk"
mv fnos-router.fpk "$root/dist/$name"
cd "$root/dist"
sha256sum "$name" | tee "$name.sha256"
