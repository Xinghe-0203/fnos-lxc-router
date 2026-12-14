#!/usr/bin/env bash
# Build only from an explicit allowlist. Never copy the workspace, downloaded
# artifacts, provisioning tools or runtime secrets into the FPK staging tree.
set -euo pipefail
export LC_ALL=C
root=$(cd "$(dirname "$0")" && pwd -P)
[[ $# -ge 1 && $# -le 2 && -f $1 && ${2:-} =~ ^(--check-(offline|socket))?$ ]] || { echo "usage: $0 /path/to/linux-amd64/router-manager [--check-offline|--check-socket]" >&2; exit 2; }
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
python3 "$root/verify.py" "$stage" "$manager"
if [[ $# == 2 ]]; then
    bash "$root/smoke.sh" "$stage" "--${2#--check-}"
    exit 0
fi
mkdir -p "$root/dist"
if [[ -n ${FNOS_VALIDATOR:-} ]]; then python3 "$FNOS_VALIDATOR" "$stage"; fi
"$fnpack" build --nosign
python3 "$root/verify.py" fnos-router.fpk "$manager"
version=$(awk '$1=="version"{print $3}' manifest)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'unsafe version' >&2; exit 1; }
name="fnos-router-$version-x86-preview-unsigned.fpk"
mv fnos-router.fpk "$root/dist/$name"
cd "$root/dist"
sha256sum "$name" | tee "$name.sha256"
