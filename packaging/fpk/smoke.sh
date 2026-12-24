#!/usr/bin/env bash
# Only use your own output from build.sh. No appcenter-cli or host-network mutation.
set -euo pipefail
umask 077
[[ $EUID != 0 && $# -ge 1 && $# -le 2 && ( -f $1 || -d $1 ) && ${2:---socket} =~ ^--(offline|socket)$ ]] ||
    { echo "usage (non-root): $0 own-build.fpk [--offline|--socket]" >&2; exit 2; }
pkg=$(realpath "$1")
temp=$(mktemp -d)
cd "$temp"
export TRIM_APPNAME=fnos-router TRIM_APPDEST="$temp/fnos-router/target" TRIM_PKGVAR="$temp/fnos-router/var"
export TRIM_TEMP_LOGFILE="$temp/message"
unset TRIM_APP_STATUS TRIM_OLD_APPVER wizard_control_key wizard_confirm_backup
unset wizard_confirm_upgrade_1_0_0 wizard_confirm_remove_1_0_0
unset wizard_confirm_upgrade_1_1_5 wizard_confirm_remove_1_1_5
mkdir -p "$TRIM_APPDEST" "$TRIM_PKGVAR"
if [[ -d $pkg ]]; then
    cp -R "$pkg/cmd" .
    cp -R "$pkg/app/." "$TRIM_APPDEST/"
else
    tar xzf "$pkg" cmd app.tgz
    tar xzf app.tgz -C "$TRIM_APPDEST"
fi
trap 'cmd/main stop >/dev/null 2>&1 || :; rm -rf -- "$temp"' EXIT
# The application center must not install any operator executable.
kit="$TRIM_APPDEST/server/operator-kit.tar"
assert_inert() {
    [[ -s $kit && ! -x $kit && ! -L $kit ]]
    [[ $(find "$TRIM_APPDEST/server" -mindepth 1 -printf '%P\n' | LC_ALL=C sort) == $'operator-kit.tar\nrouter-manager' ]]
}
assert_inert
kit_pin=$(sha256sum -- "$kit")
expect() {
    local rc=0 expected=$1
    shift
    "$@" >/dev/null 2>&1 || rc=$?
    [[ $rc == "$expected" ]] || { echo "expected $expected, got $rc: $1" >&2; exit 1; }
}
state="$TRIM_PKGVAR/.manager"
keyfile="$TRIM_PKGVAR/management.key"
# The operation must be an explicit clean install. Missing/ambiguous
# metadata or a reported predecessor cannot initialize an empty volume.
expect 1 cmd/install_callback
for operation in '' UNKNOWN START STOP CONFIG UPGRADE UNINSTALL; do
    TRIM_APP_STATUS="$operation" expect 1 cmd/install_callback
done
TRIM_OLD_APPVER=0.1.8 expect 1 cmd/install_callback
TRIM_APP_STATUS=UPGRADE TRIM_OLD_APPVER=0.1.8 expect 1 cmd/install_callback
TRIM_APP_STATUS=INSTALL TRIM_OLD_APPVER=0.1.8 expect 1 cmd/install_callback
[[ ! -e $state && ! -e $keyfile ]]
TRIM_APP_STATUS=INSTALL cmd/install_init
TRIM_APP_STATUS=INSTALL TRIM_OLD_APPVER='' cmd/install_callback
[[ ! -e $keyfile && $(<"$state/lifecycle") == fresh ]]
# A fresh receipt can outlive the first callback. A later invocation still
# needs clean-install metadata.
expect 1 cmd/install_callback
TRIM_APP_STATUS=UPGRADE TRIM_OLD_APPVER=0.1.8 expect 1 cmd/install_callback
TRIM_APP_STATUS=INSTALL TRIM_OLD_APPVER=0.1.8 expect 1 cmd/install_callback
# Legacy wizard key environment is ignored; no management key is created.
TRIM_APP_STATUS=INSTALL wizard_control_key='ignored-value' cmd/install_callback
TRIM_APP_STATUS=INSTALL cmd/install_callback
[[ ! -e $keyfile && $(<"$state/lifecycle") == fresh ]]
! compgen -G "$state/.key.*" >/dev/null || exit 1
# Concurrent install callbacks stay idempotent and never create a key file.
(
    export TRIM_PKGVAR="$temp/retry/fnos-router/var" TRIM_APP_STATUS=INSTALL
    unset TRIM_TEMP_LOGFILE
    mkdir -p "$TRIM_PKGVAR"
    cmd/install_callback
    state="$TRIM_PKGVAR/.manager"
    [[ -f $state/lifecycle && ! -e $TRIM_PKGVAR/management.key ]]
    cmd/install_callback >/dev/null 2>&1 &
    one=$!
    cmd/install_callback >/dev/null 2>&1 &
    two=$!
    a=0 b=0
    wait "$one" || a=$?
    wait "$two" || b=$?
    [[ $a == 0 && $b == 0 && $(<"$state/lifecycle") == fresh ]]
    ! compgen -G "$state/.key.*" >/dev/null || exit 1
    [[ ! -e $TRIM_PKGVAR/management.key ]]
)
echo 'OK: fresh install metadata, no management key, concurrent setup'
TRIM_APPNAME=other expect 1 cmd/main start
TRIM_APPDEST="$TRIM_PKGVAR" expect 1 cmd/main stop
expect 3 cmd/main status
expect 1 cmd/main typo
# Never classify a legacy install, a missing state or a foreign PID as a
# normal stop. Each rejection uses synthetic files, not a real package.
(
    export TRIM_PKGVAR="$temp/old/fnos-router/var"
    mkdir -p "$TRIM_PKGVAR"
    echo preserve > "$TRIM_PKGVAR/preserve.me"
    TRIM_APP_STATUS=INSTALL expect 1 cmd/install_callback
    [[ ! -e "$TRIM_PKGVAR/.manager" ]]
    mkdir -m700 "$TRIM_PKGVAR/.manager"
    echo old > "$TRIM_PKGVAR/.manager/manager.log"
    TRIM_APP_STATUS=INSTALL expect 1 cmd/install_callback
    expect 1 cmd/main stop
    TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 expect 1 cmd/upgrade_init
    [[ ! -e "$TRIM_PKGVAR/.manager/lifecycle" && $(<"$TRIM_PKGVAR/preserve.me") == preserve ]]
)
# Even a writable, searchable directory is not necessarily listable. Do
# not create lifecycle state if we cannot prove there is no previous data.
(
    export TRIM_PKGVAR="$temp/unreadable/fnos-router/var"
    mkdir -p "$TRIM_PKGVAR"
    old="$TRIM_PKGVAR/"$'\n'
    printf 'preserve' > "$old"
    chmod 300 "$TRIM_PKGVAR"
    trap 'chmod 700 "$TRIM_PKGVAR"' EXIT
    TRIM_APP_STATUS=INSTALL expect 1 cmd/install_callback
    [[ ! -e "$TRIM_PKGVAR/.manager" ]]
    chmod 700 "$TRIM_PKGVAR"
    TRIM_APP_STATUS=INSTALL expect 1 cmd/install_callback
    [[ ! -e "$TRIM_PKGVAR/.manager" && $(<"$old") == preserve ]]
)
# Invalid synthetic input fails before any listener can be opened. Allow
# another start of the same package, but no stop/upgrade/uninstall shortcut.
(
    export TRIM_PKGVAR="$temp/unserved/fnos-router/var"
    mkdir -p "$TRIM_PKGVAR"
    TRIM_APP_STATUS=INSTALL cmd/install_callback
    state="$TRIM_PKGVAR/.manager"
    echo invalid > "$TRIM_PKGVAR/downloads"
    previous=""
    for attempt in 1 2; do
        expect 1 cmd/main start
        launch=$(<"$state/lifecycle")
        if [[ $launch != "launch "* || $launch == "$previous" || ! -f "$state/stop.ack" ||
              $(<"$state/stop.ack") != "unserved ${launch#launch }" ]]; then
            printf 'invalid or missing unserved receipt in synthetic startup attempt %s
' "$attempt" >&2
            exit 1
        fi
        previous=$launch
        expect 1 cmd/main stop
        TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 expect 1 cmd/upgrade_init
        wizard_confirm_remove_1_1_5=REMOVE-1.1.5 expect 1 cmd/uninstall_init
    done
)
bin="$TRIM_APPDEST/server/router-manager"
mv "$bin" "$temp/manager"
cp /bin/sleep "$bin"
(
    export TRIM_PKGVAR="$temp/negative/fnos-router/var"
    mkdir -p "$TRIM_PKGVAR"
    TRIM_APP_STATUS=INSTALL cmd/install_callback
    state="$TRIM_PKGVAR/.manager"
    printf '%s 123\n' "$$" > "$state/pid"
    expect 1 cmd/main stop
    "$bin" 12 &
    child=$!
    stamp=$(awk '{print $22}' "/proc/$child/stat")
    instance="$(</proc/sys/kernel/random/boot_id) $(</proc/sys/kernel/random/uuid) $child $stamp"
    printf 'active %s\n' "$instance" > "$state/lifecycle"
    printf '%s 0\n' "$child" > "$state/pid"
    expect 1 cmd/main stop
    kill -0 "$child"
    printf '%s %s\n' "$child" "$stamp" > "$state/pid"
    # The matching process exits on TERM but cannot attest a clean drain.
    expect 1 cmd/main stop
    if kill -0 "$child" 2>/dev/null; then echo 'owned process not stopped' >&2; exit 1; fi
    wait "$child" 2>/dev/null || :
    request=$(<"$state/lifecycle")
    [[ $request == "stop $instance "* ]]
    expect 1 cmd/main stop
    expect 1 cmd/main start
    TRIM_APP_STATUS=INSTALL expect 1 cmd/install_callback
    TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 expect 1 cmd/upgrade_init
    wizard_confirm_remove_1_1_5=REMOVE-1.1.5 expect 1 cmd/uninstall_init
    [[ $(<"$state/lifecycle") == "$request" && ! -e $state/stop.ack ]]
    printf 'failed %s\n' "${request#stop }" > "$state/stop.ack"
    expect 1 cmd/main stop
    printf 'ok %s %s\n' "$instance" "$(</proc/sys/kernel/random/uuid)" > "$state/stop.ack"
    expect 1 cmd/main stop
    [[ $(<"$state/lifecycle") == "$request" ]]
)
mv "$temp/manager" "$bin"
echo test > "$TRIM_PKGVAR/keep.me"
ln -s "$TRIM_PKGVAR/keep.me" "$state/pid"
expect 1 cmd/main stop
unlink "$state/pid"
ln "$TRIM_PKGVAR/keep.me" "$state/manager.log"
expect 1 cmd/main status
unlink "$state/manager.log"
mkfifo "$state/pid"
expect 1 cmd/main status
unlink "$state/pid"
[[ $(<"$TRIM_PKGVAR/keep.me") == test ]]
# Correct wizard values do not identify the current framework operation.
# Unknown, stale or missing selectors must not reach the stop path.
(
    export wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5
    export wizard_confirm_remove_1_1_5=REMOVE-1.1.5
    unset TRIM_APP_STATUS
    expect 1 cmd/upgrade_init
    expect 1 cmd/uninstall_init
    for operation in '' UNKNOWN INSTALL START STOP CONFIG upgrade uninstall; do
        TRIM_APP_STATUS="$operation" expect 1 cmd/upgrade_init
        TRIM_APP_STATUS="$operation" expect 1 cmd/uninstall_init
    done
    TRIM_APP_STATUS=UNINSTALL expect 1 cmd/upgrade_init
    unset wizard_confirm_backup
    TRIM_APP_STATUS=UPGRADE expect 1 cmd/uninstall_init
    [[ $(<"$state/lifecycle") == fresh && $(<"$TRIM_PKGVAR/keep.me") == test ]]
)
TRIM_APP_STATUS=UPGRADE expect 1 cmd/upgrade_init
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=skip expect 1 cmd/upgrade_init
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP expect 1 cmd/upgrade_init
TRIM_APP_STATUS=UPGRADE wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 expect 1 cmd/upgrade_init
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=backup wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 expect 1 cmd/upgrade_init
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_0_0=UPDATE-1.0.0 expect 1 cmd/upgrade_init
for invalid in '' BACKUP UPDATE-1.0.0 UPDATE-1X1X5 update-1.1.5 REMOVE-1.1.5; do
    TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_1_5="$invalid" expect 1 cmd/upgrade_init
done
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_remove_1_1_5=REMOVE-1.1.5 expect 1 cmd/upgrade_init
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 cmd/upgrade_init
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 cmd/upgrade_init
cmd/upgrade_callback
# A misassigned diagnostic path must not change application or backup data.
(
    ln -s "$TRIM_PKGVAR" "$temp/var-alias"
    echo 'preserve' > "$temp/saved-backup"
    for log in "$TRIM_PKGVAR/keep.me" "$state/lifecycle" "$temp/var-alias/.manager/stop.ack" "$temp/saved-backup"; do
        export TRIM_TEMP_LOGFILE="$log"
        TRIM_APP_STATUS=UPGRADE expect 1 cmd/upgrade_init
        TRIM_APP_STATUS=UPGRADE expect 1 cmd/uninstall_init
        TRIM_APP_STATUS=UNINSTALL expect 1 cmd/uninstall_init
    done
    [[ $(<"$TRIM_PKGVAR/keep.me") == test && $(<"$state/lifecycle") == fresh &&
       ! -e $state/stop.ack && $(<"$temp/saved-backup") == preserve ]]
)
TRIM_APP_STATUS=UNINSTALL TRIM_TEMP_LOGFILE="$temp/remove-notice" expect 1 cmd/uninstall_init
grep -q '卸载' "$temp/remove-notice"
: > "$temp/update-notice"
TRIM_TEMP_LOGFILE="$temp/update-notice" TRIM_APP_STATUS=UPGRADE expect 1 cmd/uninstall_init
grep -q '更新向导' "$temp/update-notice"
TRIM_APP_STATUS=UPGRADE wizard_confirm_backup=BACKUP cmd/uninstall_init
TRIM_APP_STATUS=UNINSTALL wizard_confirm_backup=BACKUP expect 1 cmd/uninstall_init
TRIM_APP_STATUS=UNINSTALL wizard_confirm_upgrade_1_1_5=UPDATE-1.1.5 expect 1 cmd/uninstall_init
TRIM_APP_STATUS=UNINSTALL wizard_confirm_remove_1_0_0=REMOVE-1.0.0 expect 1 cmd/uninstall_init
for invalid in '' BACKUP REMOVE-1.0.0 REMOVE-1X1X5 remove-1.1.5 UPDATE-1.1.5; do
    TRIM_APP_STATUS=UNINSTALL wizard_confirm_remove_1_1_5="$invalid" expect 1 cmd/uninstall_init
done
TRIM_APP_STATUS=UNINSTALL wizard_confirm_remove_1_1_5=REMOVE-1.1.5 cmd/uninstall_init
cmd/uninstall_callback
[[ $(<"$TRIM_PKGVAR/keep.me") == test ]]
assert_inert
[[ $(sha256sum -- "$kit") == "$kit_pin" ]]
echo 'OK: lifecycle guardrails, no management key, stale PID, upgrade/uninstall hooks (no OS cleanup)'
if [[ ${2:-} == --offline ]]; then
    echo 'SKIP: no live Unix socket lifecycle checks requested'
    exit 0
fi
if ! cmd/main start; then cat "$state/manager.log" >&2; exit 1; fi
cmd/main status
# A simultaneous status reader must not block another healthy reader.
(
    exec 8<"$state/lock"
    flock -s 8
    timeout 6 cmd/main status &
    first=$!
    timeout 6 cmd/main status &
    second=$!
    wait "$first"
    wait "$second"
)
echo 'OK: concurrent status readers, active manager'
pid=$(<"$state/pid")
cmd/main start
[[ "$(<"$state/pid")" == "$pid" ]]
code() {
    local path=$1
    shift
    curl -q -sS --noproxy '*' --max-time 3 --unix-socket "$TRIM_APPDEST/app.sock" \
        -o /dev/null -w '%{http_code}' "http://localhost/app/fnos-router/$path" "$@"
}
admin=(-H 'X-Trim-Isadmin: true' -H 'X-Trim-Userid: 1000')
[[ $(code '') == 403 && $(code '' -H 'X-Trim-Isadmin: false') == 403 ]]
[[ $(code '' "${admin[@]}") == 200 && $(code app.js "${admin[@]}") == 200 ]]
[[ $(code api/v1/dependencies "${admin[@]}") == 200 ]]
[[ $(code api/v1/dependencies) == 403 ]]
cmd/main restart
cmd/main status
cmd/main stop
cmd/main stop
expect 3 cmd/main status
[[ ! -e "$TRIM_APPDEST/app.sock" && $(<"$TRIM_PKGVAR/keep.me") == test && ! -e "$TRIM_PKGVAR/management.key" ]]
assert_inert
[[ $(sha256sum -- "$kit") == "$kit_pin" ]]
echo 'OK: Unix socket, simulated admin gateway (no management key), start/restart/stop'
