#!/bin/bash -p
# Generated only for a private, explicitly enrolled installation. Never execute
# the target tree as root. The outer cmd directory is part of the trust base.
set +x
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
key=${wizard_control_key:-}
unset wizard_control_key TRIM_API_TOKEN BASH_ENV ENV CDPATH
deny() { echo '未通过手动安装身份、权限或确认检查，未执行所请求的操作。' >&2; exit 1; }
[[ $UID == 0 && $EUID == 0 && ${TRIM_APPNAME:-} == fnos-router &&
   ${TRIM_RUN_UID:-} == 0 && ${TRIM_RUN_GID:-} == 0 ]] || deny
# BEGIN reviewed wizard checks
action='@HOOK@'
case "$action" in
    install_init|install_callback)
        [[ ${TRIM_APP_STATUS:-} == INSTALL && -z ${TRIM_OLD_APPVER:-} &&
           ${wizard_local_root_@SUFFIX@:-} == LOCAL-ROOT-@VERSION@ &&
           ( -z $key || $key =~ ^[a-zA-Z0-9_-]{32,128}$ ) ]] || deny
        [[ $action != install_init ]] || exit 0
        action=setup ;;
    upgrade_init|upgrade_callback)
        [[ ${TRIM_APP_STATUS:-} == UPGRADE && ${wizard_confirm_backup:-} == BACKUP &&
           ${wizard_confirm_upgrade_@SUFFIX@:-} == UPDATE-@VERSION@ &&
           ${wizard_local_root_@SUFFIX@:-} == LOCAL-ROOT-@VERSION@ ]] || deny ;;
    uninstall_init)
        if [[ ${TRIM_APP_STATUS:-} == UPGRADE && ${wizard_confirm_backup:-} == BACKUP ]]; then
            action=seal-upgrade
        elif [[ ${TRIM_APP_STATUS:-} == UNINSTALL &&
                ${wizard_confirm_remove_@SUFFIX@:-} == REMOVE-@VERSION@ ]]; then
            action=retire
        else deny; fi ;;
    main)
        [[ $# == 1 ]] || deny
        case "$1" in
            start|stop|restart|status) action=$1 ;;
            seal-upgrade)
                [[ ${TRIM_APP_STATUS:-} == UPGRADE && ${wizard_confirm_backup:-} == BACKUP ]] || deny
                action=seal-upgrade ;;
            *) deny ;;
        esac ;;
    *) deny ;;
esac
[[ $action == setup ]] || key=''
# END reviewed wizard checks
# The system must already trust the package and protect cmd before running
# any hook. Refuse writable ancestors, symlinks and non-root installed files.
dir=/var/apps/fnos-router/cmd
for d in / /var /var/apps /var/apps/fnos-router "$dir"; do
    [[ -d $d && ! -L $d && $(exec -c /usr/bin/stat -c '%u:%g:%a' -- "$d") =~ ^0:0:7[0154][0154]$ ]] || deny
done
ctl="$dir/router-root-ctl"
for f in "$dir/main" "$ctl"; do
    [[ -f $f && ! -L $f && $(exec -c /usr/bin/stat -c '%u:%g:%a:%h' -- "$f") == 0:0:755:1 ]] || deny
done
# The incoming upgrade hook runs before binary replacement. Delegate to
# the trusted installed launcher, which checks ITS OWN controller pin.
if [[ $action == upgrade_init ]]; then
    exec "$dir/main" seal-upgrade
fi
[[ $(exec -c /usr/bin/sha256sum -- "$ctl") == '@CTL@  /var/apps/fnos-router/cmd/router-root-ctl' ]] || deny
# Never put the management key in argv. Do not forward the framework's
# environment, API token, socket addresses or paths to the privileged daemon.
exec -c "$ctl" "$action" "${TRIM_UID:-}" "${TRIM_GID:-}" "${TRIM_USERNAME:-}" "${TRIM_GROUPNAME:-}" \
    "${TRIM_APPDEST:-}" "${TRIM_PKGVAR:-}" "${TRIM_OLD_APPVER:-}" <<< "$key"
