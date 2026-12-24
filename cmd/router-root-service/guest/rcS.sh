#!/bin/sh
# Minimal OpenWrt rcS: the official container rootfs omits this file while
# /etc/inittab still references it.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin

run_scripts() {
	for i in /etc/rc.d/$1*; do
		[ -x "$i" ] || continue
		case "$i" in
			*.sh) . "$i" ;;
			*) "$i" "$2" ;;
		esac
	done
	# Disabled services can return non-zero during a normal OpenWrt boot.
	return 0
}

case "$1" in
	S)
		[ ! -f /tmp/.fnos-rcs-done ] || exit 0
		: > /tmp/.fnos-rcs-done || exit 1
		run_scripts S boot ;;
	K) rm -f /tmp/.fnos-rcs-done; run_scripts K shutdown ;;
	*) echo "usage: $0 [S|K]" >&2 ;;
esac
