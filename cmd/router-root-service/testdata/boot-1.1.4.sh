#!/bin/sh
# Runs in the container namespace before init and must not block start.
# It waits until preinit has mounted the guest /tmp tmpfs (an earlier ubusd
# would otherwise bind a socket that the tmpfs hides), makes sure ubusd runs on
# the libubus default path, waits for procd to publish its "service" object and
# then runs the rc.d boot scripts.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
setsid /bin/sh -c '
	umask 022
	i=0
	while [ $i -lt 60 ]; do
		if grep -q " /tmp tmpfs" /proc/mounts 2>/dev/null; then
			break
		fi
		sleep 1
		i=$((i + 1))
	done
	mkdir -p /var/run/ubus 2>/dev/null
	if [ ! -S /var/run/ubus/ubus.sock ] && [ -x /sbin/ubusd ]; then
		setsid /sbin/ubusd >/etc/fnos-ubusd.log 2>&1 &
	fi
	i=0
	while [ $i -lt 120 ]; do
		if ubus list 2>/dev/null | grep -q "^service$"; then
			break
		fi
		sleep 1
		i=$((i + 1))
	done
	echo "boot driver: service object after ${i}s" >> /etc/fnos-boot.log
	if ubus list 2>/dev/null | grep -q "^network$"; then
		echo "boot driver: guest services already started by procd" >> /etc/fnos-boot.log
	else
		/etc/init.d/rcS S boot >> /etc/fnos-boot.log 2>&1
	fi
	# iStoreOS and some images regenerate /etc/config/network on first boot
	# (bridge + DHCP). Re-apply the planned side-router configuration and
	# restart the network service so the address is the one the panel chose.
	if [ -f /etc/fnos-router-first-boot ] && rm /etc/fnos-router-first-boot; then
		cp /etc/fnos-router-network /etc/config/network
		cp /etc/fnos-router-dhcp /etc/config/dhcp
		/etc/init.d/network restart >> /etc/fnos-boot.log 2>&1
		echo "boot driver: planned network configuration re-applied" >> /etc/fnos-boot.log
	fi
	echo "boot driver: rcS finished" >> /etc/fnos-boot.log
' >/dev/null 2>&1 &
exit 0
