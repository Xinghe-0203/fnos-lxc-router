# Read-only, explicit diagnostic. Return fixed flags, never guest config or logs.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
gateway=skip
if [ -n "$1" ]; then
    if ping -c 1 -W 2 "$1" >/dev/null 2>&1; then gateway=ok; else gateway=failed; fi
fi
flag() { if "$@" >/dev/null 2>&1; then printf '1'; else printf '0'; fi; }
routing=$(flag grep -qx 1 /proc/sys/net/ipv4/ip_forward)
default_route=$(ip -4 route show 2>/dev/null | grep -q '^default ' && echo 1 || echo 0)
redirects=$(flag grep -qx 1 /proc/sys/net/ipv4/conf/all/send_redirects /proc/sys/net/ipv4/conf/eth0/send_redirects)
# A loopback-only or Docker-only resolver cannot serve a LAN client. Use
# the observed static LAN address, or eth0's primary address for DHCP.
lan="$2"
if [ -z "$lan" ]; then
    lan=$(ip -4 addr show dev eth0 scope global 2>/dev/null | awk '$1=="inet" {split($2,a,"/"); print a[1]; exit}')
fi
# The x86 guest's /proc/net/udp encodes IPv4 in little-endian order.
dns=$(flag awk -v lan="$lan" '
BEGIN {
    if (split(lan,a,"[.]")==4) addr=sprintf("%02X%02X%02X%02X:0035",a[4],a[3],a[2],a[1])
}
$4=="07" && ($2=="00000000:0035" || $2==addr) {found=1}
END {exit !found}' /proc/net/udp)
service=absent
mode=unknown
if [ -f /etc/init.d/openclash ]; then
    case "$(uci -q get openclash.config.enable)" in
        1) service=stopped ;;
        0) service=disabled ;;
        *) service=unknown ;;
    esac
    if pidof clash clash_meta mihomo >/dev/null 2>&1; then service=running; fi
    case "$(uci -q get openclash.config.en_mode)" in
        *-tun|*-mix) mode=tun ;;
        fake-ip|redir-host) mode=standard ;;
    esac
fi
device=$(flag test -c /dev/net/tun)
interface=$(flag test -d /sys/class/net/utun)
# A default route sitting in an unused policy table does not steer clients.
tun_route=$({ ip -4 rule show; ip -4 route show table all; } 2>/dev/null | awk '
/ fwmark / {
    for (i=1; i<NF; i++) if ($i=="lookup" || $i=="table") marked[$(i+1)]=1
}
$1=="default" && $2=="dev" && $3=="utun" {
    table="main"
    for (i=4; i<NF; i++) if ($i=="table") table=$(i+1)
    if (table=="main" || marked[table]) routed=1
}
END {print routed ? 1 : 0}')
printf 'net-v1 %s %s %s %s %s %s %s %s %s %s\n' "$gateway" "$routing" "$default_route" "$redirects" "$dns" "$service" "$mode" "$device" "$interface" "$tun_route"
