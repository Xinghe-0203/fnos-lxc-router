package guest

import (
	"fmt"
	"strings"
)

// ConsoleScript is for the operator to review and paste inside a brand-new
// guest, never for execution by the manager or use on an imported disk. It
// refuses other architectures/adapters, live links, and repeat application.
// The original files stay on the guest in /etc/fnos-router-original.
// No credentials, downloaded commands or host paths are included.
func ConsoleScript(n Network) (string, error) {
	if err := Validate(n); err != nil {
		return "", err
	}
	return fmt.Sprintf(`(
set -eu
umask 077
test -x /sbin/uci
grep -q 'x86/64' /etc/openwrt_release
test "$(cat /sys/class/net/eth0/address)" = '%s'
test "$(cat /sys/class/net/eth0/carrier)" = 0
test -f /etc/config/network && test -f /etc/config/dhcp || exit 1
test ! -L /etc/config/network && test ! -L /etc/config/dhcp || exit 1
changes="$(uci changes network)"
test -z "$changes"
changes="$(uci changes dhcp)"
test -z "$changes"
save=/etc/fnos-router-original
mkdir "$save"
cp -p /etc/config/network /etc/config/dhcp "$save/"
mkdir "$save/new"
cat > "$save/new/network" <<'FNOS_NETWORK'
%sFNOS_NETWORK
cat > "$save/new/dhcp" <<'FNOS_DHCP'
%sFNOS_DHCP
uci -c "$save/new" show network >/dev/null
uci -c "$save/new" show dhcp >/dev/null
if test -x /etc/init.d/odhcpd; then
    /etc/init.d/odhcpd disable
    if pidof odhcpd >/dev/null; then /etc/init.d/odhcpd stop; fi
fi
if pidof dnsmasq >/dev/null; then /etc/init.d/dnsmasq stop; fi
mv "$save/new/dhcp" /etc/config/dhcp
mv "$save/new/network" /etc/config/network
sync
/etc/init.d/network restart
/etc/init.d/dnsmasq start
echo 'Applied. Keep link down. Check DHCP/RA and set a unique password before connecting.'
)
`, strings.ToLower(n.MAC), networkFile(n), dhcpFile), nil
}

// CheckScript is intentionally observational. No "all clear" is implied by
// missing output: some images lack netstat; IPv6 RA does not use a UDP port.
const CheckScript = `cat /sys/class/net/eth0/address
uci -q show network.lan | grep -E '\.(device|proto|ipaddr|netmask|gateway|dns)='
uci -q show dhcp.lan | grep -E '\.(interface|ignore|dhcpv4|dhcpv6|ra|ndp)='
uci -q show dhcp | grep -E '\.(ignore|dhcpv4|dhcpv6|ra|ndp|maindhcp)='
ip -4 addr show dev eth0
ip -4 route
pidof odhcpd
netstat -uln
`
