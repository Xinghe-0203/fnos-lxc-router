package guest

// InitialLAN returns the canonical UCI files for a NEW installation only.
// The importer must authenticate the complete input including these bytes
// before sealing it. This function cannot edit a stopped or restored guest.
func InitialLAN(n Network) (network, dhcp string, err error) {
	if err = Validate(n); err != nil {
		return "", "", err
	}
	// OpenWrt 25.12.6's 15_odhcpd defaults otherwise edit and commit
	// this file on first boot. Keep the vendor script and its two default
	// paths; this does NOT turn the DHCP or RA services on.
	const paths = "    option piodir '/tmp/odhcpd-piodir'\n    option hostsdir '/tmp/hosts'\n"
	return networkFile(n), dhcpFile + paths, nil
}
