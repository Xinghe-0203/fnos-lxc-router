package openclashmeta

import "bytes"

// ColdGuest checks only literal metadata in a stopped, already changed guest.
// Do not send these bytes through Check's immutable factory-image cache pins,
// or use this result as a release signature, install authorization or proof
// that any application code was present, enabled or executable.
func ColdGuest(release, opkg, apk, arch []byte) (version, manager string, ok bool) {
	if len(release) == 0 || len(release) > 16<<10 || bytes.ContainsAny(release, "\x00\r") ||
		!bytes.HasSuffix(release, []byte("\n")) || len(opkg) > 4<<20 || len(apk) > 4<<20 || len(arch) > 16<<10 {
		return "", "", false
	}
	files := map[string][]byte{releasePath: release, opkgDB: opkg, apkDB: apk, apkArch: arch}
	for _, p := range profiles {
		records, err := parseFiles(files, p)
		if err == nil && records[pluginName] == pluginVersion {
			return p.version, p.manager, true
		}
	}
	return "", "", false
}
