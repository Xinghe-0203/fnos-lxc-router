package lxcroot

import (
	"crypto/sha256"
	"fmt"
	"os"
	"syscall"
)

const ArchivePageSize = 20

type ArchivePage struct {
	Page  int       `json:"page"`
	Pages int       `json:"pages"`
	Total int       `json:"total"`
	Bytes int64     `json:"bytes"`
	Items []Archive `json:"items"`
}

// An opaque version for lazy reads. Restoration always verifies the SHA-256
// of the bytes on the descriptor used for extraction as well.
func ArchiveVersion(info os.FileInfo) string {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Nlink != 1 {
		return ""
	}
	fields := fmt.Sprint(st.Dev, "/", st.Ino, "/", st.Size, "/", st.Mtim, "/", st.Ctim)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fields)))
}
