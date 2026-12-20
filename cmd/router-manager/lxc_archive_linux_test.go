package main

import (
	"strings"
	"testing"
)

func TestArchiveDeleteRequiresKindAndBackupDigest(t *testing.T) {
	name := "router-0123456789-1797510000.tar.gz"
	sum := strings.Repeat("a", 64)
	if !validArchiveDelete(true, name, "", sum) || !validArchiveDelete(false, "", name, "") || !validArchiveDelete(false, "", name, sum) {
		t.Fatal("valid request rejected")
	}
	if validArchiveDelete(true, name, "", "") || validArchiveDelete(true, "", name, sum) || validArchiveDelete(true, name, name, sum) ||
		validArchiveDelete(false, name, "", sum) || validArchiveDelete(false, "", name, "short") || validArchiveDelete(true, "../"+name, "", sum) {
		t.Fatal("ambiguous or invalid request accepted")
	}
}
