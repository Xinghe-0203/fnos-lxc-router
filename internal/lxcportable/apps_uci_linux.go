package lxcportable

import (
	"bytes"
	"path"
	"strings"
	"unicode/utf8"
)

// Narrow subset of literal UCI, not a general UCI interpreter. In particular
// a second config_path in another section is not the selected profile. Refuse
// continued lines, escapes and concatenations rather than guessing a value.
// Nothing in the selector is evaluated, opened on the host, logged or returned
// outside the readTree observer.
func selectedGuestFile(raw []byte) string {
	if len(raw) == 0 || len(raw) > 256<<10 || raw[len(raw)-1] != '\n' ||
		!utf8.Valid(raw) || bytes.ContainsAny(raw, "\x00\r\\") {
		return ""
	}
	var file string
	var section, main, seen, persistent bool
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.Trim(line, " \t")
		if len(line) == 0 || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 8192 {
			return ""
		}
		kind, tail := uciWord(line)
		key, val := uciWord(tail)
		if !uciKey(key) {
			return ""
		}

		if val == "" {
			if kind != "config" || key == "openclash" {
				return ""
			}
			section, main = true, false
			continue
		}
		if quote := val[0]; quote == '\'' || quote == '"' {
			if len(val) < 2 || val[len(val)-1] != quote || strings.IndexByte(val[1:len(val)-1], quote) != -1 {
				return ""
			}
			val = val[1 : len(val)-1]
		} else if strings.ContainsAny(val, "\t '\";#") {
			return ""
		}
		switch kind {
		case "config":
			if !uciKey(val) {
				return ""
			}
			section, main = true, key == "openclash"
			if main != (val == "config") || main && seen {
				return ""
			}
			seen = seen || main
		case "list", "option":
			if !section {
				return ""
			}
			if !main {
				continue
			}
			switch key {
			case "config_path":
				if kind != "option" || file != "" {
					return ""
				}
				const prefix = "/etc/openclash/config/"
				base, ok := strings.CutPrefix(val, prefix)
				if !ok || path.Base(base) != base || !validName(base) ||
					!(strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml")) || strings.HasPrefix(base, ".") {
					return ""
				}
				file = val[1:]
			case "small_flash_memory":
				// In small-flash mode, the upstream init script may move
				// the core and rules under /tmp, outside durable storage.
				if kind != "option" || persistent || val != "0" {
					return ""
				}
				persistent = true
			}
		default:
			return ""
		}
	}
	if !persistent {
		return ""
	}
	return file
}

func uciWord(s string) (string, string) {
	if at := strings.IndexAny(s, " \t"); at >= 0 {
		return s[:at], strings.TrimLeft(s[at:], " \t")
	}
	return s, ""
}

func uciKey(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
