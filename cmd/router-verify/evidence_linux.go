package main

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"

	"fnos-router/internal/lxcmigrate"
)

const (
	maxEvidenceBytes = 64 << 10
	maxEvidenceItems = 1024
	notChecked       = "not-checked"
)

var (
	errExtensions  = errors.New("目标扩展清单无效，请检查本地文件权限、大小和 JSON 数组格式")
	errImportFlags = errors.New("目标导入选项清单无效，请检查本地文件权限、大小和 JSON 数组格式")
	extensionName  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,127}$`)
	importFlagName = regexp.MustCompile(`^--[a-z][a-z0-9-]{0,125}$`)
)

// Captures are untrusted, possibly stale observations. Only report missing
// names from our own fixed policy, never input strings or usable arguments.
type observation struct {
	Status  string   `json:"status"`
	Missing []string `json:"missing,omitempty"`
}

type targetEvidence struct {
	Source            string      `json:"source"`
	ServerExtensions  observation `json:"serverExtensions"`
	ImportFlags       observation `json:"importFlags"`
	ExportFlags       string      `json:"exportFlags"`
	Preflight         string      `json:"preflight"`
	RestoreAuthorized bool        `json:"restoreAuthorized"`
}

// Mirror the server and import-CLI portions of Detect and Receiver.plan.
// Receiver also requires export support. No target export flags, runtime,
// project, identity, device, storage or host policy are inferred here.
func assessTarget(o options, m lxcmigrate.Metadata) (*targetEvidence, error) {
	if o.extensions == "" && o.importFlags == "" {
		return nil, nil // Preserve the archive-only wire format.
	}
	extensions, importFlags := m.CaptureRequirements()
	server, err := compareCapture(o.extensions, extensionName, extensions)
	if err != nil {
		return nil, errExtensions
	}
	client, err := compareCapture(o.importFlags, importFlagName, importFlags)
	if err != nil {
		return nil, errImportFlags
	}
	return &targetEvidence{
		Source: "unverified-static-lists", ServerExtensions: server, ImportFlags: client,
		ExportFlags: notChecked, Preflight: notChecked, RestoreAuthorized: false,
	}, nil
}

func compareCapture(path string, syntax *regexp.Regexp, required []string) (observation, error) {
	if path == "" {
		return observation{Status: notChecked}, nil
	}
	f, st, err := openInput(path, evidenceInput)
	if err != nil {
		return observation{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxEvidenceBytes+1))
	if err != nil || int64(len(b)) != st.Size() || !unchanged(f, st) {
		return observation{}, errArgs
	}
	var values []string
	if json.Unmarshal(b, &values) != nil || len(values) == 0 || len(values) > maxEvidenceItems {
		return observation{}, errArgs
	}
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if !syntax.MatchString(value) || seen[value] {
			return observation{}, errArgs
		}
		seen[value] = true
	}
	out := observation{Status: "observed"}
	for _, name := range required {
		if !seen[name] {
			out.Status = "missing"
			out.Missing = append(out.Missing, name)
		}
	}
	return out, nil
}
