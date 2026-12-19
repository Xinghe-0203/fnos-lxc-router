// Package incuslocal is the isolated helper's offline-only Incus backend.
// It is not a general-purpose Incus client and must not run in the web panel.
package incuslocal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
)

// Project must already exist, be restricted and be exclusively managed by
// the helper. No project, profile, pool or network is ever created here.
const Project = "fnos-router"

var (
	ErrRecord      = errors.New("本地所有权记录无效或尚未绑定实例")
	ErrUnavailable = errors.New("未核实本机 Incus、项目或响应")
	ErrConflict    = errors.New("实例名或根卷已存在，未覆盖")
	ErrNotFound    = errors.New("未找到所需的本地资源")
	ErrPolicy      = errors.New("实例、镜像或存储未通过离线策略检查")
	ErrOwnership   = errors.New("无法确认容器归属")
	ErrState       = errors.New("容器未处于所需的稳定状态")
	ErrBusy        = errors.New("执行器正在处理其他请求")
	ErrRejected    = errors.New("Incus 未完成操作")
	ErrUncertain   = errors.New("操作结果不确定，保留记录，仅允许核查，禁止自动重试")
	ErrIsolation   = errors.New("未核实运行容器仅有回环接口")
	ErrRolledBack  = errors.New("离线启动未通过复核，已确认正常关机")
)

var (
	poolName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$")
	uuidV4   = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
)

// Record is private helper state, never an HTTP input or output. The caller
// must durably reserve the record before creation, then durably bind UUID
// from the verified CreateOffline result before allowing start or stop.
type Record struct {
	Version     int    `json:"version"`
	ID          string `json:"id"`
	Secret      string `json:"secret"`
	Fingerprint string `json:"fingerprint"`
	Pool        string `json:"pool"`
	UUID        string `json:"uuid,omitempty"`
}

// Prevent accidental disclosure in diagnostic formatting. JSON serialization
// is intentionally different: the helper needs the secret on private storage.
func (Record) String() string     { return "incuslocal.Record{redacted}" }
func (r Record) GoString() string { return r.String() }

// Status excludes secrets, raw config, device paths and provider errors.
type Status struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	UUID  string `json:"uuid"`
	Arch  string `json:"arch"`
	State string `json:"state"` // stopped or running
}

func validHex(s string, length int) bool {
	if len(s) != length || strings.Trim(s, "0") == "" {
		return false
	}
	for _, ch := range s {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

// Reserve generates a fresh local identity without contacting Incus. A
// fingerprint is a full, independently trusted Incus image digest, not an
// alias, URL, rootfs tar digest, or proof of trust supplied by a browser.
func Reserve(fingerprint, pool string) (Record, error) {
	if !validHex(fingerprint, 64) || !poolName.MatchString(pool) {
		return Record{}, ErrRecord
	}
	var entropy [48]byte
	rand.Read(entropy[:])
	r := Record{Version: 1, ID: hex.EncodeToString(entropy[:16]), Secret: hex.EncodeToString(entropy[16:]), Fingerprint: fingerprint, Pool: pool}
	return r, r.Validate()
}

// Validate checks the local schema, not who wrote the record.
func (r Record) Validate() error {
	if r.Version != 1 || !validHex(r.ID, 32) || !validHex(r.Secret, 64) ||
		!validHex(r.Fingerprint, 64) || !poolName.MatchString(r.Pool) ||
		(r.UUID != "" && !uuidV4.MatchString(r.UUID)) {
		return ErrRecord
	}
	return nil
}

func (r Record) Name() string { return Project + "-" + r.ID }

// Marker is the only ownership value sent to Incus. The daemon-generated
// UUID is checked separately: it is unknown when the marker is created.
func (r Record) Marker() string {
	if r.Validate() != nil {
		return ""
	}
	key, _ := hex.DecodeString(r.Secret)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("v1\x00" + Project + "\x00" + r.Name() + "\x00" + r.Pool + "\x00" + r.Fingerprint))
	return hex.EncodeToString(mac.Sum(nil))
}
