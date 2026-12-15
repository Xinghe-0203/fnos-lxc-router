package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable"
	"fnos-router/internal/lxcportable/coldlan"
)

var (
	unsupportedSourceLAN = errors.New("未核实源端规范静态 network、dhcp 与旧参数，本次未提交。自定义配置请用新票号按版本 1 原样导出。")
	missingLANPin        = errors.New("缺少有效的源端 network 单文件 SHA-256。整盘摘要不能替代；未独立留存时只能原样隔离恢复。")
	unsupportedLAN       = errors.New("不支持此次静态 LAN 变更。请复核旧参数、源端摘要、规范 network/dhcp 模板及目标参数；未提交。")
	unavailableLAN       = errors.New("未确认新盘暂存条件、空闲映射或目标位置，未开始提交。")
)

// v2 is a separate, narrowly scoped action. The file hash MUST come from
// the source operator's independent record, not from the incoming archive.
type lanPlan struct {
	SourceSHA256 string        `json:"sourceNetworkSHA256,omitempty"`
	Source       guest.Network `json:"source"`
	Target       guest.Network `json:"target"`
}

// The signed source manifest, envelope and PEM key digests, and exact LAN
// request remain in the enclosing review. New bytes are NOT source-signed.
type lanEvidence struct {
	TargetSHA256 string           `json:"targetNetworkSHA256"`
	Network      string           `json:"network"`
	Changes      []coldlan.Change `json:"changes"`
	Rootfs       string           `json:"unsignedRootfsSHA256"`
	TarBytes     int64            `json:"tarBytes"`
	DataBytes    int64            `json:"dataBytes"`
	Entries      int              `json:"entries"`
}

// Parameter preview only. Generating reference strings does not verify
// either file in the actual signed archive, nor authorize a restore.
func (p lanPlan) preview() (lxcportable.LANChange, error) {
	if !hexValue(p.SourceSHA256, 64) {
		return lxcportable.LANChange{}, missingLANPin
	}
	source, dhcp, err := guest.InitialLAN(p.Source)
	if err != nil {
		return lxcportable.LANChange{}, unsupportedLAN
	}
	var pin [sha256.Size]byte
	if _, err = hex.Decode(pin[:], []byte(p.SourceSHA256)); err != nil {
		return lxcportable.LANChange{}, missingLANPin
	}
	proposal, err := coldlan.Preview(coldlan.ColdCopy{
		Source: p.Source, Network: source, DHCP: dhcp, ExpectedSHA256: pin,
	}, p.Target)
	if err != nil {
		return lxcportable.LANChange{}, unsupportedLAN
	}
	return lxcportable.LANChange{Source: p.Source, Target: p.Target, ExpectedSourceSHA256: pin, Reviewed: proposal}, nil
}

// This is run from scratch for BOTH review-lan and restore-lan. The latter
// must independently reproduce the exact approved record before .pending.
func (j *job) reviewLAN(ctx context.Context) error {
	r, m := j.plan.Request, j.plan.Manifest
	if !j.v.room(m.TarBytes+r.Limit, 0) {
		return unavailableLAN
	}
	wire := newWire(j.src.f, j.plan.Size, r.Artifact)
	d, err := j.codec.ReviewLAN(ctx, wire, j.pin, m, j.change)
	if errors.Is(err, lxcportable.ErrStage) {
		return unavailableLAN
	}
	if !wire.done || !j.ready(ctx) {
		return denied
	}
	if errors.Is(err, coldlan.ErrSource) || errors.Is(err, coldlan.ErrLayout) {
		return unsupportedLAN
	}
	p := j.change.Reviewed
	if err != nil || d.Source != m ||
		hex.EncodeToString(d.SourceArchiveSHA256[:]) != r.Artifact || d.SourceKeySHA256 != sha256.Sum256(j.pin) ||
		d.BeforeSHA256 != p.BeforeSHA256 || d.AfterSHA256 != p.AfterSHA256 ||
		d.SourceMAC != j.change.Source.MAC || d.TargetMAC != j.change.Target.MAC ||
		!hexValue(d.UnsignedRootfsSHA256, 64) || d.UnsignedRootfsSHA256 == m.SHA256 ||
		d.TarBytes <= 0 || d.TarBytes%512 != 0 || d.TarBytes > r.Limit ||
		d.DataBytes <= 0 || d.DataBytes >= d.TarBytes || d.Entries != m.Entries {
		return denied
	}
	if !j.v.room(m.TarBytes+d.TarBytes+d.DataBytes, d.Entries) {
		return unavailableLAN
	}
	j.derived = d
	j.plan.Derived = &lanEvidence{
		TargetSHA256: hex.EncodeToString(p.AfterSHA256[:]), Network: p.Network, Changes: p.Changes,
		Rootfs: d.UnsignedRootfsSHA256, TarBytes: d.TarBytes, DataBytes: d.DataBytes, Entries: d.Entries,
	}
	return nil
}

// Distinguish the source digest in the signed manifest from the receiver
// key at preflight, locked preparation and post-commit readback.
func (j *job) destination() string {
	if j.plan.Request.Action == "restore-lan" {
		return j.derived.UnsignedRootfsSHA256
	}
	return j.plan.Request.Rootfs
}

// Cross-check the measured digests; never manufacture a missing source
// measurement from the request. The MAC is part of the approved operator
// record, not an observable field of either guest file.
func (r request) matchesSourceFiles(files *lxcportable.LANFileDigests) bool {
	if r.Action != "export-lan" {
		return files == nil
	}
	if r.OperatorSourceLAN == nil || files == nil {
		return false
	}
	network, dhcp, err := coldlan.StaticPair(*r.OperatorSourceLAN)
	return err == nil && files.Network == sum([]byte(network)) && files.DHCP == sum([]byte(dhcp))
}
