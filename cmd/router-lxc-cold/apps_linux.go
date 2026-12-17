package main

import (
	"context"
	"errors"

	"fnos-router/internal/lxcportable"
)

var unsupportedApps = errors.New("应用文件核对未通过：请检查源端留存摘要、受支持的系统和插件记录、常驻核心、持久化模式及选中配置；未批准恢复")

func (r request) matchesApps(a *lxcportable.AppData, m lxcportable.Manifest) bool {
	if r.Version != 4 {
		return a == nil
	}
	return a != nil && a.Entries > 0 && a.Entries <= m.Entries &&
		a.Release != "" && (a.Manager == "opkg" || a.Manager == "apk") &&
		hexValue(a.Core, 64) && hexValue(a.Profile, 64) && hexValue(a.SHA256, 64) &&
		(r.exporting() || r.SourceAppData == a.SHA256)
}

// The strict path is run again on the source publication readback, before a
// receiving review, and before matching the independent restore approval.
// The final prepare path then re-authenticates this exact whole signed stream.
func (j *job) verifyArchive(ctx context.Context, wire *verifiedWire) (lxcportable.Manifest, *lxcportable.AppData, error) {
	r := j.plan.Request
	if r.Version != 4 {
		m, err := j.codec.Verify(ctx, wire, j.pin)
		return m, nil, err
	}
	m, a, err := j.codec.VerifyApps(ctx, wire, j.pin)
	if !wire.done || !j.ready(ctx) {
		if errors.Is(err, lxcportable.ErrStage) {
			return lxcportable.Manifest{}, nil, err
		}
		return lxcportable.Manifest{}, nil, denied
	}
	if errors.Is(err, lxcportable.ErrAppData) || err == nil && !r.matchesApps(&a, m) {
		return lxcportable.Manifest{}, nil, unsupportedApps
	}
	if err != nil {
		return lxcportable.Manifest{}, nil, err
	}
	return m, &a, nil
}
