package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"fnos-router/internal/incuslocal"
	"fnos-router/internal/offlinediag"
	"fnos-router/internal/offlinejournal"
)

// Both manual steps require a settled, verified guest. Derive a local,
// non-secret commitment to the reservation *and* the Incus incarnation.
// Diagnostic validates the same identity and record again under its lock;
// an unsuccessful read must never publish even the candidate pin.
func writePanelObservation(ctx context.Context, out io.Writer, root, id string, pinOnly bool, probe offlinejournal.Probe) error {
	if probe == nil {
		return offlinediag.ErrInvalid
	}
	var subject string
	s := offlinejournal.Diagnostic(ctx, root, id, func(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
		hash := sha256.Sum256([]byte("router-panel/v1\x00" + incuslocal.Project + "\x00" + r.ID + "\x00" + r.UUID + "\x00" + r.Marker()))
		subject = hex.EncodeToString(hash[:])
		return probe(ctx, r)
	})
	line, err := offlinediag.EncodePanel(subject, s, time.Now())
	if err != nil || ctx.Err() != nil {
		return errors.New("未确认同一隔离实例的稳定状态，未输出面板资料")
	}
	if pinOnly {
		line = []byte(subject + "\n")
	}
	n, err := out.Write(line)
	if err != nil || n != len(line) {
		return errors.New("面板资料输出不完整，请勿使用")
	}
	return nil
}
