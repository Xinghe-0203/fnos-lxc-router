package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"fnos-router/internal/lxcportable"
)

// Match the privileged path substitute used by the other operator tests.
// The real lease and archive scanner boundaries are tested in lxcportable.
func (s model) MeasureStopped(ctx context.Context, src lxcportable.Source, id string) (int64, error) {
	var n int64
	err := src.WithStoppedIdentity(ctx, id, func(_ string, _ [32]byte, _ uint64) error {
		b, _, _ := fixtureTar(s.t, s.payload, s.sourcePair...)
		n = int64(len(b))
		if n > s.MaxTarBytes {
			return lxcportable.ErrLimit
		}
		if s.badMeasurement {
			n++
		}
		return nil
	})
	return n, err
}
func TestMeasureExportNoSecretsOrApproval(t *testing.T) {
	x := base(t, "export")
	must(t, os.Remove(x.path("source.key")))
	var out bytes.Buffer
	must(t, x.runTo("measure-export", &out))
	raw, _, _ := fixtureTar(t, x.payload)
	n := int64(len(raw))
	want := capacity{"size-only", n, 2*n + 8192 + (64 << 20)}
	if !bytes.Equal(out.Bytes(), encode(want)) || x.controller.inspect != 1 || x.controller.lock != 1 || x.controller.stage != 0 || x.controller.receiver != 0 {
		t.Fatal("incorrect size-only response or touched receiver")
	}
	if x.do("review-export") == nil || x.do("export") == nil {
		t.Fatal("measurement replaced approval or key")
	}
	for _, f := range []string{".pending", ticket + ".allow", ticket + ".part", ticket + ".review", ticket + ".receipt", ticket + ".cold"} {
		x.absent(f)
	}
	items, err := os.ReadDir(x.path("spool"))
	must(t, err)
	if len(items) != 0 {
		t.Fatal("measurement left private data")
	}
}

func TestMeasureExportStopsEarly(t *testing.T) {
	if known([]string{"measure-export", "--force"}) {
		t.Fatal("extra arguments accepted")
	}
	for _, name := range []string{"cap", "bad-size", "running", "stale", "changed", "pending", "old-approval", "foreign", "wrong-operation", "wrong-version", "no-output", "short-write"} {
		t.Run(name, func(t *testing.T) {
			x := base(t, "export")
			var out bytes.Buffer
			var w io.Writer = &out
			switch name {
			case "cap":
				x.req.Limit = 1024
				x.write("request.json", encode(x.req))
			case "bad-size":
				x.badMeasurement = true
			case "running":
				x.controller.e.State = "running"
			case "stale":
				x.controller.drift = true
			case "changed":
				x.controller.onLease = func() { x.write("request.json", encode(x.req)) }
			case "pending":
				x.write(".pending", []byte("pending"))
			case "old-approval":
				x.write(ticket+".allow", []byte("approved"))
			case "foreign":
				x.req.Host = sum([]byte("not this host"))
				x.write("request.json", encode(x.req))
			case "wrong-operation":
				x = base(t, "restore")
			case "wrong-version":
				x = sourceFixture(t)
			case "no-output":
				w = nil
			case "short-write":
				w = dropCapacity{}
			}
			err := x.runTo("measure-export", w)
			if err == nil || out.Len() != 0 || (name == "cap" && !errors.Is(err, limitExceeded)) {
				t.Fatal("measurement was not rejected", err)
			}
			for _, f := range []string{ticket + ".review", ticket + ".receipt", ticket + ".cold", ticket + ".part"} {
				x.absent(f)
			}
			if name != "pending" {
				x.absent(".pending")
			}
		})
	}
}

type dropCapacity struct{}

func (dropCapacity) Write(p []byte) (int, error) { return len(p) - 1, nil }
