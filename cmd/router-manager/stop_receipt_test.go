package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fixtureRun  = "f30b99b0-b3b0-4770-95d1-90bafec0a245"
	fixtureStop = "e98d40dd-ed29-4789-863f-f5e0ef10ce16"
)

func fixtureLaunch(t *testing.T) (string, string) {
	t.Helper()
	state := filepath.Join(t.TempDir(), ".manager")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	birth := strings.Fields(string(stat)[strings.LastIndexByte(string(stat), ')')+1:])[19]
	instance := fmt.Sprintf("%s %s %d %s", strings.TrimSpace(string(boot)), fixtureRun, os.Getpid(), birth)
	return state, instance
}

func setLifecycle(t *testing.T, state, line string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(state, "lifecycle"), []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestFPKLaunchIdentity(t *testing.T) {
	state, instance := fixtureLaunch(t)
	setLifecycle(t, state, "launch "+instance)
	if err := validateLaunch(state, instance); err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		parts := strings.Split(instance, " ")
		parts[i] = []string{fixtureStop, "invalid", "1", "0"}[i]
		wrong := strings.Join(parts, " ")
		setLifecycle(t, state, "launch "+wrong)
		if validateLaunch(state, wrong) == nil {
			t.Fatalf("accepted wrong field %d", i)
		}
	}
	setLifecycle(t, state, "active "+instance)
	if validateLaunch(state, instance) == nil {
		t.Fatal("accepted an already active launch")
	}
}

func TestFPKRequestIntegrity(t *testing.T) {
	state, instance := fixtureLaunch(t)
	request := "stop " + instance + " " + fixtureStop
	for _, line := range []string{"", "active " + instance, request + " ", request + "\n", request + "\x00", "stop " + instance + " nope", strings.Replace(request, fixtureRun, fixtureStop, 1)} {
		setLifecycle(t, state, line)
		if _, err := readStopRequest(state, instance); err == nil {
			t.Fatalf("accepted malformed %q", line)
		}
	}
	setLifecycle(t, state, request)
	if _, err := readStopRequest(state, instance); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := readStopRequest(state, instance); err == nil {
		t.Fatal("accepted an exposed state directory")
	}
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(state, "lifecycle"), filepath.Join(state, "extra")); err != nil {
		t.Fatal(err)
	}
	if _, err := readStopRequest(state, instance); err == nil {
		t.Fatal("accepted hard-linked lifecycle")
	}
	if err := writeReceipt(state, "failed "+instance+" "+fixtureStop); err != nil {
		t.Fatal(err)
	}
	if err := writeReceipt(state, "ok "+instance+" "+fixtureStop); err == nil {
		t.Fatal("overwrote previous receipt")
	}
}

// Exercise the real shutdown and waitJobs paths without opening any socket.
type receiptListener struct {
	ready, closed chan struct{}
	once          sync.Once
}

func (l *receiptListener) Accept() (net.Conn, error) {
	close(l.ready)
	<-l.closed
	return nil, net.ErrClosed
}
func (l *receiptListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *receiptListener) Addr() net.Addr { return &net.UnixAddr{Name: "receipt-fixture", Net: "unix"} }

func TestFPKDrainReceipt(t *testing.T) {
	for _, tc := range []struct {
		name           string
		wrong, timeout bool
		expected       string
	}{
		{"success", false, false, "ok "}, {"timeout", false, true, "failed "}, {"stale-run", true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, instance := fixtureLaunch(t)
			request := instance + " " + fixtureStop
			line := "stop " + request
			if tc.wrong {
				line = strings.Replace(line, fixtureRun, fixtureStop, 1)
			}
			setLifecycle(t, state, line)
			l := &receiptListener{ready: make(chan struct{}), closed: make(chan struct{})}
			defer l.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			job, stopping := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- serveFPK(ctx, l, http.NotFoundHandler(), func() []<-chan struct{} { close(stopping); return []<-chan struct{}{job} }, filepath.Dir(state), instance)
			}()
			select {
			case <-l.ready:
			case <-time.After(2 * time.Second):
				t.Fatal("not serving")
			}
			cancel()
			select {
			case <-stopping:
			case <-time.After(2 * time.Second):
				t.Fatal("not stopping")
			}
			ack := filepath.Join(state, "stop.ack")
			if _, err := os.Stat(ack); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("premature receipt")
			}
			// A replacement request during cleanup must not be acknowledged.
			setLifecycle(t, state, "stop "+instance+" "+fixtureRun)
			if !tc.timeout {
				close(job)
			}
			select {
			case err := <-done:
				if (err == nil) != (tc.expected == "ok ") {
					t.Fatalf("unexpected shutdown result: %v", err)
				}
				if tc.timeout && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			case <-time.After(7 * time.Second):
				t.Fatal("hung drain")
			}
			data, err := os.ReadFile(ack)
			if tc.expected == "" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("receipt for stale run")
				}
			} else if err != nil || string(data) != tc.expected+request+"\n" {
				t.Fatalf("receipt: %q %v", data, err)
			}
		})
	}
}
