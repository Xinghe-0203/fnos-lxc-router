package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestShutdownUnblocksStalledRequestAndWaitsForCleanup(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stalled, cleaned := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		defer close(cleaned)
		data := make([]byte, 2)
		if _, err := io.ReadFull(r.Body, data); err != nil {
			t.Error(err)
			close(stalled)
			return
		}
		close(stalled)
		if _, err := io.ReadFull(r.Body, data); err == nil || r.Context().Err() == nil {
			t.Error("shutdown did not cancel and unblock the request")
		}
	})
	server := make(chan error, 1)
	go func() { server <- serveManager(ctx, listener, handler, nil) }()
	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := fmt.Fprint(conn, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nab"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled:
	case <-time.After(3 * time.Second):
		t.Fatal("client upload never reached the handler")
	}
	var incomplete []net.Conn
	for _, header := range []string{"", "GET / HTTP/1.1\r\nHost: loc"} {
		peer, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		if _, err := io.WriteString(peer, header); err != nil {
			t.Fatal(err)
		}
		incomplete = append(incomplete, peer)
	}
	// Complete a later request so the listener has accepted both earlier
	// connections; neither earlier one has reached the handler.
	client := &http.Client{Timeout: 2 * time.Second}
	barrier, err := client.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = barrier.Body.Close()
	cancel()
	select {
	case err := <-server:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("HTTP server didn't finish draining")
	}
	select {
	case <-cleaned:
	default:
		t.Fatal("server returned before the handler cleaned up")
	}
	for _, peer := range incomplete {
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		if _, err := peer.Read(b[:]); err == nil {
			t.Fatal("incomplete connection remained open")
		} else if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("incomplete connection was not closed promptly")
		}
	}
}

func TestShutdownCancelsAndWaitsForBackgroundTask(t *testing.T) {
	root := t.TempDir()
	manager, err := NewServer(Config{Root: root, Key: strings.Repeat("x", 32)})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	created := make(chan error, 1)
	canceled := make(chan struct{})
	cleanup := make(chan struct{}, 1)
	defer func() {
		select {
		case cleanup <- struct{}{}:
		default:
		}
	}()
	dir := filepath.Join(root, "downloads")
	working := filepath.Join(dir, "active.part")
	other := filepath.Join(dir, "previous.part")
	if err := os.WriteFile(other, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	j, err := manager.launch("fixture", func(ctx context.Context, _ *Job) (string, error) {
		err := os.WriteFile(working, []byte("staged"), 0600)
		created <- err
		if err != nil {
			return "", err
		}
		defer os.Remove(working)
		<-ctx.Done()
		close(canceled)
		<-cleanup
		return "", ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	server := make(chan error, 1)
	go func() { server <- serveManager(ctx, listener, manager, manager.stopJobs) }()
	if err := <-created; err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("background task wasn't canceled")
	}
	if _, err := manager.launch("late", func(context.Context, *Job) (string, error) {
		t.Error("a new job ran during shutdown")
		return "", nil
	}); err == nil {
		t.Fatal("a new job was accepted during shutdown")
	}
	select {
	case <-server:
		t.Fatal("server shut down before background cleanup")
	default:
	}
	cleanup <- struct{}{}
	select {
	case err := <-server:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server didn't finish")
	}
	if _, err := os.Stat(working); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the active task left a partial file")
	}
	if got, err := os.ReadFile(other); err != nil || string(got) != "previous" {
		t.Fatal("an unrelated partial was changed")
	}
	if job, ok := manager.jobInfo(j.ID); !ok || job.Status != "failed" {
		t.Fatal("didn't record canceled task")
	}
}
