package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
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
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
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
	go func() { server <- serveManager(ctx, listener, handler) }()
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
}
