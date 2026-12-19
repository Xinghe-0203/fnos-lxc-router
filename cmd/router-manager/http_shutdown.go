package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

func serveManager(ctx context.Context, listener net.Listener, handler http.Handler, stopJobs func() []<-chan struct{}) error {
	initial := newInitialConnections()
	srv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler:           deadlineOnShutdown(ctx, handler),
		ConnState:         initial.observe,
		ReadHeaderTimeout: 6 * time.Second,
		IdleTimeout:       45 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// Serving can stop before individual handlers have released their
		// temporary files. Wait for shutdown, not just listener closure.
		initial.closeOnShutdown()
		var jobs []<-chan struct{}
		if stopJobs != nil {
			jobs = stopJobs()
		}
		drainErr := srv.Shutdown(drain)
		if drainErr != nil {
			_ = srv.Close()
		}
		err := <-done
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		return errors.Join(err, drainErr, waitJobs(drain, jobs))
	}
}

func waitJobs(ctx context.Context, jobs []<-chan struct{}) error {
	for _, job := range jobs {
		select {
		case <-job:
		case <-ctx.Done():
			// If the cleanup raced the deadline, prefer its observed result.
			select {
			case <-job:
			default:
				return ctx.Err()
			}
		}
	}
	return nil
}

type initialConnections struct {
	mu      sync.Mutex
	waiting map[net.Conn]struct{}
	closing bool
}

func newInitialConnections() *initialConnections {
	return &initialConnections{waiting: make(map[net.Conn]struct{})}
}

func (s *initialConnections) observe(c net.Conn, state http.ConnState) {
	s.mu.Lock()
	if state != http.StateNew {
		delete(s.waiting, c)
		s.mu.Unlock()
		return
	}
	closing := s.closing
	if !closing {
		s.waiting[c] = struct{}{}
	}
	s.mu.Unlock()
	if closing {
		_ = c.Close()
	}
}

// Preconnected clients may not have sent a complete header yet. They never
// reached the handler and cannot have a partial import to retain or clean up.
func (s *initialConnections) closeOnShutdown() {
	s.mu.Lock()
	s.closing = true
	waiting := s.waiting
	s.waiting = nil
	s.mu.Unlock()
	for c := range waiting {
		_ = c.Close()
	}
}

// Cancelling the request context alone doesn't unblock a handler awaiting
// further bytes from a stalled HTTP peer. Interrupt its transport too.
// Never sweep stale files: an active handler cleans up only its own work.
func deadlineOnShutdown(ctx context.Context, handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			return
		}
		control := http.NewResponseController(w)
		done := make(chan struct{})
		disarm := context.AfterFunc(ctx, func() {
			defer close(done)
			at := time.Now()
			_ = control.SetReadDeadline(at)
			_ = control.SetWriteDeadline(at)
		})
		defer func() {
			if !disarm() {
				<-done
			}
		}()
		handler.ServeHTTP(w, r)
	})
}
