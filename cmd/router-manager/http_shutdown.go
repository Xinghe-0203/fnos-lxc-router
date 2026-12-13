package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

func serveManager(ctx context.Context, listener net.Listener, handler http.Handler) error {
	srv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler:           deadlineOnShutdown(ctx, handler),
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
		drainErr := srv.Shutdown(drain)
		if drainErr != nil {
			_ = srv.Close()
		}
		err := <-done
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		return errors.Join(err, drainErr)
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
