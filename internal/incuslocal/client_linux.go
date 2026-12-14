package incuslocal

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Client serializes local operations and quarantines indeterminate mutations.
// The helper must also keep an exclusive lock and durable pending flag across
// processes and restarts. Reconstructing a Client is not reconciliation.
type Client struct {
	mu        sync.Mutex
	transport http.RoundTripper
	pending   map[string]bool
}

// New uses only the root-owned system socket. Never grant the panel account
// access to it. This constructor neither opens the socket nor installs Incus.
func New() *Client {
	return &Client{
		transport: &http.Transport{
			DialContext: dialLocal, MaxResponseHeaderBytes: 32768,
			DisableKeepAlives: true, DisableCompression: true,
		},
		pending: make(map[string]bool),
	}
}

// CheckCreate runs only the read-side checks for a fresh reservation. It
// neither allocates a guest nor authorizes a later write: CreateOffline
// still repeats all checks after the journal has recorded the intent.
func (c *Client) CheckCreate(ctx context.Context, r Record) error {
	_, err := c.run(ctx, r, "check-create")
	return err
}

// CreateOffline creates a stopped persistent container from an already
// verified local image. It never starts, deletes or replaces an instance.
func (c *Client) CreateOffline(ctx context.Context, r Record) (Status, error) {
	return c.run(ctx, r, "create")
}

// Inspect may verify an unbound reservation after an uncertain create. It
// does not adopt an instance, clear a pending mutation, or modify anything.
func (c *Client) Inspect(ctx context.Context, r Record) (Status, error) {
	return c.run(ctx, r, "inspect")
}

// StartOffline accepts only a fully stopped, bound, networkless container.
func (c *Client) StartOffline(ctx context.Context, r Record) (Status, error) {
	return c.run(ctx, r, "start")
}

// Stop requests a graceful shutdown only. It never falls back to a forced
// stop. A verified stopped container is a no-op.
func (c *Client) Stop(ctx context.Context, r Record) (Status, error) {
	return c.run(ctx, r, "stop")
}

type state struct {
	Code    int    `json:"status_code"`
	PID     *int64 `json:"pid"`
	Network map[string]struct {
		Type string `json:"type"`
		Host string `json:"host_name"`
	} `json:"network"`
}

// observe validates both the effective configuration and the actual state.
// Only ErrIsolation can be returned with an otherwise verified running status,
// so the helper can still perform a graceful stop in that specific case.
func (c *Client) observe(ctx context.Context, r Record, arch string) (Status, error) {
	var inst instance
	path := "/instances/" + r.Name()
	if err := c.read(ctx, path, &inst); err != nil {
		return Status{}, err
	}
	if err := inst.verify(r, arch); err != nil {
		return Status{}, err
	}
	var live state
	if err := c.read(ctx, path+"/state", &live); err != nil {
		return Status{}, err
	}
	if live.PID == nil || live.Code != inst.Code {
		return Status{}, ErrState
	}
	s := Status{ID: r.ID, Name: r.Name(), UUID: inst.Config["volatile.uuid"], Arch: arch}
	switch live.Code {
	case 102:
		if *live.PID != 0 || len(live.Network) != 0 {
			return Status{}, ErrState
		}
		s.State = "stopped"
	case 103, 113: // Running or Ready.
		if *live.PID <= 1 {
			return Status{}, ErrState
		}
		s.State = "running"
		lo := live.Network["lo"]
		if len(live.Network) != 1 || lo.Type != "loopback" || lo.Host != "" {
			return s, ErrIsolation
		}
	default:
		return Status{}, ErrState
	}
	return s, nil
}

func (c *Client) run(ctx context.Context, r Record, action string) (result Status, err error) {
	creating := action == "create" || action == "check-create"
	if r.Validate() != nil || creating && r.UUID != "" || (action == "start" || action == "stop") && r.UUID == "" {
		return Status{}, ErrRecord
	}
	if !c.mu.TryLock() {
		return Status{}, ErrBusy
	}
	defer c.mu.Unlock()
	if c.transport == nil || c.pending == nil {
		return Status{}, ErrUnavailable
	}
	if action != "inspect" && c.pending[r.ID] {
		return Status{}, ErrUncertain
	}
	defer func() {
		if errors.Is(err, ErrUncertain) {
			c.pending[r.ID] = true
		}
	}()
	if err := ctx.Err(); err != nil {
		return Status{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	arch, err := c.verifyBackend(ctx)
	if err != nil {
		return Status{}, err
	}
	if creating {
		if err := c.checkCreate(ctx, r, arch); err != nil {
			return Status{}, err
		}
		if action == "check-create" {
			return Status{}, nil
		}
		if err := c.mutate(ctx, http.MethodPost, "/instances", r.createBody(), r); err != nil {
			return Status{}, err
		}
		return c.confirm(ctx, r, arch, "stopped")
	}
	if action == "start" {
		if err := c.checkPool(ctx, r); err != nil {
			return Status{}, err
		}
	}
	before, err := c.observe(ctx, r, arch)
	if err != nil && !(action == "stop" && errors.Is(err, ErrIsolation)) {
		return Status{}, err
	}
	switch action {
	case "inspect":
		return before, nil
	case "stop":
		if before.State == "stopped" {
			return before, nil
		}
		return c.shutdown(ctx, r, arch)
	case "start":
		if before.State != "stopped" {
			return Status{}, ErrState
		}
		if err := c.change(ctx, r, "start"); err != nil {
			return Status{}, err
		}
		status, err := c.confirm(ctx, r, arch, "running")
		if errors.Is(err, ErrIsolation) {
			return c.rollback(ctx, r, arch)
		}
		return status, err
	default:
		return Status{}, ErrRecord
	}
}

func (c *Client) change(ctx context.Context, r Record, action string) error {
	// In Incus a zero timeout can force an immediate stop even if force=false.
	body := map[string]any{"action": action, "timeout": 30, "force": false, "stateful": false}
	return c.mutate(ctx, http.MethodPut, "/instances/"+r.Name()+"/state", body, r)
}

// A successful operation ID is not the same as a verified instance. After
// any accepted mutation, treat a failed read-back as an unresolved result.
func (c *Client) confirm(ctx context.Context, r Record, arch, want string) (Status, error) {
	current, err := c.verifyBackend(ctx)
	if err != nil || current != arch {
		return Status{}, errors.Join(ErrUncertain, err)
	}
	s, err := c.observe(ctx, r, arch)
	if err != nil {
		return Status{}, errors.Join(ErrUncertain, err)
	}
	if s.State != want {
		return Status{}, errors.Join(ErrUncertain, ErrState)
	}
	return s, nil
}

func (c *Client) shutdown(ctx context.Context, r Record, arch string) (Status, error) {
	if err := c.change(ctx, r, "stop"); err != nil {
		return Status{}, err
	}
	return c.confirm(ctx, r, arch, "stopped")
}

// Only a completed start followed by a positively identified running guest
// with unverified isolation may be compensated. Re-check identity first;
// never change a replaced instance or replay an uncertain start or stop.
func (c *Client) rollback(ctx context.Context, r Record, arch string) (Status, error) {
	current, err := c.verifyBackend(ctx)
	if err != nil || current != arch {
		return Status{}, errors.Join(ErrUncertain, ErrIsolation, err)
	}
	s, err := c.observe(ctx, r, arch)
	if err != nil && !errors.Is(err, ErrIsolation) {
		return Status{}, errors.Join(ErrUncertain, ErrIsolation, err)
	}
	if s.State == "running" {
		s, err = c.shutdown(ctx, r, arch)
		if err != nil {
			return Status{}, errors.Join(ErrUncertain, ErrIsolation, err)
		}
	}
	return s, errors.Join(ErrRolledBack, ErrIsolation)
}
