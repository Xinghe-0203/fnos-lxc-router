package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcseed"
)

// All tests use an in-memory operator and lease. No real terminal, root,
// LXC call, filesystem outside test data, network or process is involved.
type simulated struct {
	t                                          *testing.T
	fault                                      string
	now                                        time.Time
	req                                        lxcseed.Request
	recipe                                     lxcseed.Recipe
	stamp, dest                                [32]byte
	log                                        strings.Builder
	live                                       bool
	asked, attempted, leased, written, checked int
}

var privateFailure = errors.New("private host details should never appear")

func newSim(t *testing.T, fault string) (*simulated, command) {
	n := guest.Network{MAC: "02:ab:cd:10:20:30", AddressMode: "dhcp"}
	s := &simulated{
		t: t, fault: fault, now: time.Now(), live: true, stamp: [32]byte{1}, dest: [32]byte{2},
		req: lxcseed.Request{UIDBase: 131072, GIDBase: 262144, Network: n},
		recipe: lxcseed.Recipe{
			Schema: "fnos-router/lxcseed/openwrt-25.12.6-x86-64/v2", Artifact: "openwrt-rootfs-x86-64",
			UIDBase: 131072, GIDBase: 262144, MAC: n.MAC, AddressMode: n.AddressMode,
			SourceSHA256: lxcseed.SourceSHA256, Derived: lxcseed.Inventory{SHA256: strings.Repeat("a", 64)},
		},
	}
	nonce := bytes.Repeat([]byte{0xab}, 12)
	switch fault {
	case "random-short":
		nonce = nonce[:11]
	case "zero-token":
		nonce = make([]byte, 12)
	case "not-foreground":
		s.live = false
	case "empty-stamp":
		s.stamp = [32]byte{}
	case "empty-receiver":
		s.dest = [32]byte{}
	}
	c := command{host: s, term: s, random: bytes.NewReader(nonce), now: func() time.Time { return s.now },
		load: func() (lxcseed.Request, [32]byte, error) {
			if fault == "manifest" {
				return lxcseed.Request{}, [32]byte{}, privateFailure
			}
			return s.req, s.stamp, nil
		},
		inspect: func(context.Context, lxcseed.Request) (lxcseed.Recipe, error) {
			p := s.recipe
			switch fault {
			case "seed":
				return lxcseed.Recipe{}, privateFailure
			case "raw-pin":
				p.SourceSHA256 = strings.Repeat("b", 64)
			case "uid":
				p.UIDBase++
			case "gid":
				p.GIDBase++
			case "mac":
				p.MAC = "different"
			case "mode":
				p.AddressMode = "static"
			case "address":
				p.Address = "different"
			case "gateway":
				p.Gateway = "different"
			case "dns":
				p.DNS[0] = "1.1.1.1"
			case "schema":
				p.Schema = "unknown"
			case "legacy":
				p.Schema = "fnos-router/lxcseed/openwrt-25.12.6-x86-64/v1"
			case "receiver-drift":
				s.dest[0]++
			case "stale-at-review":
				s.stamp[0]++
			}
			return p, nil
		},
		prepare: func(ctx context.Context, native lxcseed.Native, r lxcseed.Request, d string) (lxcseed.Recipe, error) {
			s.attempted++
			if d != s.recipe.Fingerprint() || d == lxcseed.SourceSHA256 {
				t.Fatal("unapproved binding")
			}
			switch fault {
			case "skip-lease":
				return s.recipe, nil
			case "late-dispatch":
				s.now = s.now.Add(time.Minute)
			case "before-lease":
				s.stamp[0]++
			case "wrong-digest":
				d = lxcseed.SourceSHA256
			case "wrong-mapping":
				r.UIDBase++
			}
			err := native.WithPreparedMapping(ctx, d, r.UIDBase, r.GIDBase, func(root string) error {
				if root != "simulated-private-root" {
					t.Fatal("unexpected staging input")
				}
				s.written++
				switch fault {
				case "write":
					return privateFailure
				case "during-write":
					s.stamp[0]++
				case "disconnect":
					s.live = false
				case "long-write":
					s.now = s.now.Add(90 * time.Second)
				}
				return nil
			})
			if err != nil {
				return lxcseed.Recipe{}, err
			}
			if fault == "wrong-result" {
				return lxcseed.Recipe{}, nil
			}
			return s.recipe, nil
		},
	}
	return s, c
}

func (s *simulated) foreground() bool { return s.live }
func (s *simulated) empty() bool {
	return s.fault != "queued" && !(s.fault == "extra-answer" && s.asked > 0)
}
func (s *simulated) display(ctx context.Context, text string) error {
	if ctx.Err() != nil || !s.live || len(text) > 8192 {
		return privateFailure
	}
	if s.fault == "output" || s.fault == "prompt" && strings.Contains(text, "PREPARE") || s.fault == "lost-receipt" && s.checked > 0 {
		return privateFailure
	}
	s.log.WriteString(text)
	return nil
}
func (s *simulated) answer(ctx context.Context) (string, error) {
	s.asked++
	if _, ok := ctx.Deadline(); !ok {
		s.t.Fatal("unbounded answer")
	}
	token := strings.Repeat("ab", 12)
	pin := s.recipe.Fingerprint()
	if !strings.Contains(s.log.String(), token) || strings.Contains(s.log.String(), pin) {
		s.t.Fatal("token missing or approval echoed")
	}
	switch s.fault {
	case "expired":
		s.now = s.now.Add(time.Minute)
	case "lost-tty":
		s.live = false
	case "stale-input":
		s.stamp[0]++
	case "stale-request":
		s.req.Network.MAC = "02:00:00:00:00:01"
	case "destination":
		s.dest[0]++
	case "raw-approval":
		pin = lxcseed.SourceSHA256
	case "unrelated-pin":
		pin = strings.Repeat("f", 64)
	case "wrong-challenge":
		token = strings.Repeat("cd", 12)
	case "uppercase":
		pin = strings.ToUpper(pin)
	case "extra-space":
		pin += " "
	case "blank":
		return "", nil
	case "yes":
		return "yes", nil
	case "read-error":
		return "", privateFailure
	}
	return "PREPARE " + pin + " " + token, nil
}

func (s *simulated) Receiver(_ context.Context, u, g uint32) ([32]byte, error) {
	if u != s.req.UIDBase || g != s.req.GIDBase {
		s.t.Fatal("receiver mapping mismatch")
	}
	if s.fault == "receiver" {
		return [32]byte{}, privateFailure
	}
	return s.dest, nil
}
func (s *simulated) WithReviewedMapping(ctx context.Context, d string, u, g uint32, want [32]byte, fn func(string) error) error {
	s.leased++
	if ctx.Err() != nil || s.dest != want || s.fault == "mapping-unavailable" || s.fault == "exists" {
		return privateFailure
	}
	if d != s.recipe.Fingerprint() || u != s.recipe.UIDBase || g != s.recipe.GIDBase {
		s.t.Fatal("wrong lease")
	}
	switch s.fault {
	case "lease-expired":
		s.now = s.now.Add(time.Minute)
	case "lease-stale":
		s.stamp[0]++
	case "omitted-callback":
		return nil
	}
	if e := fn("simulated-private-root"); e != nil {
		return e
	}
	if s.fault == "double-callback" {
		return fn("simulated-private-root")
	}
	if s.fault == "postcheck" {
		return privateFailure
	}
	return nil
}
func (s *simulated) CheckPrepared(_ context.Context, d string, u, g uint32) (lxclocal.Prepared, error) {
	s.checked++
	out := lxclocal.Prepared{RootfsSHA256: d, Identity: [32]byte{3}, Receiver: s.dest, Mapping: lxclocal.Mapping{UIDBase: u, GIDBase: g}}
	switch s.fault {
	case "readback":
		return lxclocal.Prepared{}, privateFailure
	case "readback-source":
		out.RootfsSHA256 = lxcseed.SourceSHA256
	case "readback-identity":
		out.Identity = [32]byte{}
	case "readback-target":
		out.Receiver[0]++
	case "readback-uid":
		out.Mapping.UIDBase++
	case "readback-gid":
		out.Mapping.GIDBase++
	case "readback-stale":
		s.stamp[0]++
	}
	return out, nil
}

func TestCommandIsPrepareOnly(t *testing.T) {
	for _, args := range [][]string{nil, {""}, {"start"}, {"create"}, {"restore"}, {"inspect", "extra"}, {"prepare", "--yes"}, {"prepare", "/tmp/input"}, {"verify", lxcseed.SourceSHA256}, {"--root=/tmp"}, {"prepare\\n"}} {
		if known(args) || execute(args) != denied {
			t.Fatal("accepted arbitrary action")
		}
	}
	if os.Geteuid() != 0 && execute([]string{"inspect"}) != denied {
		t.Fatal("unprivileged execution")
	}
	for _, verb := range []string{"inspect", "prepare", "verify"} {
		t.Run(verb, func(t *testing.T) {
			s, c := newSim(t, "")
			if err := c.run(context.Background(), []string{verb}); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(s.log.String(), s.recipe.Fingerprint()) || !strings.Contains(s.log.String(), fmt.Sprintf("%x", s.dest)) {
				t.Fatal("missing local review")
			}
			if !strings.Contains(s.log.String(), "配方 v2 不启用 sysntpd") ||
				(verb == "prepare" && !strings.Contains(s.log.String(), "全部 4 项变化")) {
				t.Fatal("missing v2 review notice")
			}
			wantWrites := 0
			if verb == "prepare" {
				wantWrites = 1
			}
			wantCheck := 1
			if verb == "inspect" {
				wantCheck = 0
			}
			if s.asked != wantWrites || s.attempted != wantWrites || s.written != wantWrites || s.leased != wantWrites || s.checked != wantCheck {
				t.Fatal("wrong action counts")
			}
		})
	}
}

func TestRejectionDoesNotStage(t *testing.T) {
	for _, kind := range strings.Fields("not-foreground empty-stamp empty-receiver manifest receiver seed raw-pin uid gid mac mode address gateway dns schema legacy receiver-drift stale-at-review output queued prompt expired lost-tty stale-input stale-request destination raw-approval unrelated-pin wrong-challenge uppercase extra-space blank yes read-error extra-answer random-short zero-token skip-lease late-dispatch before-lease wrong-digest wrong-mapping mapping-unavailable exists lease-expired lease-stale omitted-callback") {
		t.Run(kind, func(t *testing.T) {
			s, c := newSim(t, kind)
			err := c.run(context.Background(), []string{"prepare"})
			if err != denied || s.written != 0 || s.checked != 0 || strings.Contains(s.log.String(), privateFailure.Error()) {
				t.Fatalf("untrusted request reached publication: error=%v writes=%d", err, s.written)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, c := newSim(t, "")
	if c.run(ctx, []string{"prepare"}) != denied || s.asked != 0 || s.attempted != 0 {
		t.Fatal("ignored cancellation")
	}
}

func TestFailuresAfterAdmissionNeverClaimCompletion(t *testing.T) {
	for _, kind := range strings.Fields("write during-write disconnect double-callback postcheck wrong-result readback readback-source readback-identity readback-target readback-uid readback-gid readback-stale lost-receipt") {
		t.Run(kind, func(t *testing.T) {
			s, c := newSim(t, kind)
			e := c.run(context.Background(), []string{"prepare"})
			if e != uncertain || s.written != 1 || s.attempted != 1 || s.checked > 1 ||
				strings.Contains(s.log.String(), "已独立回读") || strings.Contains(s.log.String(), privateFailure.Error()) {
				t.Fatal("false success or retry", e)
			}
		})
	}
	// The 60-second deadline limits entry, not a write already admitted.
	s, c := newSim(t, "long-write")
	if e := c.run(context.Background(), []string{"prepare"}); e != nil || s.checked != 1 {
		t.Fatal("lost verified completion", e)
	}
}

func TestBoundedCanonicalAnswer(t *testing.T) {
	v, e := oneAnswer([]byte("PREPARE test challenge\n"))
	if e != nil || v != "PREPARE test challenge" {
		t.Fatal(e)
	}
	for _, data := range []string{"", "\n", "not-terminated", "hidden\x00suffix\n", "a\r\n", "one\ntwo\n", strings.Repeat("x", 128) + "\n"} {
		if _, e := oneAnswer([]byte(data)); e == nil {
			t.Fatal("invalid terminal answer")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if wait(ctx) != denied {
		t.Fatal("interrupt ignored")
	}
}
