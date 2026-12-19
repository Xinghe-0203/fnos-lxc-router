package lxcnic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

const testID = "b6e28606d640467980c78f07c7a8330a"

type lease struct {
	root                          string
	id                            [32]byte
	rev                           uint64
	active, skip, duplicate, held bool
	postFailsAt                   int
	calls                         int
}

func (s *lease) WithStoppedIdentity(ctx context.Context, id string, fn func(string, [32]byte, uint64) error) error {
	if s.active || s.held {
		return errors.New("private runtime detail")
	}
	s.calls++
	if s.skip {
		return nil
	}
	s.held = true
	defer func() { s.held = false }()
	if err := fn(s.root, s.id, s.rev); err != nil {
		return err
	}
	if s.duplicate {
		_ = fn(s.root, s.id, s.rev)
	}
	if s.calls == s.postFailsAt {
		return errors.New("no settled state")
	}
	return nil
}

func request() Request {
	return Request{ID: testID, Bridge: "fnlab0", AccessVLAN: 88, MAC: "02:01:02:03:04:05", AddressMode: "static",
		Address: "10.77.88.2/24", Gateway: "10.77.88.1", DNS: [3]string{"10.77.88.1"}}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func approve(_ context.Context, r Review) (Consent, error) {
	return Consent{r.Challenge, true, true, true, true}, nil
}

func guestFiles(t *testing.T, l *lease, r Request) {
	t.Helper()
	n, err := r.network()
	check(t, err)
	network, dhcp, err := guest.InitialLAN(n)
	check(t, err)
	for name, data := range map[string]string{"network": network, "dhcp": dhcp} {
		check(t, os.WriteFile(filepath.Join(l.root, "etc/config", name), []byte(data), 0600))
	}
}

func fixture(t *testing.T) (*Manager, *lease, Request) {
	t.Helper()
	r := request()
	base := t.TempDir()
	check(t, os.Chmod(base, 0700))
	l := &lease{root: filepath.Join(base, "runtime-guest-262144", testID), id: [32]byte{1}, rev: 4}
	check(t, os.MkdirAll(filepath.Join(l.root, "etc/config"), 0700))
	guestFiles(t, l, r)
	check(t, os.MkdirAll(filepath.Join(base, "instances", testID), 0700))
	check(t, os.WriteFile(filepath.Join(base, "instances", testID, "config"), []byte("lxc.net.0.type = empty\n"), 0600))
	dir := filepath.Join(base, "nic")
	check(t, os.Mkdir(dir, 0700))
	m := New(l)
	m.store = storage{dir: dir, owner: uint32(os.Geteuid())}
	m.observe = func(ctx context.Context, bridge string, n guest.Network) (lxcprobe.SelectedBridge, error) {
		if !l.held || ctx.Err() != nil || guest.Validate(n) != nil {
			t.Fatal("observation outside valid lease")
		}
		return lxcprobe.SelectedBridge{Name: bridge, IfIndex: 7, MTU: 1500, Fingerprint: [32]byte{99}}, nil
	}
	return m, l, r
}

func noFiles(t *testing.T, m *Manager) {
	t.Helper()
	names, err := os.ReadDir(m.store.dir)
	if err != nil || len(names) != 0 {
		t.Fatal("unexpected mutation", names, err)
	}
}

func TestStageRoundTrip(t *testing.T) {
	for _, mode := range []string{"static", "dhcp"} {
		t.Run(mode, func(t *testing.T) {
			m, l, r := fixture(t)
			if mode == "dhcp" {
				r.AddressMode, r.Address, r.Gateway, r.DNS = "dhcp", "", "", [3]string{}
				guestFiles(t, l, r)
			}
			var asked int
			got, err := m.Stage(t.Context(), r, func(ctx context.Context, v Review) (Consent, error) {
				asked++
				if l.held || v.Request != r || v.Identity != l.id || v.Revision != l.rev || v.Anchor.Name != r.Bridge || v.Challenge == ([32]byte{}) {
					t.Fatal(v)
				}
				d, err := m.store.lock()
				check(t, err)
				d.close()
				return approve(ctx, v)
			})
			check(t, err)
			if asked != 1 || l.calls != 2 || got.ID != testID || got.Phase != Staged || got.Revision != 4 || got.Digest == ([32]byte{}) {
				t.Fatal(got)
			}
			copy := *m
			live, err := copy.Current(t.Context(), testID)
			check(t, err)
			if live != got {
				t.Fatal("receipt changed")
			}
			check(t, copy.Recheck(t.Context(), got))
			f := filepath.Join(m.store.dir, testID+".json")
			b, err := os.ReadFile(f)
			check(t, err)
			var envelope envelope
			check(t, json.Unmarshal(b, &envelope))
			const want = "lxc.net.0.type = veth\nlxc.net.0.veth.mode = bridge\nlxc.net.0.link = fnlab0\nlxc.net.0.veth.vlan.id = 88\nlxc.net.0.name = eth0\nlxc.net.0.hwaddr = 02:01:02:03:04:05\n"
			if envelope.Record.Profile.Veth != want || envelope.Digest != got.Digest {
				t.Fatal("wrong stanza")
			}
			if _, err = m.Stage(t.Context(), r, approve); err != ErrConflict {
				t.Fatal("overwrite", err)
			}
			wrong := got
			wrong.Digest[0] ^= 1
			if _, err = m.Withdraw(t.Context(), wrong); err != ErrChanged {
				t.Fatal("wrong target accepted", err)
			}
			m.observe = func(context.Context, string, guest.Network) (lxcprobe.SelectedBridge, error) {
				t.Fatal("withdraw touched network")
				return lxcprobe.SelectedBridge{}, nil
			}
			end, err := m.Withdraw(t.Context(), got)
			check(t, err)
			if end.Phase != Withdrawn || end.Digest == got.Digest || m.Recheck(t.Context(), got) != ErrChanged {
				t.Fatal(end)
			}
			if read, err := m.Current(t.Context(), testID); read != end || err != nil {
				t.Fatal(read, err)
			}
			if _, err = m.Withdraw(t.Context(), got); err != ErrChanged {
				t.Fatal("replayed withdrawal", err)
			}
			next, err := copy.Stage(t.Context(), r, approve)
			check(t, err)
			if next.Digest == got.Digest || next.Digest == end.Digest {
				t.Fatal("reused digest")
			}
			if _, err = copy.Withdraw(t.Context(), got); err != ErrChanged {
				t.Fatal("old withdrawal applied to replacement", err)
			}
			remains, err := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(l.root)), "instances", testID, "config"))
			check(t, err)
			if string(remains) != "lxc.net.0.type = empty\n" {
				t.Fatal("runtime config changed")
			}
			n, _ := r.network()
			check(t, readLAN(l.root, n))
		})
	}
}

func TestInvalidSelectionNeverAcquiresLease(t *testing.T) {
	for name, edit := range map[string]func(*Request){
		"invalid id":          func(r *Request) { r.ID = "../unknown" },
		"zero id":             func(r *Request) { r.ID = strings.Repeat("0", 32) },
		"multiline":           func(r *Request) { r.Bridge = "br\nlxc.net" },
		"bridge option":       func(r *Request) { r.Bridge = "-port" },
		"loopback":            func(r *Request) { r.Bridge = "lo" },
		"no access vlan":      func(r *Request) { r.AccessVLAN = 0 },
		"reserved vlan":       func(r *Request) { r.AccessVLAN = 4095 },
		"unknown MAC":         func(r *Request) { r.MAC = "xx:01:02:03:04:05" },
		"multicast":           func(r *Request) { r.MAC = "03:01:02:03:04:05" },
		"self gateway":        func(r *Request) { r.Gateway = "10.77.88.2" },
		"missing DNS":         func(r *Request) { r.DNS = [3]string{} },
		"hole in DNS":         func(r *Request) { r.DNS[2] = "10.77.88.20" },
		"DHCP with static IP": func(r *Request) { r.AddressMode = "dhcp" },
	} {
		t.Run(name, func(t *testing.T) {
			m, l, r := fixture(t)
			edit(&r)
			if _, err := m.Stage(t.Context(), r, approve); err != ErrInvalid || l.calls != 0 {
				t.Fatal(err)
			}
			noFiles(t, m)
		})
	}
}

func TestDenyNonStoppedOrMissingIdentity(t *testing.T) {
	for name, edit := range map[string]func(*lease){
		"active":                 func(l *lease) { l.active = true },
		"new":                    func(l *lease) { l.rev = 2 },
		"running revision":       func(l *lease) { l.rev = 5 },
		"no identity":            func(l *lease) { l.id = [32]byte{} },
		"missing proof":          func(l *lease) { l.skip = true },
		"reused callback":        func(l *lease) { l.duplicate = true },
		"failed first postcheck": func(l *lease) { l.postFailsAt = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			m, l, r := fixture(t)
			edit(l)
			if _, err := m.Stage(t.Context(), r, func(context.Context, Review) (Consent, error) {
				t.Fatal("no review on invalid target")
				return Consent{}, nil
			}); err != ErrLease {
				t.Fatal(err)
			}
			noFiles(t, m)
		})
	}
}

func TestReviewAndDrift(t *testing.T) {
	for _, name := range []string{"decline", "missing VLAN", "missing reservation", "guest still serving", "no management", "wrong challenge", "cancel", "owner replaced", "store replaced", "root replaced", "revision ABA", "active", "bridge renamed", "bridge replaced", "interface replaced", "new conflict", "guest changed", "withdrawn ABA"} {
		t.Run(name, func(t *testing.T) {
			m, l, r := fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			got, err := m.Stage(ctx, r, func(ctx context.Context, v Review) (Consent, error) {
				accepted, _ := approve(ctx, v)
				switch name {
				case "decline":
					return accepted, errors.New("operator declined privately")
				case "missing VLAN":
					accepted.IsolatedAccessVLAN = false
				case "missing reservation":
					accepted.ReservedIPAndMAC = false
				case "guest still serving":
					accepted.NoGuestDHCPServerRAOrNDP = false
				case "no management":
					accepted.IndependentManagement = false
				case "wrong challenge":
					accepted.Challenge[4]++
				case "cancel":
					cancel()
				case "store replaced":
					check(t, os.Rename(m.store.dir, m.store.dir+".before"))
					check(t, os.Mkdir(m.store.dir, 0700))
				case "root replaced":
					l.root = filepath.Join(filepath.Dir(l.root), strings.Repeat("d", 32))
					check(t, os.MkdirAll(filepath.Join(l.root, "etc/config"), 0700))
					guestFiles(t, l, r)
				case "owner replaced":
					l.id[7]++
				case "revision ABA":
					l.rev += 2
				case "active":
					l.active = true
				case "guest changed":
					check(t, os.WriteFile(filepath.Join(l.root, "etc/config/dhcp"), []byte("changed"), 0600))
				case "withdrawn ABA":
					other, err := m.Stage(t.Context(), r, approve)
					check(t, err)
					_, err = m.Withdraw(t.Context(), other)
					check(t, err)
				default:
					observe := m.observe
					m.observe = func(ctx context.Context, b string, n guest.Network) (lxcprobe.SelectedBridge, error) {
						a, err := observe(ctx, b, n)
						switch name {
						case "bridge renamed":
							a.Name = "other"
						case "bridge replaced":
							a.Fingerprint[5]++
						case "interface replaced":
							a.IfIndex++
						case "new conflict":
							err = errors.New("private address")
						}
						return a, err
					}
				}
				return accepted, nil
			})
			if err == nil || got != (Receipt{}) || strings.Contains(err.Error(), "private") {
				t.Fatal(got, err)
			}
			if name != "withdrawn ABA" {
				noFiles(t, m)
			}
		})
	}
}

func TestUncertainPostcheckKeepsHold(t *testing.T) {
	for _, action := range []string{"stage", "withdraw"} {
		t.Run(action, func(t *testing.T) {
			m, l, r := fixture(t)
			var got Receipt
			var err error
			if action == "stage" {
				l.postFailsAt = 2
				got, err = m.Stage(t.Context(), r, approve)
			} else {
				prior, e := m.Stage(t.Context(), r, approve)
				check(t, e)
				l.postFailsAt = 3
				got, err = m.Withdraw(t.Context(), prior)
			}
			if got != (Receipt{}) || err != ErrPending {
				t.Fatal("unknown result claimed", got, err)
			}
			if _, err = os.Stat(filepath.Join(m.store.dir, ".pending")); err != nil {
				t.Fatal(err)
			}
			if _, err = m.Current(t.Context(), testID); err != ErrPending {
				t.Fatal("missing hold", err)
			}
			if _, err = m.Stage(t.Context(), r, approve); err != ErrPending {
				t.Fatal("unexpected retry", err)
			}
			f := filepath.Join(m.store.dir, testID+".json")
			b, err := os.ReadFile(f)
			if action == "stage" && !os.IsNotExist(err) {
				t.Fatal("published despite postcheck")
			}
			if action == "withdraw" && (!bytes.Contains(b, []byte(Staged)) || bytes.Contains(b, []byte(Withdrawn))) {
				t.Fatal("reported withdrawal")
			}
		})
	}
}

func TestRecheckAndWithdrawal(t *testing.T) {
	m, l, r := fixture(t)
	saved, err := m.Stage(t.Context(), r, approve)
	check(t, err)
	l.active = true
	if _, err := m.Withdraw(t.Context(), saved); err != ErrLease {
		t.Fatal(err)
	}
	l.active = false
	l.rev = 6
	if m.Recheck(t.Context(), saved) != ErrChanged {
		t.Fatal("stale profile applicable")
	}
	l.id[0]++
	if _, err := m.Withdraw(t.Context(), saved); err != ErrChanged {
		t.Fatal("foreign guest accepted")
	}
	l.id[0]--
	check(t, os.WriteFile(filepath.Join(l.root, "etc/config/network"), []byte("administratively changed"), 0600))
	if _, err := m.Withdraw(t.Context(), saved); err != nil {
		t.Fatal("unable to revoke old receipt after ordinary stop", err)
	}
}

func TestNoReusedAddress(t *testing.T) {
	for _, conflict := range []string{"MAC", "IP"} {
		t.Run(conflict, func(t *testing.T) {
			m, l, r := fixture(t)
			_, err := m.Stage(t.Context(), r, approve)
			check(t, err)
			r.ID = strings.Repeat("a", 32)
			if conflict == "MAC" {
				r.Address = "10.77.88.20/24"
			} else {
				r.MAC = "02:01:02:03:04:06"
				r.Address = "10.77.88.2/23"
			}
			l.id[0]++
			l.root = filepath.Join(filepath.Dir(l.root), r.ID)
			check(t, os.MkdirAll(filepath.Join(l.root, "etc/config"), 0700))
			guestFiles(t, l, r)
			if _, err = m.Stage(t.Context(), r, approve); err != ErrConflict {
				t.Fatal(err)
			}
		})
	}
}

func TestGuestFilesMustBeCanonical(t *testing.T) {
	for _, name := range []string{"symlink", "symlink dir", "hardlink", "nonregular", "writable", "changed service", "missing"} {
		t.Run(name, func(t *testing.T) {
			m, l, r := fixture(t)
			config := filepath.Join(l.root, "etc/config")
			p := filepath.Join(config, "dhcp")
			switch name {
			case "symlink":
				check(t, os.Rename(p, p+".original"))
				check(t, os.Symlink("dhcp.original", p))
			case "symlink dir":
				check(t, os.Rename(config, config+".original"))
				check(t, os.Symlink("config.original", config))
			case "hardlink":
				check(t, os.Link(p, p+".link"))
			case "nonregular":
				check(t, os.Rename(p, p+".original"))
				check(t, syscall.Mkfifo(p, 0600))
			case "writable":
				check(t, os.Chmod(p, 0660))
			case "changed service":
				b, err := os.ReadFile(p)
				check(t, err)
				check(t, os.WriteFile(p, bytes.ReplaceAll(b, []byte("ignore '1'"), []byte("ignore '0'")), 0600))
			case "missing":
				check(t, os.Rename(p, p+".absent"))
			}
			if _, err := m.Stage(t.Context(), r, approve); err != ErrLAN {
				t.Fatal(err)
			}
			noFiles(t, m)
		})
	}
}

func TestRejectDamagedPrivateStore(t *testing.T) {
	for _, name := range []string{"wrong mode", "extra field", "repeated key", "bad checksum", "hardlink", "symlink", "bad directory", "unexpected name", "overlong", "pending"} {
		t.Run(name, func(t *testing.T) {
			m, _, r := fixture(t)
			saved, err := m.Stage(t.Context(), r, approve)
			check(t, err)
			path := filepath.Join(m.store.dir, r.ID+".json")
			body, err := os.ReadFile(path)
			check(t, err)
			switch name {
			case "wrong mode":
				check(t, os.Chmod(path, 0644))
			case "extra field":
				check(t, os.WriteFile(path, append([]byte("{\"extra\":1,"), body[1:]...), 0600))
			case "repeated key":
				check(t, os.WriteFile(path, append([]byte("{\"Digest\":[],"), body[1:]...), 0600))
			case "bad checksum":
				check(t, os.WriteFile(path, bytes.Replace(body, []byte("fnlab0"), []byte("fnlab1"), 1), 0600))
			case "hardlink":
				check(t, os.Link(path, filepath.Join(filepath.Dir(m.store.dir), "other")))
			case "symlink":
				target := filepath.Join(filepath.Dir(m.store.dir), "other")
				check(t, os.Rename(path, target))
				check(t, os.Symlink(target, path))
			case "bad directory":
				check(t, os.Chmod(m.store.dir, 0755))
			case "unexpected name":
				check(t, os.WriteFile(filepath.Join(m.store.dir, "whatever"), body, 0600))
			case "overlong":
				check(t, os.WriteFile(path, make([]byte, maxRecord+1), 0600))
			case "pending":
				check(t, os.WriteFile(filepath.Join(m.store.dir, ".publish"), body, 0600))
			}
			e := m.Recheck(t.Context(), saved)
			if e != ErrPrivate && e != ErrPending {
				t.Fatal(e)
			}
		})
	}
}

func TestConcurrentRequests(t *testing.T) {
	m, fixtureLease, r := fixture(t)
	var wg sync.WaitGroup
	var count atomic.Int32
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each manager has independent in-memory state as if it were a
			// separate process. Only the actual on-disk store is shared.
			native := *fixtureLease
			local := *m
			local.native = &native
			local.observe = func(_ context.Context, b string, _ guest.Network) (lxcprobe.SelectedBridge, error) {
				if !native.held {
					t.Error("no stopped lease")
				}
				return lxcprobe.SelectedBridge{Name: b, IfIndex: 7, MTU: 1500, Fingerprint: [32]byte{99}}, nil
			}
			_, err := local.Stage(t.Context(), r, approve)
			switch err {
			case nil:
				count.Add(1)
			case ErrBusy, ErrConflict:
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal(count.Load())
	}
}

func TestNoReplayedReview(t *testing.T) {
	m, _, r := fixture(t)
	var prior Consent
	if _, err := m.Stage(t.Context(), r, func(ctx context.Context, v Review) (Consent, error) {
		prior, _ = approve(ctx, v)
		return Consent{}, nil
	}); err != ErrReview {
		t.Fatal(err)
	}
	if _, err := m.Stage(t.Context(), r, func(_ context.Context, v Review) (Consent, error) {
		if prior.Challenge == v.Challenge {
			t.Fatal("reused challenge")
		}
		return prior, nil
	}); err != ErrReview {
		t.Fatal(err)
	}
	noFiles(t, m)
}

func TestInterruptedPublication(t *testing.T) {
	for _, at := range []string{"cancel", "publish exists", "pending damaged", "destination exists", "pinned directory replaced"} {
		t.Run(at, func(t *testing.T) {
			m, _, r := fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir, err := m.store.lock()
			check(t, err)
			defer dir.close()
			p, err := m.sample(ctx, r, [16]byte{1}, dir, nil)
			check(t, err)
			record := record{Staged, p}
			check(t, dir.pending(record))
			switch at {
			case "cancel":
				cancel()
			case "publish exists":
				check(t, os.WriteFile(filepath.Join(dir.dir, ".publish"), []byte("interrupted"), 0600))
			case "pending damaged":
				check(t, os.WriteFile(filepath.Join(dir.dir, ".pending"), []byte("corrupt"), 0600))
			case "destination exists":
				check(t, os.WriteFile(filepath.Join(dir.dir, testID+".json"), []byte("foreign"), 0600))
			case "pinned directory replaced":
				check(t, os.Rename(dir.dir, dir.dir+".old"))
				check(t, os.Mkdir(dir.dir, 0700))
			}
			if got, err := dir.commit(ctx, record); err != ErrPending || got != (Receipt{}) {
				t.Fatal(got, err)
			}
			if at == "destination exists" {
				contents, err := os.ReadFile(filepath.Join(dir.dir, testID+".json"))
				check(t, err)
				if string(contents) != "foreign" {
					t.Fatal("overwrote unexpected entry")
				}
			}
		})
	}
}
