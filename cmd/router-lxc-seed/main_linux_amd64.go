// router-lxc-seed is an independent local operator tool archived as data in
// the FPK. Never a broker, setuid program, web route or unattended installer.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcportable"
	"fnos-router/internal/lxcseed"
)

var (
	denied    = errors.New("仅限本机管理员在前台控制终端执行 router-lxc-seed inspect、prepare 或 verify（iStoreOS 须加 -istore24 或 -istore25）。未能核实输入、目标或本次授权。")
	uncertain = errors.New("无法确认新装磁盘的最终状态。请保留现场，使用原始操作单独立核对，禁止重试或覆盖。")
)

// No create, runtime command, socket, LXC process or network method here.
type receiver interface {
	Receiver(context.Context, uint32, uint32) ([32]byte, error)
	WithReviewedMapping(context.Context, string, uint32, uint32, [32]byte, func(string) error) error
	CheckPrepared(context.Context, string, uint32, uint32) (lxclocal.Prepared, error)
}

type console interface {
	foreground() bool
	empty() bool
	display(context.Context, string) error
	answer(context.Context) (string, error)
}

type command struct {
	major   lxcseed.IStore
	host    receiver
	term    console
	load    func() (lxcseed.Request, [32]byte, error)
	inspect func(context.Context, lxcseed.Request) (lxcseed.Recipe, error)
	prepare func(context.Context, lxcseed.Native, lxcseed.Request, string) (lxcseed.Recipe, error)
	random  io.Reader
	now     func() time.Time
}

type review struct {
	req                lxcseed.Request
	input, destination [32]byte
	recipe             lxcseed.Recipe
	digest             string
}

func selectSeed(args []string) (string, lxcseed.IStore, bool) {
	if len(args) != 1 {
		return "", 0, false
	}
	verb, suffix, found := strings.Cut(args[0], "-")
	if verb != "inspect" && verb != "prepare" && verb != "verify" {
		return "", 0, false
	}
	if !found {
		return verb, 0, true
	}
	switch suffix {
	case "istore24":
		return verb, lxcseed.IStore24, true
	case "istore25":
		return verb, lxcseed.IStore25, true
	}
	return "", 0, false
}
func known(args []string) bool { _, _, ok := selectSeed(args); return ok }

func (c command) current(ctx context.Context, r review) bool {
	if ctx.Err() != nil || !c.term.foreground() {
		return false
	}
	req, stamp, e := c.load()
	n, want := req.Network, r.req.Network
	return e == nil && stamp == r.input && req.UIDBase == r.req.UIDBase && req.GIDBase == r.req.GIDBase &&
		n.MAC == want.MAC && n.AddressMode == want.AddressMode && n.Address == want.Address &&
		n.Gateway == want.Gateway && slices.Equal(n.DNS, want.DNS)
}

func (c command) review(ctx context.Context) (review, error) {
	if ctx.Err() != nil || !c.term.foreground() {
		return review{}, denied
	}
	req, stamp, e := c.load()
	if e != nil || stamp == [32]byte{} {
		return review{}, denied
	}
	dest, e := c.host.Receiver(ctx, req.UIDBase, req.GIDBase)
	if e != nil || dest == [32]byte{} {
		return review{}, denied
	}
	p, e := c.inspect(ctx, req)
	pin := lxcseed.SourceSHA256
	if c.major != 0 {
		layout, err := c.major.Layout()
		if err != nil || p.Schema != lxcseed.IStoreSchema {
			return review{}, denied
		}
		pin = layout.Image.SHA256
	}
	if e != nil || p.IStore.Major != c.major || p.SourceSHA256 != pin || p.UIDBase != req.UIDBase || p.GIDBase != req.GIDBase ||
		p.MAC != req.Network.MAC || p.AddressMode != req.Network.AddressMode || p.Address != req.Network.Address ||
		p.Gateway != req.Network.Gateway || len(req.Network.DNS) > 3 {
		return review{}, denied
	}
	var dns [3]string
	copy(dns[:], req.Network.DNS)
	r := review{req, stamp, dest, p, p.Fingerprint()}
	if p.DNS != dns || len(r.digest) != 64 || r.digest == pin || !c.current(ctx, r) {
		return review{}, denied
	}
	again, e := c.host.Receiver(ctx, req.UIDBase, req.GIDBase)
	if e != nil || again != dest || !c.current(ctx, r) {
		return review{}, denied
	}
	return r, nil
}

func (c command) describe(ctx context.Context, r review) error {
	data, e := json.MarshalIndent(r.recipe, "", "  ")
	if e != nil || len(data) > 6144 {
		return denied
	}
	// All network data is bounded and validated. JSON escapes controls;
	// display only on the verified controlling terminal.
	summary := fmt.Sprintf("新装 OpenWrt 25.12.6 x86-64，仅离线根盘。配方 v2 不启用 sysntpd，不修改旧盘、不创建实例、不启动、不接网。\n目标标识 %x\n%s\n", r.destination, data)
	if c.major != 0 {
		layout, e := c.major.Layout()
		if e != nil {
			return denied
		}
		summary = fmt.Sprintf("新装 iStoreOS %s x86-64 隔离根盘。已核对独立登记的来源与构建签名，不代表联网或实机验收。\n不启用公网服务、DHCP 服务、自动挂载、插件或核心。不创建实例、不启动、不接网。\n另有隔离策略：精简系统初始化、控制台和热插拔；省略 %d 项，收回 10 个 setuid 位。请对照隔离首盘清单逐项核对。\n目标标识 %x\n%s\n", layout.Image.Version, r.recipe.IStore.OmittedEntries, r.destination, data)
	}
	return c.term.display(ctx, summary)
}

func (c command) confirm(ctx context.Context, r review) (time.Time, error) {
	var nonce [12]byte
	if _, err := io.ReadFull(c.random, nonce[:]); err != nil || nonce == [12]byte{} || !c.term.empty() {
		return time.Time{}, denied
	}
	token := hex.EncodeToString(nonce[:])
	limit := c.now().Add(time.Minute)
	prompt, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	changes := fmt.Sprintf("全部 %d 项变化", len(r.recipe.Changes))
	if c.major != 0 {
		changes = "4 项主要变化以及完整隔离策略、删减清单与签名者指纹"
	}
	message := fmt.Sprintf("请独立核对上游签名、专用映射、目标标识、配方和%s。\n仅在确认无误后，60 秒内输入一行 PREPARE <另行核准的64位配方摘要> %s\n不接受原包摘要；其他输入取消。\n", changes, token)
	if c.term.display(prompt, message) != nil {
		return time.Time{}, denied
	}
	line, err := c.term.answer(prompt)
	// Do not print the expected digest in the prepare prompt or accept
	// a digest/confirmation from arguments, a file, stdin or an environment.
	if err != nil || line != "PREPARE "+r.digest+" "+token || prompt.Err() != nil || !c.now().Before(limit) ||
		!c.term.empty() || !c.current(ctx, r) {
		return time.Time{}, denied
	}
	return limit, nil
}

// The approved destination is rechecked under the runtime's exclusive
// WithPreparedMapping lease via WithReviewedMapping. Never call Receiver or
// CheckPrepared recursively while holding the same lease.
type admission struct {
	command
	review                     review
	deadline                   time.Time
	called, entered, completed bool
}

func (a *admission) WithPreparedMapping(ctx context.Context, d string, u, g uint32, populate func(string) error) error {
	r := a.review
	if a.called || populate == nil || d != r.digest || u != r.req.UIDBase || g != r.req.GIDBase ||
		!a.now().Before(a.deadline) || !a.current(ctx, r) {
		return denied
	}
	a.called = true
	err := a.host.WithReviewedMapping(ctx, d, u, g, r.destination, func(root string) error {
		if a.entered || !a.current(ctx, r) || !a.now().Before(a.deadline) {
			return denied
		}
		a.entered = true
		if e := populate(root); e != nil {
			return e
		}
		if !a.current(ctx, r) {
			return uncertain
		}
		a.completed = true
		return nil
	})
	if err != nil || !a.completed {
		return denied
	}
	return nil
}

func (c command) verify(ctx context.Context, r review) error {
	if !c.current(ctx, r) {
		return uncertain
	}
	got, e := c.host.CheckPrepared(ctx, r.digest, r.req.UIDBase, r.req.GIDBase)
	if e != nil || got.RootfsSHA256 != r.digest || got.Mapping != (lxclocal.Mapping{UIDBase: r.req.UIDBase, GIDBase: r.req.GIDBase}) ||
		got.Receiver != r.destination || got.Identity == [32]byte{} || !c.current(ctx, r) {
		return uncertain
	}
	msg := fmt.Sprintf("已独立回读未使用的无网根盘；未创建或启动实例。\n配方 SHA-256 %s\n磁盘标识 %x\n", r.digest, got.Identity)
	if c.term.display(ctx, msg) != nil {
		return uncertain
	}
	return nil
}

func (c command) run(ctx context.Context, args []string) error {
	verb, major, ok := selectSeed(args)
	if !ok || major != c.major || ctx == nil || c.host == nil || c.term == nil || c.load == nil || c.inspect == nil || c.now == nil {
		return denied
	}
	r, e := c.review(ctx)
	if e != nil || c.describe(ctx, r) != nil {
		return denied
	}
	switch verb {
	case "inspect":
		if !c.current(ctx, r) || c.term.display(ctx, "只读核对，未写入。配方 SHA-256 "+r.digest+"\n") != nil {
			return denied
		}
		return nil
	case "verify":
		return c.verify(ctx, r)
	case "prepare":
		if c.random == nil || c.prepare == nil {
			return denied
		}
		until, e := c.confirm(ctx, r)
		if e != nil {
			return denied
		}
		a := &admission{command: c, review: r, deadline: until}
		got, e := c.prepare(ctx, a, r.req, r.digest)
		if !a.entered {
			return denied
		}
		if e != nil || !a.completed || got != r.recipe {
			return uncertain
		}
		return c.verify(ctx, r)
	}
	return denied
}

func operator() bool {
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/proc/self", &st) != nil || st.Type != 0x9fa0 {
		return false
	}
	for _, p := range []string{"/proc/self/uid_map", "/proc/self/gid_map"} {
		f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return false
		}
		raw, e := io.ReadAll(io.LimitReader(f, 4097))
		f.Close()
		if e != nil || len(raw) > 4096 || strings.Join(strings.Fields(string(raw)), " ") != "0 0 4294967295" {
			return false
		}
	}
	return true
}

func execute(args []string) error {
	if !known(args) || !operator() || syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil {
		return denied
	}
	syscall.Umask(0077)
	t, e := openTTY()
	if e != nil {
		return denied
	}
	defer syscall.Close(t.fd)
	sig, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithTimeout(sig, 4*time.Minute)
	defer cancel()
	c := command{host: lxclocal.New(), term: t, load: lxcseed.Manifest, inspect: lxcseed.Inspect, prepare: lxcseed.Prepare, random: rand.Reader, now: time.Now}
	_, major, _ := selectSeed(args)
	if major != 0 {
		backend := lxcportable.IStoreSeed{Major: major}
		c.major = major
		c.load, c.inspect, c.prepare = major.Manifest, backend.Inspect, backend.Prepare
	}
	return c.run(ctx, args)
}

func main() {
	if err := execute(os.Args[1:]); err != nil {
		if errors.Is(err, uncertain) {
			fmt.Fprintln(os.Stderr, uncertain)
			os.Exit(3)
		}
		fmt.Fprintln(os.Stderr, denied)
		os.Exit(2)
	}
}
