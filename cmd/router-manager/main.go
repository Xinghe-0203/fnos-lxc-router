package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"fnos-router/internal/lxcreview"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	var cfg Config
	var listen, socket, tokenFile string
	flag.StringVar(&listen, "listen", "127.0.0.1:8975", "local HTTP listener (standalone only)")
	flag.StringVar(&socket, "socket", "", "Unix gateway socket (instead of TCP)")
	flag.StringVar(&cfg.Root, "data-dir", "./router-data", "dedicated persistent app data directory")
	flag.StringVar(&cfg.Prefix, "gateway-prefix", "", "fixed path prefix if forwarded by fnOS")
	flag.StringVar(&tokenFile, "token-file", "", "management key file (default under data-dir)")
	flag.BoolVar(&cfg.Demo, "demo", false, "run all workflows against simulated devices and small demo files")
	flag.BoolVar(&cfg.Live, "enable-live", false, "allow owned KVM domain operations on a verified host")
	flag.StringVar(&cfg.Runtime, "runtime", "lxc", "lxc (capability and plan preview) or kvm (prototype)")
	flag.Parse()
	instance, fpk := os.LookupEnv("FNOS_MANAGER_INSTANCE")
	var account lxcreview.Account
	if fpk {
		// A marked package must never silently fall back to a standalone
		// listener, a different key source or an experimental runtime.
		if !validFPKLaunch(flag.CommandLine, instance, cfg, socket) {
			return errFPKMode
		}
		account = lxcreview.SelfAccount()
		if !packageAccount(os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()) || account == lxcreview.UnsafeAccount {
			return errors.New("FPK 管理器须为无额外权限的专用非 root 包账户，请核实四组身份、附加组和进程能力")
		}
	}
	if cfg.Runtime != "lxc" && cfg.Runtime != "kvm" {
		return errors.New("runtime must be lxc or kvm")
	}
	if cfg.Live && cfg.Runtime != "kvm" {
		return errors.New("live LXC is not enabled in this build")
	}
	if cfg.Demo && cfg.Live {
		return errors.New("choose demo or live, not both")
	}
	if cfg.Prefix != "" && (cfg.Prefix != "/app/fnos-router" || socket == "") {
		return errors.New("unsupported gateway prefix")
	}
	root, err := filepath.Abs(cfg.Root)
	if err != nil {
		return err
	}
	cfg.Root = root
	if err = os.MkdirAll(root, 0700); err != nil {
		return err
	}

	serving := false
	if fpk {
		state := filepath.Join(root, ".manager")
		if err := validateLaunch(state, instance); err != nil {
			return err
		}
		cfg.fpk = true
		defer func() {
			if !serving && result != nil {
				result = errors.Join(result, writeReceipt(state, "unserved "+instance))
			}
		}()
	}
	if cfg.fpk {
		// Packaged fnOS app: admin identity is verified by the fnOS gateway
		// (X-Trim-Isadmin + /app/fnos-router prefix). No separate key or key UI.
		cfg.Key = ""
	} else {
		if tokenFile == "" {
			tokenFile = filepath.Join(root, "management.key")
		}
		if cfg.Key, err = managementKey(tokenFile); err != nil {
			return err
		}
	}
	cfg.Gateway = socket != ""
	h, err := NewServer(cfg)
	if err != nil {
		return err
	}
	if fpk {
		h.restrictReview(account)
		h.bindRootProbe(account, os.Getenv("FNOS_MANAGER_PROFILE"))
		if account == lxcreview.DisplayOnly {
			log.Print("内核未提供 CapAmb，仅保留非特权面板功能。本次启动不开放本机核对。")
		}
	}
	var l net.Listener
	if !cfg.Gateway {
		host, _, hostErr := net.SplitHostPort(listen)
		ip := net.ParseIP(host)
		if hostErr != nil || ip == nil || !ip.IsLoopback() {
			return errors.New("TCP management must bind to a loopback IP")
		}
		l, err = net.Listen("tcp", listen)
	} else {
		if !filepath.IsAbs(socket) {
			return errors.New("gateway socket path must be absolute")
		}
		l, err = net.Listen("unix", socket)
		if err == nil {
			err = os.Chmod(socket, 0600)
		}
	}
	if err != nil {
		if l != nil {
			l.Close()
		}
		return err
	}
	defer l.Close()
	if cfg.fpk {
		log.Printf("router manager listening at %s (live=%v, demo=%v); admin gateway mode", l.Addr(), cfg.Live, cfg.Demo)
	} else {
		log.Printf("router manager listening at %s (live=%v, demo=%v); management key file: %s", l.Addr(), cfg.Live, cfg.Demo, tokenFile)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if fpk {
		serving = true
		return serveFPK(ctx, l, h, h.stopJobs, cfg.Root, instance)
	}
	return serveManager(ctx, l, h, h.stopJobs)
}

// Run before serving. A missing credential cannot be repaired or waived via
// the UI, and subsequent checks cannot promote a display-only launch.
func (s *Server) restrictReview(account lxcreview.Account) {
	if account != lxcreview.ReviewAccount {
		s.review.client = nil
	}
}

var errFPKMode = errors.New("FPK 须由应用入口使用固定的 LXC 模式、独立数据目录和本机网关启动")

func validFPKLaunch(flags *flag.FlagSet, instance string, cfg Config, socket string) bool {
	if instance == "" || cfg.Runtime != "lxc" || cfg.Demo || cfg.Live || cfg.Prefix != "/app/fnos-router" ||
		!filepath.IsAbs(cfg.Root) || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket ||
		filepath.Base(socket) != "app.sock" || flags.NArg() != 0 || flags.NFlag() != 4 {
		return false
	}
	// The verified FPK launcher always passes these four flags. Standalone
	// options, even empty ones, are not part of the package contract.
	valid := true
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "runtime", "socket", "gateway-prefix", "data-dir":
		default:
			valid = false
		}
	})
	return valid
}

func packageAccount(uid, euid, gid, egid int) bool {
	return uid > 0 && gid > 0 && uid == euid && gid == egid
}

func managementKey(path string) (string, error) {
	// Inspect the same opened inode we read. In particular, never follow a
	// replaced leaf symlink or block waiting for a FIFO in the data directory.
	if key, err := readManagementKey(path); !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	key := hex.EncodeToString(b[:])
	if err := publishGeneratedKey(path, key); err != nil {
		return "", err
	}
	return key, nil
}

// Never expose a partial generated credential at its final name. As for
// receipts, use a private same-directory file and publish without replacing a
// late winner. On error remove only our staging name, never the destination.
func publishGeneratedKey(path, key string) error {
	parent, _ := filepath.Split(path)
	if parent == "" {
		parent = "."
	}
	d, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer d.Close()
	f, err := os.CreateTemp(parent, ".management-key-*")
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintln(f, key); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Link(f.Name(), path)
	}
	if err = errors.Join(err, os.Remove(f.Name())); err != nil {
		return err
	}
	return d.Sync()
}

func readManagementKey(path string) (string, error) {
	const maxSize = 256
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	stat, owned := info.Sys().(*syscall.Stat_t)
	if !owned || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0077 != 0 || info.Size() > maxSize {
		return "", errors.New("management key must be a small private regular file owned by the app user")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(b))
	if len(b) > maxSize || len(key) < 32 || strings.ContainsFunc(key, func(r rune) bool { return r < '!' || r > '~' }) {
		return "", errors.New("invalid management key file")
	}
	return key, nil
}
