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
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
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
	if tokenFile == "" {
		tokenFile = filepath.Join(root, "management.key")
	}
	if cfg.Key, err = managementKey(tokenFile); err != nil {
		return err
	}
	cfg.Gateway = socket != ""
	h, err := NewServer(cfg)
	if err != nil {
		return err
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
	log.Printf("router manager listening at %s (live=%v, demo=%v); management key file: %s", l.Addr(), cfg.Live, cfg.Demo, tokenFile)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 6 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err = srv.Serve(l); errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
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
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	key := hex.EncodeToString(b[:])
	_, werr := fmt.Fprintln(f, key)
	if err = f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		_ = os.Remove(path)
		return "", werr
	}
	return key, nil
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
