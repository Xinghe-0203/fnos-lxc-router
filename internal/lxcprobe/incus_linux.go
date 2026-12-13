package lxcprobe

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

const incusSocket = "/var/lib/incus/unix.socket"

var errInsecureSocket = errors.New("Incus 套接字身份或权限异常")

func trustedSocket(mode fs.FileMode, uid uint32) bool {
	return mode.Type() == fs.ModeSocket && mode.Perm()&0002 == 0 && uid == 0
}

// Verify the server identity again on the connected socket, before sending
// HTTP. A path check alone does not identify the process accepting a dial.
func checkPeer(c net.Conn) error {
	sock, ok := c.(*net.UnixConn)
	if !ok {
		return errInsecureSocket
	}
	raw, e := sock.SyscallConn()
	if e != nil {
		return e
	}
	var peer *syscall.Ucred
	var peerErr error
	if e = raw.Control(func(fd uintptr) {
		peer, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); e != nil {
		return e
	}
	if peerErr != nil || peer == nil || peer.Uid != 0 {
		return errInsecureSocket
	}
	return nil
}

// Query only the standard system socket. Never use a configured remote, the
// per-user socket (which can provision environments), or an environment URI.
func incusAPI(ctx context.Context) error {
	st, e := os.Lstat(incusSocket)
	if e != nil {
		return e
	}
	info, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !trustedSocket(st.Mode(), info.Uid) {
		return errInsecureSocket
	}
	t := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			c, e := d.DialContext(ctx, "unix", incusSocket)
			if e != nil {
				return nil, e
			}
			if e = checkPeer(c); e != nil {
				_ = c.Close()
				return nil, e
			}
			return c, nil
		},
		MaxResponseHeaderBytes: 32768, DisableKeepAlives: true, DisableCompression: true,
	}
	return checkLocalAPI(ctx, t)
}

func checkLocalAPI(ctx context.Context, t http.RoundTripper) error {
	c := &http.Client{Transport: t, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix.socket/1.0", nil)
	if e != nil {
		return e
	}
	resp, e := c.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fs.ErrPermission
	}
	var result struct {
		Type     string `json:"type"`
		Metadata struct {
			Auth        string `json:"auth"`
			Environment struct {
				Server string `json:"server"`
			} `json:"environment"`
		} `json:"metadata"`
	}
	if resp.ContentLength > 1<<20 || resp.Header.Get("Content-Encoding") != "" {
		return fs.ErrInvalid
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if e != nil || len(data) > 1<<20 || json.Unmarshal(data, &result) != nil ||
		result.Type != "sync" || result.Metadata.Auth != "trusted" || result.Metadata.Environment.Server != "incus" {
		return errors.New("本地 Incus API 身份或响应未核实")
	}
	return nil
}
