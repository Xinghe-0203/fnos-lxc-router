package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

var stopNonce = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

// Only the package launcher supplies an instance (boot, random run ID,
// child PID and process start time). Capture the stop request as cancellation
// begins, not after a delayed shutdown when there may be a newer request.
func serveFPK(ctx context.Context, l net.Listener, h http.Handler, jobs func() []<-chan struct{}, root, instance string) error {
	state := filepath.Join(root, ".manager")
	var request string
	var requestErr error
	err := serveManager(ctx, l, h, func() []<-chan struct{} {
		request, requestErr = readStopRequest(state, instance)
		return jobs()
	})
	if request == "" {
		return errors.Join(err, requestErr, errors.New("no matching FPK stop request"))
	}
	outcome := "ok "
	if err != nil {
		outcome = "failed "
	}
	return errors.Join(err, writeReceipt(state, outcome+request))
}

func validateLaunch(state, instance string) error {
	fields := strings.Split(instance, " ")
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return err
	}
	text := string(stat)
	end := strings.LastIndexByte(text, ')')
	if end < 0 {
		return errors.New("invalid process stat")
	}
	proc := strings.Fields(text[end+1:])
	if len(fields) != 4 || len(proc) < 20 || fields[0] != strings.TrimSpace(string(boot)) ||
		!stopNonce.MatchString(fields[1]) || fields[2] != strconv.Itoa(os.Getpid()) || fields[3] != proc[19] {
		return errors.New("wrong FPK launch identity")
	}
	line, err := readLifecycle(state)
	if err != nil {
		return err
	}
	if line != "launch "+instance {
		return errors.New("no matching FPK launch record")
	}
	return nil
}

func readLifecycle(state string) (string, error) {
	dir, err := os.Lstat(state)
	if err != nil {
		return "", err
	}
	owner, valid := dir.Sys().(*syscall.Stat_t)
	if !valid || owner.Uid != uint32(os.Geteuid()) || dir.Mode() != os.ModeDir|0700 {
		return "", errors.New("invalid FPK state directory")
	}
	f, err := os.OpenFile(filepath.Join(state, "lifecycle"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode() != 0600 || info.Size() > 256 {
		return "", errors.New("invalid FPK lifecycle file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 257))
	if err != nil {
		return "", err
	}
	line, newline := strings.CutSuffix(string(data), "\n")
	if !newline {
		return "", errors.New("invalid FPK lifecycle record")
	}
	return line, nil
}

func readStopRequest(state, instance string) (string, error) {
	line, err := readLifecycle(state)
	if err != nil {
		return "", err
	}
	nonce, matched := strings.CutPrefix(line, "stop "+instance+" ")
	if !matched || !stopNonce.MatchString(nonce) {
		return "", errors.New("FPK stop request does not match this manager")
	}
	return instance + " " + nonce, nil
}

// Publish only a complete receipt. Never replace an existing file. The hook
// also waits for this exact process to exit before accepting a success.
func writeReceipt(state, line string) error {
	f, err := os.CreateTemp(state, ".receipt-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.WriteString(f, line+"\n")
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Link(f.Name(), filepath.Join(state, "stop.ack"))
}
