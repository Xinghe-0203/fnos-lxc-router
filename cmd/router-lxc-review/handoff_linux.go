package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"syscall"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcreview"
)

var errPrivateFile = errors.New("验收输入须使用仅 root 可读写的 0600 单链接空文件，不能追加、使用管道或输出到终端；未打开核对窗口")

// The observer accepts these three transitions, not a status substitution
// or a later lifecycle. Check the pre-revision before opening the window.
func firstCycle(action string, before uint64) bool {
	return action == "create" && before == 1 ||
		action == "start" && before == 2 ||
		action == "stop" && before == 3
}

// Never open a path from argv, the web request or the guest. Only an
// explicitly selected, already open private stdout can receive the ID.
type runtimeInput struct {
	file    *os.File
	initial syscall.Stat_t
}

func privateStat(f *os.File, owner uint32, size int64) (syscall.Stat_t, bool) {
	var st syscall.Stat_t
	if f == nil || syscall.Fstat(int(f.Fd()), &st) != nil ||
		st.Mode != syscall.S_IFREG|0600 || st.Uid != owner || st.Nlink != 1 || st.Size != size {
		return st, false
	}
	flags, _, err := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFL, 0)
	if err != 0 || flags&(syscall.O_ACCMODE|syscall.O_APPEND|syscall.O_DIRECT) != syscall.O_WRONLY {
		return st, false
	}
	off, e := f.Seek(0, io.SeekCurrent)
	return st, e == nil && off == size
}

func bindRuntimeInput(f *os.File, owner uint32) *runtimeInput {
	st, ok := privateStat(f, owner, 0)
	if !ok {
		return nil
	}
	return &runtimeInput{f, st}
}

func (r *runtimeInput) empty() bool {
	st, ok := privateStat(r.file, r.initial.Uid, 0)
	return ok && st.Dev == r.initial.Dev && st.Ino == r.initial.Ino &&
		st.Ctim == r.initial.Ctim && st.Mtim == r.initial.Mtim
}

// Preserve the exact canonical receipt bytes, including the LF. An output
// failure follows dispatch: hold for reconciliation, never retry the action.
func (r *runtimeInput) write(op lxclocal.Request, result proof) error {
	var b bytes.Buffer
	if !exactHex(op.ID, 16) || result.Action != op.Action || result.Revision == 0 || !firstCycle(op.Action, result.Revision-1) {
		return lxcreview.ErrUnknown
	}
	b.WriteString(op.ID + "\n")
	if writeReceipt(&b, result) != nil || !r.empty() {
		return lxcreview.ErrUnknown
	}
	n, err := r.file.Write(b.Bytes())
	if err != nil || n != b.Len() || r.file.Sync() != nil {
		return lxcreview.ErrUnknown
	}
	st, ok := privateStat(r.file, r.initial.Uid, int64(n))
	if !ok || st.Dev != r.initial.Dev || st.Ino != r.initial.Ino {
		return lxcreview.ErrUnknown
	}
	return nil
}
