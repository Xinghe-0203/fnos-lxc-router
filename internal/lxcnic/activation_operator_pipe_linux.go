package lxcnic

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

// A private, one-round transport. The supervisor always re-execs itself.
// No caller can specify a command, environment, peer PID or pipe path.
const controllerArg = "--fnos-lxc-isolated-controller-v1"
const operatorFrameLimit = 64 << 10 // includes a base64-encoded insert receipt

type operatorPipe struct{ in, out *os.File }

func (p operatorPipe) close() {
	p.in.Close()
	p.out.Close()
}

func startController(ctx context.Context, s storage, pidfd *int) (*exec.Cmd, operatorPipe, error) {
	return startLocalOperator(ctx, s, pidfd, false)
}

func startLocalOperator(ctx context.Context, s storage, pidfd *int, patch bool) (*exec.Cmd, operatorPipe, error) {
	a, b, err := os.Pipe()
	if err != nil {
		return nil, operatorPipe{}, ErrPrivate
	}
	defer a.Close()
	c, d, err := os.Pipe()
	if err != nil {
		b.Close()
		return nil, operatorPipe{}, ErrPrivate
	}
	defer d.Close()
	parent := operatorPipe{c, b}
	arg := controllerArg
	if patch {
		arg = PatchController
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", arg)
	cmd.Env = []string{}
	cmd.Dir = s.dir
	cmd.ExtraFiles = []*os.File{a, d}
	if pidfd != nil {
		// CLONE_PIDFD: the kernel attaches this handle to the actual
		// direct child at creation, before any incoming worker packet.
		cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: pidfd}
	}
	if cmd.Start() != nil {
		parent.close()
		return nil, operatorPipe{}, ErrPrivate
	}
	return cmd, parent, nil
}

// Only the private controller bootstrap uses these descriptors. Never use a
// terminal, named FIFO, socket, inherited shell input or ordinary file.
func inheritedControllerPipe(owner uint32) (operatorPipe, error) {
	var prev uint64
	for _, fd := range []int{3, 4} {
		var st syscall.Stat_t
		path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		if err != nil || syscall.Fstat(fd, &st) != nil || st.Mode != syscall.S_IFIFO|0600 ||
			st.Uid != owner || st.Ino == prev || path != "pipe:["+strconv.FormatUint(st.Ino, 10)+"]" {
			return operatorPipe{}, ErrPrivate
		}
		prev = st.Ino
		syscall.CloseOnExec(fd)
		if syscall.SetNonblock(fd, true) != nil {
			return operatorPipe{}, ErrPrivate
		}
	}
	return operatorPipe{os.NewFile(3, "from-supervisor"), os.NewFile(4, "to-supervisor")}, nil
}

// The closed sequence below never multiplexes operations. Abort the channel
// on cancellation or partial I/O rather than consuming a suffix as a reply.
func operatorIO(ctx context.Context, f *os.File, op func() bool) bool {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || f.SetDeadline(deadline) != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { f.Close() })
	complete := op()
	return stop() && complete && ctx.Err() == nil && time.Now().Before(deadline)
}

type operatorFrame[T any] struct {
	Stage string
	Data  T
}

func sendOperator[T any](ctx context.Context, p operatorPipe, stage string, data T) error {
	b, err := json.Marshal(operatorFrame[T]{stage, data})
	if err != nil || len(b) > operatorFrameLimit {
		return ErrPending
	}
	raw := append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
	if !operatorIO(ctx, p.out, func() bool {
		n, e := p.out.Write(raw)
		return e == nil && n == len(raw)
	}) {
		return ErrPending
	}
	return nil
}

func receiveOperator[T any](ctx context.Context, p operatorPipe, stage string) (T, error) {
	var none T
	var raw []byte
	ok := operatorIO(ctx, p.in, func() bool {
		var size [4]byte
		if _, err := io.ReadFull(p.in, size[:]); err != nil {
			return false
		}
		n := binary.BigEndian.Uint32(size[:])
		if n == 0 || n > operatorFrameLimit {
			return false
		}
		raw = make([]byte, n)
		_, err := io.ReadFull(p.in, raw)
		return err == nil
	})
	var msg operatorFrame[T]
	if !ok || json.Unmarshal(raw, &msg) != nil || msg.Stage != stage {
		return none, ErrPending
	}
	b, err := json.Marshal(msg)
	if err != nil || !bytes.Equal(b, raw) || ctx.Err() != nil {
		return none, ErrPending
	}
	return msg.Data, nil
}
