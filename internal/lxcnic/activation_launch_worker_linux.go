package lxcnic

import (
	"context"
	"crypto/ed25519"
	"io"
	"os"
	"strconv"
	"syscall"
	"time"
)

// Called only by the separately installed worker. The name of the peer,
// endpoint, trust source, keys and target are never command arguments.
func RunNativeOVSWorker(ctx context.Context, args []string) error {
	if ctx == nil || ctx.Err() != nil || decodeNativePins(nativeTrust) == (labPins{}) ||
		!rootOperatorScope().local(0) || len(os.Environ()) != 0 || os.Getppid() <= 1 {
		return ErrNoLabProvider
	}
	s := rootOperatorScope()
	if len(args) == 1 && args[0] == controllerArg {
		// A clean refusal must not become an abnormal child-loss receipt.
		s.controller(ctx, args, func(ctx context.Context, t cycleTarget, id [32]byte) (controllerInputs, error) {
			g, err := readNativeGrant(int32(os.Getppid()))
			if err != nil {
				return controllerInputs{}, ErrNoLabProvider
			}
			a := g.Permit.approval(decodeNativePins(nativeTrust))
			if id != a.Round || t != a.Assignment.Generation.Owner.Target {
				return controllerInputs{}, ErrReview
			}
			port, closePort, err := g.port(ctx, controllerInsert)
			if err != nil {
				return controllerInputs{}, err
			}
			context.AfterFunc(ctx, closePort)
			return a.Assignment.controller(ctx, a.Keys, port, t, id, s.catalog)
		})
		return nil
	}
	if len(args) != 0 {
		return ErrPrivate
	}
	hash, err := nativeBarrier(ctx)
	if err != nil {
		return err
	}
	g, err := readNativeGrant(int32(os.Getpid()))
	if err != nil || digest(g) != hash || g.Permit.Authorities[labOwner].Cred.Pid != int32(os.Getppid()) {
		return ErrNoLabProvider
	}
	a := g.Permit.approval(decodeNativePins(nativeTrust))
	port, closePort, err := g.port(ctx, supervisorWithdraw)
	if err != nil {
		return err
	}
	defer closePort()
	_, err = s.runLab(ctx, a.Assignment, a.Keys, port)
	if err == nil {
		return ErrPending
	}
	return err
}

// The original owner pins this binary on fd 4 and releases a private
// anonymous pipe on fd 3 only once all services are ready. No startup
// descriptor is inherited by the controller (it gets new pipes 3/4).
func nativeBarrier(ctx context.Context) ([32]byte, error) {
	var none [32]byte
	self, err := os.Stat("/proc/self/exe")
	exe, e := os.Stat("/proc/self/fd/4")
	var st syscall.Stat_t
	path, f := os.Readlink("/proc/self/fd/3")
	if err != nil || e != nil || f != nil || !os.SameFile(self, exe) ||
		syscall.Fstat(3, &st) != nil || st.Mode != syscall.S_IFIFO|0600 || st.Uid != 0 ||
		path != "pipe:["+strconv.FormatUint(st.Ino, 10)+"]" {
		return none, ErrPrivate
	}
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
	if syscall.Close(4) != nil || syscall.SetNonblock(3, true) != nil {
		return none, ErrPrivate
	}
	in := os.NewFile(3, "startup")
	defer in.Close()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var hash [32]byte
	if !operatorIO(ctx, in, func() bool {
		n, err := io.ReadFull(in, hash[:])
		return err == nil && n == len(hash) && hash != none
	}) {
		return none, ErrNoLabProvider
	}
	return hash, nil
}

func (g NativeGrant) port(ctx context.Context, role writeRole) (labPort, func(), error) {
	var none labPort
	keys, id, _, err := g.Verify()
	p := g.Permit
	worker := p.Proposal.Supervisor
	if err != nil || ctx == nil || ctx.Err() != nil || role != controllerInsert && role != supervisorWithdraw {
		return none, nil, ErrNoLabProvider
	}
	if role == controllerInsert {
		worker, err = nativeChild(worker)
	}
	a := p.approval(keys)
	w := custodyWorker{role, worker}
	if err != nil || worker.Cred.Pid != int32(os.Getpid()) || !a.permits(w) || a.Round != id {
		return none, nil, ErrNoLabProvider
	}
	client := &custodyClient{approval: a, worker: w}
	var decisions [labKeyCount]*CustodyLink
	closePort := func() {
		client.close()
		for _, l := range decisions {
			l.Close()
		}
	}
	for _, lane := range nativeLanes {
		if lane.Worker != role {
			continue
		}
		link, err := lane.dial(ctx, p, worker)
		if err != nil {
			closePort()
			return none, nil, ErrNoLabProvider
		}
		if lane.Custody {
			client.links[lane.Actor] = link
		} else {
			decisions[lane.Actor] = link
		}
	}
	if !client.current() {
		closePort()
		return none, nil, ErrNoLabProvider
	}
	port := labPort{native: client, open: openLocalSwitch}
	if role == supervisorWithdraw {
		port.retain = p.archive
	}
	port.answer = func(ctx context.Context, q labQuestion) (labVerdict, [ed25519.SignatureSize]byte, error) {
		var reply nativeReply
		issuer := nativeIssuer(q)
		conn := decisions[issuer]
		if conn == nil || q.Role != role || q.Round != id || q.PID != os.Getpid() ||
			!p.live() || !worker.live() ||
			conn.turn(ctx, issuer.budget(a.Assignment), func(ctx context.Context) bool {
				return conn.sendDecision(ctx, q) && conn.getDecision(ctx, &reply)
			}) != nil {
			return labVerdict{}, [ed25519.SignatureSize]byte{}, ErrReview
		}
		// labSession.ask independently reconstructs the response and
		// checks the issuer's precise Ed25519 signature before acting.
		return reply.Verdict, reply.Signature, nil
	}
	return port, closePort, nil
}
