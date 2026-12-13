package main

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type incompleteTrialBody struct {
	started chan struct{}
	release chan struct{}
}

func (b *incompleteTrialBody) Read([]byte) (int, error) {
	close(b.started)
	<-b.release
	return 0, io.ErrUnexpectedEOF
}

func TestTrialRequestBodyDoesNotBlockWithdrawalLock(t *testing.T) {
	for _, action := range []string{"review", "connect", "confirm"} {
		t.Run(action, func(t *testing.T) {
			s, x := demoTrialFixture(t)
			body := &incompleteTrialBody{make(chan struct{}), make(chan struct{})}
			req := httptest.NewRequest("POST", "/api/v1/instances/"+x.ID+"/"+action, body)
			req.Header.Set("Authorization", "Bearer "+testKey)
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.ServeHTTP(httptest.NewRecorder(), req)
			}()
			select {
			case <-body.started:
			case <-time.After(2 * time.Second):
				close(body.release)
				<-done
				t.Fatal("request never reached the fixture reader")
			}
			held := s.write.TryLock()
			if held {
				s.write.Unlock()
			}
			close(body.release)
			<-done
			if !held {
				t.Fatal("incomplete body blocked the lock used by timed withdrawal")
			}
		})
	}
}

// Everything here uses the in-memory demo backend and a private manifest.
// Hold write while firing callbacks by hand; no 75-second test sleeps.
func armedDemo(t *testing.T) (*Server, Instance, *time.Timer) {
	t.Helper()
	s, x := demoTrialFixture(t)
	x.MAC = "02:11:22:33:44:55"
	x.TrialID = "00112233445566778899aabb"
	if err := s.save(x); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"start", "connect"} {
		if err := s.perform(context.Background(), x, action); err != nil {
			t.Fatal(err)
		}
	}
	s.write.Lock()
	t.Cleanup(func() {
		s.stopTrialWatch(x.ID)
		s.write.Unlock()
	})
	s.arm(x)
	return s, x, s.watches[x.ID]
}

func TestFailedTrialWriteLeavesWithdrawalArmed(t *testing.T) {
	s, x, timer := armedDemo(t)
	file := filepath.Join(s.instanceDir(x.ID), "instance.json")
	if err := os.Rename(file, file+".saved"); err != nil {
		t.Fatal(err)
	}
	// Renaming a regular file over a directory must fail, even as root.
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.keepTrial(context.Background(), x); err == nil || s.watches[x.ID] != timer || !timer.Stop() {
		t.Fatal("failed confirmation cancelled the active watchdog")
	}
	// Model a successful withdrawal followed by the same storage failure.
	if err := s.perform(context.Background(), x, "disconnect"); err != nil {
		t.Fatal(err)
	}
	s.trialFired(x, timer, s.clearTrial)
	if s.watches[x.ID] != timer || !timer.Stop() {
		t.Fatal("failed marker write lost its retry")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file+".saved", file); err != nil {
		t.Fatal(err)
	}
	s.trialFired(x, timer, s.expireTrial)
	if p, err := s.read(x.ID); err != nil || !p.TrialUntil.IsZero() || p.TrialID != "" || s.watches[x.ID] != nil {
		t.Fatal("retry failed to reconcile the disconnected trial", err)
	}
}

func TestTrialRetriesOnlyAfterFreshOwnershipChecks(t *testing.T) {
	s, x, timer := armedDemo(t)
	timer.Stop()
	file := filepath.Join(s.instanceDir(x.ID), "instance.json")
	retry := func() {
		t.Helper()
		s.trialFired(x, timer, s.expireTrial)
		if s.watches[x.ID] != timer || !timer.Stop() {
			t.Fatal("the current timer was not rearmed")
		}
		if st, err := s.current(context.Background(), x.ID); err != nil || !st.Connected {
			t.Fatal("disconnected without fresh matching evidence", err)
		}
	}
	if err := os.Rename(file, file+".saved"); err != nil {
		t.Fatal(err)
	}
	retry()
	retry()
	if err := os.Rename(file+".saved", file); err != nil {
		t.Fatal(err)
	}
	changed := x
	changed.MAC = "02:11:22:33:44:66"
	if err := s.save(changed); err != nil {
		t.Fatal(err)
	}
	retry()
	if err := s.save(x); err != nil {
		t.Fatal(err)
	}
	// The manifest matches, but the in-memory NIC belongs to another target.
	if err := s.perform(context.Background(), changed, "connect"); err != nil {
		t.Fatal(err)
	}
	retry()
	if err := s.perform(context.Background(), x, "connect"); err != nil {
		t.Fatal(err)
	}
	s.trialFired(x, timer, s.expireTrial)
	st, err := s.current(context.Background(), x.ID)
	p, readErr := s.read(x.ID)
	if err != nil || readErr != nil || st.Connected || !p.TrialUntil.IsZero() || s.watches[x.ID] != nil {
		t.Fatal("withdrawal did not converge after recovery")
	}
}

func TestReplacedTrialTimerCannotRearmItself(t *testing.T) {
	s, x, old := armedDemo(t)
	next := x
	// Even a deadline collision is not evidence of the same trial.
	next.TrialID = "00112233445566778899aacc"
	if sameTrial(next, x) {
		t.Fatal("distinct generations with the same deadline matched")
	}
	if err := s.save(next); err != nil {
		t.Fatal(err)
	}
	s.arm(next)
	active := s.watches[next.ID]
	if err := os.Remove(filepath.Join(s.instanceDir(x.ID), "instance.json")); err != nil {
		t.Fatal(err)
	}
	s.trialFired(x, old, func(Instance) error {
		t.Fatal("old callback even attempted reconciliation")
		return nil
	})
	if s.watches[next.ID] != active || !active.Stop() || old.Stop() {
		t.Fatal("old callback touched a newer or retired watchdog")
	}
}

func TestConfirmationRechecksDeadlineAfterStatus(t *testing.T) {
	s, x, timer := armedDemo(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.keepTrial(cancelled, x); err == nil {
		t.Fatal("accepted abandoned confirmation")
	}
	x.TrialUntil = time.Now().Add(-time.Second)
	if err := s.save(x); err != nil {
		t.Fatal(err)
	}
	if err := s.keepTrial(context.Background(), x); err == nil {
		t.Fatal("accepted a confirmation after time was exhausted")
	}
	if p, err := s.read(x.ID); err != nil || !sameTrial(p, x) || s.watches[x.ID] != timer || !timer.Stop() {
		t.Fatal("confirmation changed the pending marker or stopped the timer")
	}
}

func TestRecoverExpiredTimerPublishesBeforeCallback(t *testing.T) {
	s, x := demoTrialFixture(t)
	x.TrialUntil = time.Now().Add(-time.Second)
	if err := s.save(x); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"start", "connect"} {
		if err := s.perform(context.Background(), x, action); err != nil {
			t.Fatal(err)
		}
	}
	s.write.Lock()
	s.recoverTrials()
	s.write.Unlock()
	defer func() {
		s.write.Lock()
		s.stopTrialWatch(x.ID)
		s.write.Unlock()
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.write.Lock()
		finished := s.watches[x.ID] == nil
		s.write.Unlock()
		if finished {
			st, err := s.current(context.Background(), x.ID)
			p, readErr := s.read(x.ID)
			if err != nil || readErr != nil || st.Connected || !p.TrialUntil.IsZero() {
				t.Fatal("expired trial disappeared before verified withdrawal")
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("overdue trial was not withdrawn")
}
