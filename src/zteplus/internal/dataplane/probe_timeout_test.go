package dataplane

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"testing/synctest"
	"time"
)

type stalledIPTables struct {
	calls, stallAt int
	err            error
}

func (r *stalledIPTables) Run(ctx context.Context, _ string, _ ...string) ([]byte, []byte, error) {
	r.calls++
	if r.calls == r.stallAt {
		if r.err != nil {
			return nil, nil, r.err
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(time.Minute):
			return nil, nil, errors.New("stalled probe")
		}
	}
	return nil, nil, nil
}

func TestStalledFirewallProbe(t *testing.T) {
	for _, probe := range []string{"verify", "snapshot", "reconcile", "ensure", "ensure-body", "access", "teardown"} {
		t.Run(probe, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &stalledIPTables{stallAt: 1}
				m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
				start := time.Now()
				switch probe {
				case "verify":
					if err := m.VerifyEngine(context.Background()); !errors.Is(err, context.DeadlineExceeded) || !m.EngineFailed() {
						t.Fatalf("verification must fail closed on timeout: %v", err)
					}
				case "snapshot":
					if m.Snapshot().SecGuard {
						t.Fatal("cannot confirm guard presence after a timeout")
					}
				case "reconcile":
					if err := m.Reconcile(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("reconcile error = %v, want deadline exceeded", err)
					}
				case "ensure", "ensure-body":
					if probe == "ensure-body" {
						r.stallAt = 2
					}
					if err := m.EnsureSecGuard(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("ensure error = %v after %v and %d commands, want deadline exceeded", err, time.Since(start), r.calls)
					}
				case "access":
					if err := m.SyncAccess(t.Context(), nil); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("sync access = %v, want deadline exceeded", err)
					}
				case "teardown":
					if err := m.teardownCaptureLocked(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("teardown = %v, want deadline exceeded", err)
					}
				}
				if elapsed := time.Since(start); elapsed > 5*time.Second || r.calls != r.stallAt {
					t.Fatalf("stalled probe took %v and ran %d commands; must not attempt repairs", elapsed, r.calls)
				}
			})
		})
	}
}

func TestGuardReadErrorDoesNotTriggerRewrite(t *testing.T) {
	for _, cause := range []error{exec.ErrWaitDelay, errors.New("temporary read failure")} {
		r := &stalledIPTables{stallAt: 2, err: cause}
		m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
		if err := m.EnsureSecGuard(t.Context()); !errors.Is(err, cause) || r.calls != 2 {
			t.Fatalf("guard read failed after the initial lookup: %v, %d commands", err, r.calls)
		}
	}
}

func TestGuardIPv6TimeoutDoesNotCreateChain(t *testing.T) {
	r := &stalledIPTables{stallAt: 1, err: exec.ErrWaitDelay}
	m := New(r, fakeSysctl{newFakeKernel()}, DefaultOptions())
	m.backend = ipv6Available{m.backend}
	m.ensureSecGuard6(t.Context())
	if r.calls != 1 {
		t.Fatalf("expected only the failed IPv6 listing, got %d commands", r.calls)
	}
}

type ipv6Available struct{ Backend }

func (ipv6Available) HasIPv6(context.Context) bool { return true }
