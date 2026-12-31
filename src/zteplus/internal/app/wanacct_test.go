package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"zteplus/internal/stewards"
)

func newWANAcctTestApp(t *testing.T) (*App, string, string) {
	t.Helper()
	dir := t.TempDir()
	acct := filepath.Join(dir, "nf_conntrack_acct")
	proc := filepath.Join(dir, "nf_conntrack")
	if err := os.WriteFile(acct, []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proc, []byte("ipv4     2 tcp      6 431997 ESTABLISHED src=192.168.5.23 dst=93.184.216.34 sport=51234 dport=443 packets=10 bytes=1000 src=93.184.216.34 dst=192.168.5.23 sport=443 dport=51234 packets=8 bytes=9000 [ASSURED] mark=0 use=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Options{
		ConfigPath:         filepath.Join(dir, "config", "config.json"),
		RuntimeDir:         filepath.Join(dir, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(dir, "plugins"),
		PluginConfigDir:    filepath.Join(dir, "plugin-config"),
		PluginDecompressor: fakeXZ{},
		ConntrackPath:      proc,
		ConntrackAcctPath:  acct,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a, acct, proc
}

func TestSetWANBreakdownTogglesAcctAndPersistsConfig(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)

	st := a.WANBreakdownStatus()
	if st.Enabled || !st.Supported {
		t.Fatalf("initial status mismatch: %+v", st)
	}

	st, err := a.SetWANBreakdown(true)
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !st.Enabled || !st.Supported || st.Source != "conntrack-acct" {
		t.Fatalf("enabled status mismatch: %+v", st)
	}
	if !a.Store().Get().Traffic.WANBreakdown {
		t.Fatal("config.traffic.wan_breakdown not persisted as true")
	}
	if got, _ := os.ReadFile(acct); string(got) != "1\n" {
		t.Fatalf("acct after enable = %q, want 1", got)
	}

	// DeviceTraffic report exposes the current switch state.
	rep := a.DeviceTraffic(7, false)
	if rep.WANBreakdown == nil || !rep.WANBreakdown.Enabled || rep.WANBreakdown.Source != "conntrack-acct" {
		t.Fatalf("report wan_breakdown mismatch: %+v", rep.WANBreakdown)
	}

	st, err = a.SetWANBreakdown(false)
	if err != nil {
		t.Fatalf("disable: %v", err)
	}
	if st.Enabled {
		t.Fatalf("disabled status mismatch: %+v", st)
	}
	if a.Store().Get().Traffic.WANBreakdown {
		t.Fatal("config.traffic.wan_breakdown not persisted as false")
	}
	if got, _ := os.ReadFile(acct); string(got) != "0\n" {
		t.Fatalf("acct after disable = %q, want 0", got)
	}
}

func TestSetWANBreakdownUnsupportedReturnsSentinel(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)
	if err := os.Remove(acct); err != nil {
		t.Fatal(err)
	}
	st, err := a.SetWANBreakdown(true)
	if !errors.Is(err, stewards.ErrWANAccountingUnsupported) {
		t.Fatalf("err = %v, want ErrWANAccountingUnsupported", err)
	}
	if st.Enabled || st.Supported {
		t.Fatalf("unsupported status mismatch: %+v", st)
	}
	if a.Store().Get().Traffic.WANBreakdown {
		t.Fatal("config must stay false when enabling failed")
	}
}

func TestCloseRestoresConntrackAcctAndRejectsLateToggle(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)
	if _, err := a.SetWANBreakdown(true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if got, _ := os.ReadFile(acct); string(got) != "1\n" {
		t.Fatalf("acct after enable = %q, want 1", got)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got, _ := os.ReadFile(acct); string(got) != "0\n" {
		t.Fatalf("acct after Close = %q, want restored 0", got)
	}
	if _, err := a.SetWANBreakdown(true); err == nil {
		t.Fatal("expected SetWANBreakdown after Close to fail")
	}
	if got, _ := os.ReadFile(acct); string(got) != "0\n" {
		t.Fatalf("acct after rejected late enable = %q, want 0", got)
	}
}

func TestSetWANBreakdownConcurrentTogglesStayConsistent(t *testing.T) {
	a, acct, _ := newWANAcctTestApp(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 10 {
				if _, err := a.SetWANBreakdown((id+j)%2 == 0); err != nil {
					t.Errorf("concurrent SetWANBreakdown failed: %v", err)
				}
			}
		}(i)
	}
	wg.Wait()
	enabled := a.WANBreakdownStatus().Enabled
	persisted := a.Store().Get().Traffic.WANBreakdown
	if enabled != persisted {
		t.Fatalf("split-brain after concurrent toggles: runtime=%v config=%v", enabled, persisted)
	}
	wantAcct := "0\n"
	if enabled {
		wantAcct = "1\n"
	}
	if got, _ := os.ReadFile(acct); string(got) != wantAcct {
		t.Fatalf("acct=%q want %q", got, wantAcct)
	}
}
