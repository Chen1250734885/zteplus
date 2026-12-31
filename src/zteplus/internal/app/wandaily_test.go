package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zteplus/internal/stewards"
)

// newWANDailyTestAppAt builds an App sharing base so a second instance can
// verify what the first one persisted across a simulated hot update/restart.
func newWANDailyTestAppAt(t testing.TB, base string) *App {
	t.Helper()
	a, err := New(Options{
		ConfigPath:         filepath.Join(base, "config", "config.json"),
		RuntimeDir:         filepath.Join(base, "run"),
		Plane:              &fakePlane{guard: true},
		PluginDir:          filepath.Join(base, "plugins"),
		PluginConfigDir:    filepath.Join(base, "plugin-config"),
		PluginDecompressor: fakeXZ{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, a.store.Get().Dataplane.BrIface)
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a
}

func TestWANDailyCountersSurviveCloseAndRestore(t *testing.T) {
	base := t.TempDir()
	a1 := newWANDailyTestAppAt(t, base)
	today, _, _ := a1.mon.DailyWAN()
	if !a1.mon.RestoreDailyWAN(today, 12345, 6789) {
		t.Fatal("could not seed monitor daily counters")
	}
	_ = a1.Close(context.Background())

	path := filepath.Join(base, "config", "wan-daily.json")
	snap, err := stewards.ReadWANDailySnapshot(path)
	if err != nil {
		t.Fatalf("snapshot after Close: %v", err)
	}
	if snap.Date != today || snap.RxBytes != 12345 || snap.TxBytes != 6789 {
		t.Fatalf("saved snapshot = %+v, want %s 12345 6789", snap, today)
	}

	a2 := newWANDailyTestAppAt(t, base)
	if date, rx, tx := a2.mon.DailyWAN(); date != today || rx != 0 || tx != 0 {
		t.Fatalf("fresh monitor daily = %s %d %d, want zero for %s", date, rx, tx, today)
	}
	a2.restoreWANDaily()
	if w := a2.mon.WAN(); w.DailyRxBytes != 12345 || w.DailyTxBytes != 6789 {
		t.Fatalf("restored WAN daily = %+v, want 12345/6789", w)
	}
	// Restore runs at most once per process.
	a2.restoreWANDaily()
	if w := a2.mon.WAN(); w.DailyRxBytes != 12345 || w.DailyTxBytes != 6789 {
		t.Fatalf("second restore double-counted: %+v", w)
	}
}

func TestRestoreWANDailyIgnoresStaleOrCorruptCheckpoint(t *testing.T) {
	base := t.TempDir()
	a := newWANDailyTestAppAt(t, base)
	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
		Version: 1, Date: "2020-01-01", RxBytes: 111, TxBytes: 222,
	}); err != nil {
		t.Fatal(err)
	}
	a.restoreWANDaily()
	if date, rx, tx := a.mon.DailyWAN(); rx != 0 || tx != 0 {
		t.Fatalf("stale checkpoint applied: %s %d %d", date, rx, tx)
	}

	// A corrupt checkpoint must be skipped without touching the counters.
	b := newWANDailyTestAppAt(t, t.TempDir())
	if err := os.WriteFile(b.wanDailyPath, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.restoreWANDaily()
	if date, rx, tx := b.mon.DailyWAN(); rx != 0 || tx != 0 {
		t.Fatalf("corrupt checkpoint applied: %s %d %d", date, rx, tx)
	}
}

type wanDailyProc map[string]string

func (p wanDailyProc) ReadFile(path string) ([]byte, error) {
	if b, ok := p[path]; ok {
		return []byte(b), nil
	}
	return nil, os.ErrNotExist
}

func wanDailyNetDev(rx, tx uint64) string {
	return fmt.Sprintf("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n  ppp0: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\n", rx, tx)
}

// A snapshot written earlier on the same day is reconstructed against the WAN
// interface counters, recovering the bytes a build without persistence (or an
// ungraceful exit) let slip after the checkpoint.
func TestRestoreWANDailyReconstructsFromWANCounters(t *testing.T) {
	base := t.TempDir()
	a := newWANDailyTestAppAt(t, base)

	// The previous process saved its checkpoint when the WAN counters were at
	// 900000/450000, then exited; traffic kept flowing (a build without
	// persistence, or an ungraceful exit) until the counters reached
	// 1500000/1000000. The new daemon's first Tick baselines the live
	// counters; the restore must recover the gap via the counter difference.
	loc := time.Local
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, loc)
	proc := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   wanDailyNetDev(1500000, 1000000),
	}
	a.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	a.mon.Tick() // baseline at the live counters, no delta yet

	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, stewards.WANDailySnapshot{
		Version: 1, Date: "2026-12-31", RxBytes: 100000, TxBytes: 40000,
		WanRxAtSave: 900000, WanTxAtSave: 450000,
	}); err != nil {
		t.Fatal(err)
	}
	a.restoreWANDaily()

	date, rx, tx := a.mon.DailyWAN()
	if date != "2026-12-31" || rx != 700000 || tx != 590000 {
		t.Fatalf("reconstructed daily = %s %d %d, want 2026-12-31 700000 590000", date, rx, tx)
	}

	// Live growth continues on top of the reconstructed totals.
	now = now.Add(5 * time.Second)
	proc["/proc/net/dev"] = wanDailyNetDev(1502000, 1001000)
	a.mon.Tick()
	if _, rx, tx = a.mon.DailyWAN(); rx != 702000 || tx != 591000 {
		t.Fatalf("post-restore growth = %d %d, want 702000 591000", rx, tx)
	}
}
