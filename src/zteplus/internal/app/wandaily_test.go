package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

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
