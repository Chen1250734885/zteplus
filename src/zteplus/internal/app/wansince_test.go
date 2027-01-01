package app

import (
	"context"
	"testing"
	"time"

	"zteplus/internal/stewards"
)

// A plugin hot update on the same boot keeps the observed counter start; a
// reboot (different boot_id) rejects the checkpointed origin because the
// kernel interface counters restarted from zero.
func TestWANCounterOriginSurvivesHotUpdateAndRejectsReboot(t *testing.T) {
	origBoot := readSystemBootID
	t.Cleanup(func() { readSystemBootID = origBoot })
	readSystemBootID = func() string { return "boot-1" }

	loc := time.Local
	base := t.TempDir()
	a1 := newWANDailyTestAppAt(t, base)
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, loc)
	a1.opts.Now = func() time.Time { return now }
	proc := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   wanDailyNetDev(1000, 500),
	}
	a1.mon = stewards.NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	a1.mon.Tick() // baseline, estimated start at 13:00

	// Redial at 13:05: the counters roll back and the new series starts here.
	now = now.Add(5 * time.Minute)
	redial := now
	proc["/proc/net/dev"] = wanDailyNetDev(10, 5)
	a1.mon.Tick()
	now = now.Add(30 * time.Second)
	proc["/proc/net/dev"] = wanDailyNetDev(2000, 900)
	a1.mon.Tick()
	_ = a1.Close(context.Background())

	snap, err := stewards.ReadWANDailySnapshot(a1.wanDailyPath)
	if err != nil {
		t.Fatalf("snapshot after Close: %v", err)
	}
	o, ok := snap.WANOrigins["ppp0"]
	if !ok || !o.Since.Equal(redial) || o.Estimated || o.BootID != "boot-1" || o.Rx != 2000 || o.Tx != 900 {
		t.Fatalf("saved origin = %+v ok=%v, want exact %v at 2000/900 boot-1", o, ok, redial)
	}

	// Hot update: new process, same boot, counters keep growing. Before the
	// restore the first tick can only guess; restore adopts the exact start.
	now = now.Add(10 * time.Second)
	proc2 := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   wanDailyNetDev(2200, 950),
	}
	a2 := newWANDailyTestAppAt(t, base)
	a2.opts.Now = func() time.Time { return now }
	a2.mon = stewards.NewMonitor(proc2, "ppp0", func() time.Time { return now }, nil)
	a2.mon.Tick()
	if w := a2.mon.WAN(); !w.CounterSince.Equal(now) || !w.CounterSinceEstimated {
		t.Fatalf("before restore since=%v estimated=%v, want estimate %v", w.CounterSince, w.CounterSinceEstimated, now)
	}
	a2.restoreWANDaily()
	if w := a2.mon.WAN(); !w.CounterSince.Equal(redial) || w.CounterSinceEstimated {
		t.Fatalf("after restore since=%v estimated=%v, want exact %v", w.CounterSince, w.CounterSinceEstimated, redial)
	}

	// Reboot: kernel counters restarted, the old start must not be adopted.
	readSystemBootID = func() string { return "boot-2" }
	a3 := newWANDailyTestAppAt(t, base)
	a3.opts.Now = func() time.Time { return now }
	proc3 := wanDailyProc{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   wanDailyNetDev(2200, 950),
	}
	a3.mon = stewards.NewMonitor(proc3, "ppp0", func() time.Time { return now }, nil)
	a3.mon.Tick()
	a3.restoreWANDaily()
	if w := a3.mon.WAN(); !w.CounterSince.Equal(now) || !w.CounterSinceEstimated {
		t.Fatalf("reboot since=%v estimated=%v, want estimate %v", w.CounterSince, w.CounterSinceEstimated, now)
	}
}
