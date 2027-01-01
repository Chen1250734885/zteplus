package stewards

import (
	"context"
	"testing"
	"time"
)

func TestWANCounterSinceSingleWAN(t *testing.T) {
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)

	m.Tick()
	w := m.WAN()
	// The first reading cannot know when the kernel counter started: it is
	// reported as "no later than now".
	if !w.CounterSince.Equal(now) || !w.CounterSinceEstimated {
		t.Fatalf("first tick since=%v estimated=%v, want %v true", w.CounterSince, w.CounterSinceEstimated, now)
	}

	// A growing counter keeps the original start.
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/dev", netdevLine(2000, 900))
	m.Tick()
	if w := m.WAN(); !w.CounterSince.Equal(time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)) || !w.CounterSinceEstimated {
		t.Fatalf("growing counter changed since: %+v", w)
	}

	// A rollback (PPPoE redial / interface recreation) restarts the series and
	// the new start is observed directly, not estimated.
	now = now.Add(60 * time.Second)
	proc.set("/proc/net/dev", netdevLine(100, 50))
	m.Tick()
	if w := m.WAN(); !w.CounterSince.Equal(now) || w.CounterSinceEstimated {
		t.Fatalf("reset since=%v estimated=%v, want %v false", w.CounterSince, w.CounterSinceEstimated, now)
	}

	// Only one direction rolling back is enough to mark the series restarted.
	now = now.Add(30 * time.Second)
	proc.set("/proc/net/dev", netdevLine(150, 40))
	m.Tick()
	if w := m.WAN(); !w.CounterSince.Equal(now) || w.CounterSinceEstimated {
		t.Fatalf("tx rollback since=%v estimated=%v, want %v false", w.CounterSince, w.CounterSinceEstimated, now)
	}
}

func TestWANCounterSinceWaitsForTrustedClock(t *testing.T) {
	now := time.Date(1970, 1, 1, 0, 0, 10, 0, time.UTC)
	suspect := true
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.SetClockSuspect(func() bool { return suspect })

	m.Tick()
	if w := m.WAN(); !w.CounterSince.IsZero() || w.CounterSinceEstimated {
		t.Fatalf("untrusted clock recorded since=%v estimated=%v", w.CounterSince, w.CounterSinceEstimated)
	}

	// NTP sync: the series that was already running is stamped from the first
	// trusted observation ("no later than"), never with the 1970 clock.
	suspect = false
	now = time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	proc.set("/proc/net/dev", netdevLine(3000, 1200))
	m.Tick()
	if w := m.WAN(); !w.CounterSince.Equal(now) || !w.CounterSinceEstimated {
		t.Fatalf("post-sync since=%v estimated=%v, want %v true", w.CounterSince, w.CounterSinceEstimated, now)
	}

	// A reset observed while the clock is still untrusted is stamped once the
	// clock becomes trustworthy.
	suspect = true
	now = time.Date(1970, 1, 1, 0, 5, 0, 0, time.UTC)
	proc.set("/proc/net/dev", netdevLine(10, 5))
	m.Tick()
	if w := m.WAN(); !w.CounterSince.IsZero() {
		t.Fatalf("reset under suspect clock kept since=%v", w.CounterSince)
	}
	suspect = false
	now = time.Date(2027, 1, 1, 14, 0, 0, 0, time.UTC)
	proc.set("/proc/net/dev", netdevLine(20, 8))
	m.Tick()
	if w := m.WAN(); !w.CounterSince.Equal(now) || !w.CounterSinceEstimated {
		t.Fatalf("stamp after sync since=%v estimated=%v, want %v true", w.CounterSince, w.CounterSinceEstimated, now)
	}
}

func TestWANCounterSinceDualWANUsesLaterStart(t *testing.T) {
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	proc := &fakeDualProc{files: map[string]string{
		"/proc/net/route": "Iface\tDestination\tGateway\nppp0\t00000000\t01010101\n",
		"/proc/net/dev": "Inter-| Receive | Transmit\n" +
			"  ppp0: 100000 0 0 0 0 0 0 0 20000 0 0 0 0 0 0 0\n" +
			" nbif1: 50000 0 0 0 0 0 0 0 10000 0 0 0 0 0 0 0\n",
		"/proc/meminfo": "MemTotal: 456972 kB\nMemAvailable: 298812 kB\n",
	}}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	m.SetIfaceIPChecker(func(iface string) bool { return true })
	m.SetDualWANProvider(func(context.Context) DualWANMeta {
		return DualWANMeta{Enabled: true, Mode: "policy_bind", WAN1Proto: "PPPoE", WAN2Proto: "DHCP"}
	})
	m.Tick() // both baselines seeded at 13:00:00

	// WAN2 redials at 13:10; WAN1 keeps running.
	now = now.Add(10 * time.Minute)
	proc.files["/proc/net/dev"] = "Inter-| Receive | Transmit\n" +
		"  ppp0: 900000 0 0 0 0 0 0 0 100000 0 0 0 0 0 0 0\n" +
		" nbif1: 100 0 0 0 0 0 0 0 50 0 0 0 0 0 0 0\n"
	m.Tick()
	w := m.WAN()
	if len(w.Interfaces) != 2 {
		t.Fatalf("interfaces = %+v", w.Interfaces)
	}
	w1, w2 := w.Interfaces[0], w.Interfaces[1]
	if !w1.CounterSince.Equal(time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)) || !w1.CounterSinceEstimated {
		t.Fatalf("wan1 since=%v estimated=%v, want 13:00 estimated", w1.CounterSince, w1.CounterSinceEstimated)
	}
	if !w2.CounterSince.Equal(now) || w2.CounterSinceEstimated {
		t.Fatalf("wan2 since=%v estimated=%v, want %v exact", w2.CounterSince, w2.CounterSinceEstimated, now)
	}
	// The aggregate sum is only complete from the later of the two starts.
	if !w.CounterSince.Equal(now) || w.CounterSinceEstimated {
		t.Fatalf("aggregate since=%v estimated=%v, want %v exact", w.CounterSince, w.CounterSinceEstimated, now)
	}

	// WAN2 redials again: the aggregate start moves forward with it.
	now = now.Add(5 * time.Minute)
	proc.files["/proc/net/dev"] = "Inter-| Receive | Transmit\n" +
		"  ppp0: 900500 0 0 0 0 0 0 0 100050 0 0 0 0 0 0 0\n" +
		" nbif1: 10 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n"
	m.Tick()
	if w := m.WAN(); !w.CounterSince.Equal(now) || w.CounterSinceEstimated {
		t.Fatalf("aggregate after wan2 redial since=%v estimated=%v, want %v exact", w.CounterSince, w.CounterSinceEstimated, now)
	}
}

func TestWANCounterSinceSurvivesHotUpdateViaOrigins(t *testing.T) {
	bootID := "boot-1"
	loc := time.Local
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, loc)
	newMon := func(rx, tx uint64) *Monitor {
		proc := &fakeProc{files: map[string]string{
			"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
			"/proc/net/dev":   netdevLine(rx, tx),
		}}
		return NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	}

	// Old process: redial observed at 13:05, traffic then continues.
	m1 := newMon(1000, 500)
	m1.Tick()
	now = now.Add(5 * time.Minute)
	redial := now
	proc := m1.r.(*fakeProc)
	proc.set("/proc/net/dev", netdevLine(10, 5))
	m1.Tick() // observed reset at 13:05
	now = now.Add(20 * time.Second)
	proc.set("/proc/net/dev", netdevLine(900, 400))
	m1.Tick()
	origins := m1.WANOrigins()
	if len(origins) != 1 || !origins["ppp0"].Since.Equal(redial) || origins["ppp0"].Estimated {
		t.Fatalf("origins = %+v, want exact reset at %v", origins, redial)
	}
	for iface, o := range origins {
		o.BootID = bootID
		origins[iface] = o
	}

	// New process after a plugin hot update: first Tick sees the counters
	// still growing (900 -> 1200), so the stored start is adopted as-is.
	now = now.Add(30 * time.Second)
	m2 := newMon(1200, 520)
	m2.Tick()
	if w := m2.WAN(); !w.CounterSince.Equal(now) || !w.CounterSinceEstimated {
		t.Fatalf("before restore since=%v estimated=%v, want estimate at %v", w.CounterSince, w.CounterSinceEstimated, now)
	}
	if !m2.RestoreWANOrigins(origins, bootID) {
		t.Fatal("RestoreWANOrigins rejected a continuous same-boot series")
	}
	if w := m2.WAN(); !w.CounterSince.Equal(redial) || w.CounterSinceEstimated {
		t.Fatalf("after restore since=%v estimated=%v, want exact %v", w.CounterSince, w.CounterSinceEstimated, redial)
	}
	// A later tick must not replace the restored exact start.
	now = now.Add(2 * time.Second)
	proc2 := m2.r.(*fakeProc)
	proc2.set("/proc/net/dev", netdevLine(1500, 700))
	m2.Tick()
	if w := m2.WAN(); !w.CounterSince.Equal(redial) || w.CounterSinceEstimated {
		t.Fatalf("after next tick since=%v estimated=%v, want exact %v", w.CounterSince, w.CounterSinceEstimated, redial)
	}

	// Different boot (reboot): the kernel counters restarted, reject the origin.
	m3 := newMon(1200, 520)
	m3.Tick()
	if m3.RestoreWANOrigins(origins, "boot-2") {
		t.Fatal("origin from another boot must be rejected")
	}

	// Same boot but the counters went backwards: the interface restarted after
	// the checkpoint, reject the stale origin.
	now = now.Add(time.Minute)
	m4 := newMon(500, 100)
	m4.Tick()
	if m4.RestoreWANOrigins(origins, bootID) {
		t.Fatal("origin with larger saved counters must be rejected")
	}

	// Unverified clock: never restore a dated origin.
	m5 := newMon(1200, 520)
	m5.SetClockSuspect(func() bool { return true })
	m5.Tick()
	if m5.RestoreWANOrigins(origins, bootID) {
		t.Fatal("origin must not be restored while the clock is unverified")
	}
}

func TestWANCounterSinceMissingInterfaceKeepsOrigin(t *testing.T) {
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\n",
		"/proc/net/dev":   "Inter-| Receive | Transmit\n  ppp0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n",
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.Tick()
	start := now

	// ppp0 vanishes for one read (redial in progress) and comes back with a
	// fresh counter: the series restarted at the reappearance.
	now = now.Add(10 * time.Second)
	proc.set("/proc/net/dev", "Inter-| Receive | Transmit\n  eth0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n")
	m.Tick()
	if got := m.WANOrigins()["ppp0"]; !got.Since.Equal(start) {
		t.Fatalf("missing interface touched origin: %+v", got)
	}
	now = now.Add(10 * time.Second)
	proc.set("/proc/net/dev", "Inter-| Receive | Transmit\n  ppp0: 5 0 0 0 0 0 0 0 2 0 0 0 0 0 0 0\n")
	m.Tick()
	if w := m.WAN(); !w.CounterSince.Equal(now) || w.CounterSinceEstimated {
		t.Fatalf("reappeared since=%v estimated=%v, want %v exact", w.CounterSince, w.CounterSinceEstimated, now)
	}
}
