package stewards

import (
	"strings"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestEstimateDevicesMultiIPv6NoDoubleCount(t *testing.T) {
	ct := strings.Join([]string{
		// Device 1: 1 IPv4 WAN + 2 privacy IPv6 WAN + 1 ULA IPv6 LAN (non-WAN)
		"ipv4 2 tcp 6 300 ESTABLISHED src=192.168.5.10 dst=1.1.1.1 sport=41001 dport=443 src=1.1.1.1 dst=203.0.113.5 sport=443 dport=41001 [ASSURED]",
		"ipv6 10 tcp 6 300 ESTABLISHED src=2001:0db8:0000:0000:0000:0000:0000:0010 dst=2606:4700::1111 sport=41002 dport=443 src=2606:4700::1111 dst=2001:db8::10 sport=443 dport=41002 [ASSURED]",
		"ipv6 10 tcp 6 300 ESTABLISHED src=2001:db8::11 dst=2606:4700::1111 sport=41003 dport=443 src=2606:4700::1111 dst=2001:db8::11 sport=443 dport=41003 [ASSURED]",
		"ipv6 10 tcp 6 300 ESTABLISHED src=fd00::10 dst=fd00::1 sport=41004 dport=443 [ASSURED]",
		// Device 2: 1 IPv4 WAN
		"ipv4 2 tcp 6 300 ESTABLISHED src=192.168.5.20 dst=8.8.8.8 sport=42001 dport=443 src=8.8.8.8 dst=203.0.113.5 sport=443 dport=42001 [ASSURED]",
	}, "\n") + "\n"

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route":        "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":          netdevLine(0, 0),
		"/proc/net/nf_conntrack": ct,
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.Tick()
	m.mu.Lock()
	m.lastStatus.RxBps = 4000
	m.lastStatus.TxBps = 2000
	m.lastStatus.DailyRxBytes = 40000
	m.lastStatus.DailyTxBytes = 20000
	m.mu.Unlock()

	devs := []model.Device{
		{
			MAC:       "02:00:00:00:00:10",
			IP:        "192.168.5.10",
			IPv6:      "2001:0db8::10", // intentionally un-normalized & repeated in IPv6Addrs
			IPv6Addrs: []string{"2001:db8::10", "2001:0db8::10", "2001:db8::11", "fd00::10", "192.168.5.10"},
		},
		{
			MAC: "02:00:00:00:00:20",
			IP:  "192.168.5.20",
		},
	}
	est := m.EstimateDevices(devs)
	// Device 1: 4 total conns (1 v4 + 2 global v6 + 1 ULA), 3/4 WAN share = 3000/1500 bps.
	if est[0].ConnCount != 4 || est[0].RxBpsEst != 3000 || est[0].TxBpsEst != 1500 || est[0].RxBytesEst != 30000 || est[0].TxBytesEst != 15000 {
		t.Fatalf("multi-IPv6 device1 mismatch (possible double count): %+v", est[0])
	}
	// Device 2: 1 total conn, 1/4 WAN share = 1000/500 bps.
	if est[1].ConnCount != 1 || est[1].RxBpsEst != 1000 || est[1].TxBpsEst != 500 {
		t.Fatalf("device2 mismatch: %+v", est[1])
	}
}

func TestMonitorClockJumpResilience(t *testing.T) {
	now := time.Date(1970, 1, 1, 0, 0, 10, 0, time.UTC)
	suspect := true
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.SetClockSuspect(func() bool { return suspect })

	// Cold-boot baseline and accumulation across minute boundary while suspect.
	m.Tick()
	now = now.Add(90 * time.Second) // 1970-01-01 00:01:40
	proc.set("/proc/net/dev", netdevLine(6000, 2500))
	m.Tick()
	m.Flush()

	if w := m.WAN(); w.DailyRxBytes != 5000 || w.DailyTxBytes != 2000 {
		t.Fatalf("daily bytes lost while suspect: %+v", w)
	}
	if h := m.History(); len(h) != 0 {
		t.Fatalf("suspect clock must not emit historical buckets, got %+v", h)
	}

	// Simulate NTP step from 1970 to 2026: suspect transitions true -> false.
	suspect = false
	now = time.Date(2026, 12, 28, 15, 30, 10, 0, time.UTC)
	proc.set("/proc/net/dev", netdevLine(9000, 4000))
	m.Tick()

	if w := m.WAN(); w.DailyRxBytes != 8000 || w.DailyTxBytes != 3500 {
		t.Fatalf("NTP clock jump wiped accumulated daily bytes: %+v", w)
	}
	if h := m.History(); len(h) != 0 {
		t.Fatalf("clock-jump tick must not fold unsynced accumulation into a 1m bucket, got %+v", h)
	}

	// Next synced 2s tick starts a clean 2026 bucket with only its own delta.
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/dev", netdevLine(9500, 4200))
	m.Tick()
	h := m.History()
	if len(h) != 1 || h[0].Time.Year() != 2026 || h[0].RxBytes != 500 || h[0].TxBytes != 200 {
		t.Fatalf("expected clean 2026 bucket with only post-sync 2s delta, got %+v", h)
	}

	// Normal midnight rollover when synced must still reset daily counters.
	now = time.Date(2026, 12, 29, 0, 0, 10, 0, time.UTC)
	proc.set("/proc/net/dev", netdevLine(10500, 4700))
	m.Tick()
	if w := m.WAN(); w.DailyRxBytes != 1000 || w.DailyTxBytes != 500 {
		t.Fatalf("normal midnight rollover did not reset daily bytes: %+v", w)
	}
}

func TestMonitorPCDNPureUploadNoOscillation(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var alerts int
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(0, 0),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, func(ev model.Event) {
		if ev.Type == model.EventPCDN {
			alerts++
		}
	})
	m.SetPCDN(PCDNConfig{Enabled: true, RatioThreshold: 0.80, MinUploadMiB: 10, WindowMinutes: 60})
	m.Tick() // baseline

	// Pure upload (0 download) exceeding MinUploadMiB triggers once and must stay
	// active without alternating-tick recovery/re-alert spam.
	tx := uint64(12 << 20)
	for i := 0; i < 6; i++ {
		now = now.Add(2 * time.Second)
		tx += 1 << 20
		proc.set("/proc/net/dev", netdevLine(0, tx))
		m.Tick()
		if !m.WAN().PCDNAlert {
			t.Fatalf("tick %d: pure-upload PCDNAlert oscillated off", i)
		}
	}
	if alerts != 1 {
		t.Fatalf("pure-upload PCDN alert fired %d times, want 1", alerts)
	}
}

func TestConntrackFieldBoundaries(t *testing.T) {
	const prefix = "ipv4 2 udp 17 30 src=192.0.2.1\u2003dst=8.8.8.8 sport="
	lines := []string{
		prefix + "1 dport=53 src=8.8.8.8 [UNREPLIED]",
		prefix + "2 dport=53 [UNREPLIED] src=8.8.8.8",
		prefix + "2 dport=53 src=8.8.8.8",
		prefix + "3 dport=53 src=192.168.1.1",
		"ipv6 10 udp 17 30 src=2001:0db8::1 dst=2606:4700:4700::1111 sport=1 dport=53 src=2606:4700:4700::1111",
		"ipv6 10 udp 17 30 src=2001:db8::1 dst=2606:4700:4700::1111 sport=1 dport=53 src=2606:4700:4700::1111",
	}
	got := scanConntrackStats(strings.NewReader(strings.Join(lines, "\n")))
	if got.total != 4 || got.perIP["192.0.2.1"] != 3 || got.wanPerIP["192.0.2.1"] != 1 || got.wanPerIP["2001:db8::1"] != 1 {
		t.Fatalf("stats=%+v", got)
	}
}
