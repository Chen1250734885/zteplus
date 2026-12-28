package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/util"
)

func startDeterministicLoopbackDNS(t *testing.T, failSuffix string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			var labels []string
			pos := 12
			for pos < n {
				l := int(buf[pos])
				pos++
				if l == 0 || pos+l > n {
					break
				}
				labels = append(labels, strings.ToLower(string(buf[pos:pos+l])))
				pos += l
			}
			qname := strings.Join(labels, ".")
			resp := make([]byte, 0, n+16)
			resp = append(resp, buf[:n]...)
			resp[2] = 0x81 // QR=1, RD=1
			if failSuffix != "" && strings.HasSuffix(qname, failSuffix) {
				resp[3] = 0x82 // RA=1, SERVFAIL
			} else {
				resp[3] = 0x80 // RA=1, NOERROR
				binary.BigEndian.PutUint16(resp[6:8], 1)
				resp = append(resp,
					0xc0, 0x0c,
					0x00, 0x01, 0x00, 0x01,
					0x00, 0x00, 0x00, 0x3c,
					0x00, 0x04,
					203, 0, 113, 53,
				)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestAppSignedHostCallbacksAndDNSPrivacy(t *testing.T) {
	a := newTestApp(t)
	fakeUp := startDeterministicLoopbackDNS(t, "failing-host.secret.example")
	if err := a.dns.ApplyResolverConfig(dnsguard.ResolverConfig{
		Upstreams:     []dnsguard.ResolverUpstream{{ID: "fake", Name: "fake-loopback", Address: fakeUp}},
		StockFallback: false,
	}); err != nil {
		t.Fatalf("ApplyResolverConfig: %v", err)
	}
	a.dns.SetManualRules(nil, []string{"ads.blocked.example"})
	makeQ := func(domain string) []byte {
		q, err := buildAQuery(domain, 0x1234)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	a.dns.Process(makeQ("ads.blocked.example"), "192.0.2.10", "udp")
	a.dns.Process(makeQ("private-browse.secret.example"), "192.0.2.10", "udp")
	a.dns.Process(makeQ("failing-host.secret.example"), "192.0.2.10", "udp")

	opts := a.signedHostOptions()
	if opts.TrafficSummarySnapshot == nil || opts.DeviceTrafficSnapshot == nil ||
		opts.DNSStatsSnapshot == nil || opts.SystemHealthSnapshot == nil {
		t.Fatal("expected all 4 host_api snapshot callbacks to be wired")
	}

	rawDNS, err := json.Marshal(opts.DNSStatsSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"top_blocked", "top_queried", "top_failing",
		"ads.blocked.example", "private-browse.secret.example", "failing-host.secret.example",
	} {
		if bytes.Contains(rawDNS, []byte(forbidden)) {
			t.Fatalf("DNSStatsSnapshot leaked %q: %s", forbidden, rawDNS)
		}
	}
	if !bytes.Contains(rawDNS, []byte(`"queries_total":3`)) || !bytes.Contains(rawDNS, []byte(`"blocked_total":1`)) || !bytes.Contains(rawDNS, []byte(`"failed_total":1`)) {
		t.Fatalf("DNSStatsSnapshot missing expected aggregate counts: %s", rawDNS)
	}

	adminAn := a.DNSAnalytics(10)
	if len(adminAn.TopBlocked) == 0 || len(adminAn.TopQueried) == 0 || len(adminAn.TopFailing) == 0 {
		t.Fatalf("admin DNSAnalytics missing expected lists: blocked=%+v queried=%+v failing=%+v", adminAn.TopBlocked, adminAn.TopQueried, adminAn.TopFailing)
	}
	if raw, err := json.Marshal(opts.TrafficSummarySnapshot()); err != nil || !bytes.Contains(raw, []byte(`"telemetry"`)) {
		t.Fatalf("TrafficSummarySnapshot unexpected: %s (%v)", raw, err)
	}
	if raw, err := json.Marshal(opts.DeviceTrafficSnapshot(7, false)); err != nil || !bytes.Contains(raw, []byte(`"devices"`)) {
		t.Fatalf("DeviceTrafficSnapshot unexpected: %s (%v)", raw, err)
	}
	if raw, err := json.Marshal(opts.SystemHealthSnapshot()); err != nil || !bytes.Contains(raw, []byte(`"cpu_percent"`)) {
		t.Fatalf("SystemHealthSnapshot unexpected: %s (%v)", raw, err)
	}
}

func TestAppHAStateEnrichedAndDeviceTrafficWANCrossCheck(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	a := newTestApp(t)
	a.opts.Now = func() time.Time { return now }
	a.telemetry = stewards.NewTelemetryStore(a.hw.Tier, a.now)

	const mib = uint64(1024 * 1024)
	a.devTraffic.RecordDelta("02:aa:bb:cc:dd:01", 50*mib, 1000*mib, "wifi", now)
	_ = a.store.Update(func(c *config.Config) error {
		c.PCDN.RatioThreshold = 0.8
		c.PCDN.MinUploadMiB = 100
		return nil
	})

	// Incomplete coverage MUST NOT clear PCDNSuspect.
	a.telemetry.RecordSample(stewards.TelemetrySampleInput{
		Time:       now,
		WanRxDelta: 20 * mib,
		WanTxDelta: 10 * mib,
	})
	partialDT := a.DeviceTraffic(1, false)
	if len(partialDT.Devices) != 1 || !partialDT.Devices[0].PossibleLocalTransfer || !partialDT.Devices[0].PCDNSuspect {
		t.Fatalf("incomplete WAN coverage must not clear PCDNSuspect: %+v", partialDT.Devices)
	}

	// Full calendar-day coverage suppresses local-transfer PCDN false positives.
	a.telemetry = stewards.NewTelemetryStore(a.hw.Tier, a.now)
	dayStart := util.DayFloor(now)
	for ts := dayStart; !ts.After(now); ts = ts.Add(stewards.TelemetryBucketInterval) {
		in := stewards.TelemetrySampleInput{Time: ts}
		if ts.Equal(dayStart) {
			in.WanRxDelta = 20 * mib
			in.WanTxDelta = 10 * mib
		}
		a.telemetry.RecordSample(in)
	}

	dt := a.DeviceTraffic(1, false)
	if len(dt.Devices) != 1 {
		t.Fatalf("expected 1 device in traffic report, got %+v", dt.Devices)
	}
	item := dt.Devices[0]
	if item.TrafficScope != "lan_and_wan" || !item.PossibleLocalTransfer || item.PCDNSuspect {
		t.Fatalf("expected local-transfer false-positive suppression with full coverage, got %+v", item)
	}
	if dt.WANTotalRxBytes != 20*mib || dt.WANTotalTxBytes != 10*mib {
		t.Fatalf("unexpected WAN totals in report: rx=%d tx=%d", dt.WANTotalRxBytes, dt.WANTotalTxBytes)
	}

	ha := a.HAState()
	if ha.System == nil || ha.USB == nil || ha.PCDN == nil {
		t.Fatalf("expected HAState System/USB/PCDN to be populated: sys=%v usb=%v pcdn=%v", ha.System, ha.USB, ha.PCDN)
	}
	if ha.PCDN.SuspectCount != 0 {
		t.Fatalf("NAS LAN transfer should not count as HA PCDN suspect: %+v", ha.PCDN)
	}

	// TopUploaders ranks PCDN suspects by TxBytes descending.
	a.devTraffic.RecordDelta("02:aa:bb:cc:dd:02", 100*mib, 500*mib, "laninfo", now)
	a.devTraffic.RecordDelta("02:aa:bb:cc:dd:03", 500*mib, 450*mib, "laninfo", now)
	ha2 := a.HAState()
	if ha2.PCDN.SuspectCount != 2 || len(ha2.PCDN.TopUploaders) != 2 || ha2.PCDN.TopUploaders[0] != "02:aa:bb:cc:dd:02" {
		t.Fatalf("expected TopUploaders sorted by TxBytes desc, got %+v", ha2.PCDN)
	}
}

func TestAppConntrackSummaryEnrichmentAndEvents(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	a := newTestApp(t)
	a.opts.Now = func() time.Time { return now }
	a.telemetry = stewards.NewTelemetryStore(a.hw.Tier, a.now)

	a.ip6NeighRunner = func(context.Context) ([]byte, error) {
		return []byte("2001:db8::42 dev br0 lladdr 02:11:22:33:44:55 REACHABLE\nfe80::1 dev br0 lladdr 02:11:22:33:44:55 REACHABLE\n"), nil
	}
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	if err := os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.0.2.55 0x1 0x2 02:11:22:33:44:55 * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.devs = stewards.NewDeviceRegistry(arpPath, "", a.store.Get().Devices, a.now)
	alias := "LivingRoomTV"
	if _, err := a.UpdateDevice("02:11:22:33:44:55", server.DevicePatch{Alias: &alias}); err != nil {
		t.Fatal(err)
	}
	a.devs.Refresh()
	if neigh := a.readIPv6Neighbors(); neigh != nil {
		a.devs.SetIPv6Neighbors(neigh)
	}
	dev, ok := a.devs.Get("02:11:22:33:44:55")
	if !ok || len(dev.IPv6Addrs) != 1 || dev.IPv6Addrs[0] != "2001:db8::42" {
		t.Fatalf("expected IPv6 neighbor enrichment, got %+v", dev)
	}

	procPath := filepath.Join(dir, "nf_conntrack")
	maxPath := filepath.Join(dir, "nf_conntrack_max")
	sample := "ipv4 2 tcp 6 431800 ESTABLISHED src=192.0.2.55 dst=203.0.113.10 sport=50000 dport=443 src=203.0.113.10 dst=198.51.100.1 sport=443 dport=50000 [ASSURED] mark=0 use=2\n"
	if err := os.WriteFile(procPath, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(maxPath, []byte("20000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cs, err := a.ConntrackSummary(netcap.ConntrackSummaryOpts{ProcPath: procPath, MaxPath: maxPath, TopN: 5})
	if err != nil {
		t.Fatalf("ConntrackSummary: %v", err)
	}
	if len(cs.TopClients) != 1 || cs.TopClients[0].MAC != "02:11:22:33:44:55" || cs.TopClients[0].Alias != alias {
		t.Fatalf("expected enriched TopClients, got %+v", cs.TopClients)
	}

	a.publishDeviceEvents([]model.Device{{MAC: "02:11:22:33:44:55", IP: "192.0.2.55", Online: true}})
	a.publishDeviceEvents([]model.Device{
		{MAC: "02:11:22:33:44:55", IP: "192.0.2.55", Online: true},
		{MAC: "02:11:22:33:44:77", IP: "192.0.2.77", Hostname: "new-phone", Online: true},
	})
	a.onPCDNAlert(model.Event{Message: "high upload", Data: map[string]string{"ratio": "1.25", "upload_mib": "600"}})
	a.condition("cpu_high", "CPU high", true)

	incs := a.ReadIncidents("", time.Time{}, 10)
	gotKinds := map[string]bool{}
	for _, inc := range incs {
		gotKinds[inc.Kind] = true
	}
	for _, want := range []string{stewards.IncidentKindDeviceNew, stewards.IncidentKindPCDNAlert, stewards.IncidentKindHealthAlert} {
		if !gotKinds[want] {
			t.Fatalf("missing incident kind %q in %+v", want, incs)
		}
	}
}

func TestAppTelemetryClockSuspectAndWANDeltaNoDoubleCount(t *testing.T) {
	epoch := clock.BuildEpoch()
	a := newTestApp(t)
	a.opts.Now = func() time.Time { return epoch }
	a.setClockResult(clock.StartupResult{Clamped: true, SNTPOK: false, Epoch: epoch})
	if !a.telemetryClockSuspect() {
		t.Fatal("failed-SNTP build-epoch clamped startup must mark telemetryClockSuspect() == true")
	}

	syncedNow := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	a.opts.Now = func() time.Time { return syncedNow }
	a.setClockResult(clock.StartupResult{Clamped: true, SNTPOK: true, Epoch: epoch})
	if a.telemetryClockSuspect() {
		t.Fatal("SNTP-synced clock must not remain suspect")
	}

	a.telemetry = stewards.NewTelemetryStore(a.hw.Tier, a.now)
	a.recordTelemetrySample(model.TrafficSample{Time: syncedNow, RxTotal: 1000, TxTotal: 500, RxDelta: 100, TxDelta: 50})
	a.recordTelemetrySample(model.TrafficSample{Time: syncedNow.Add(2 * time.Second), RxTotal: 50000, TxTotal: 25000, RxDelta: 200, TxDelta: 75})
	sum := a.telemetry.Summary(time.Hour)
	if sum.TotalWanRxBytes != 300 || sum.TotalWanTxBytes != 125 {
		t.Fatalf("WAN telemetry double-counted RxTotal/TxTotal instead of reconciled RxDelta/TxDelta: %+v", sum)
	}
}

func TestAppSharedUSBEjectLatch(t *testing.T) {
	a := newTestApp(t)
	drive, id, _ := setupBoundUSBForBackupTest(t, a, 512<<20)
	if err := a.EjectUSBVolume(t.Context()); err != nil {
		t.Fatal(err)
	}
	m, err := a.openSignedHost()
	if err != nil {
		t.Fatal(err)
	}
	a.pluginHost.signed.Store(m)
	if !m.IsVolumeEjected(id) {
		t.Fatal("new manager missed prior eject")
	}
	for range 2 {
		if _, err := a.BindUSBVolume(drive); err != nil {
			t.Fatal(err)
		}
		if m.IsVolumeEjected(id) || a.isUSBVolumeEjectedLocal(id) {
			t.Fatal("rebind left eject latched")
		}
		if err := m.EjectUSB(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !a.isUSBVolumeEjectedLocal(id) {
			t.Fatal("manager eject did not update app")
		}
	}
}

func TestAppDNSClearDuringIncident(t *testing.T) {
	for _, kind := range []string{stewards.IncidentKindPCDNAlert, stewards.IncidentKindDNSErrorSpike} {
		t.Run(kind, func(t *testing.T) {
			a := newTestApp(t)
			up := startDeterministicLoopbackDNS(t, "failed.example")
			if err := a.dns.ApplyResolverConfig(dnsguard.ResolverConfig{Upstreams: []dnsguard.ResolverUpstream{{ID: "fake", Name: "fake-loopback", Address: up}}}); err != nil {
				t.Fatal(err)
			}
			for i := range 10 {
				q, err := buildAQuery(string(rune('a'+i))+".failed.example", uint16(i+1))
				if err != nil {
					t.Fatal(err)
				}
				a.dns.Process(q, "192.0.2.10", "udp")
			}
			if an := a.dns.Analytics(5); len(an.TopFailing) == 0 || len(an.TopQueried) == 0 {
				t.Fatal("missing seed domains")
			}
			now := a.now()
			var paused atomic.Bool
			ready, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			a.opts.Now = func() time.Time {
				if !paused.Swap(true) {
					close(ready)
					<-resume
				}
				return now
			}
			go func() {
				defer close(done)
				if kind == stewards.IncidentKindPCDNAlert {
					a.onPCDNAlert(model.Event{Message: "alert"})
				} else {
					a.recordTelemetrySample(model.TrafficSample{Time: now})
				}
			}()
			select {
			case <-ready:
			case <-done:
				t.Fatal("incident never reached clock barrier")
			}
			a.ClearAdblockLogs()
			close(resume)
			<-done
			if incs := a.ReadIncidents(kind, time.Time{}, 10); len(incs) != 1 || len(incs[0].TopDomains) != 0 {
				t.Fatalf("unexpected incidents: %+v", incs)
			}
		})
	}
}
