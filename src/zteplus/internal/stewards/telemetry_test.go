package stewards

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/hwprofile"
)

func TestTelemetryTierCapacitiesAndEviction(t *testing.T) {
	cases := []struct {
		tier      hwprofile.Tier
		buckets   int
		incidents int
	}{
		{hwprofile.TierCompact, 96, 16},
		{hwprofile.TierStandard, 288, 32},
		{hwprofile.TierPro, 672, 64},
		{hwprofile.TierUltra, 1344, 96},
		{hwprofile.Tier("unknown"), 288, 32},
	}
	for _, tc := range cases {
		bCap, iCap := TelemetryCapacityForTier(tc.tier)
		if bCap != tc.buckets || iCap != tc.incidents {
			t.Fatalf("tier %q: got (%d, %d), want (%d, %d)", tc.tier, bCap, iCap, tc.buckets, tc.incidents)
		}
	}

	// Verify FIFO eviction on compact tier (96 buckets, 16 incidents).
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cur := base
	s := NewTelemetryStore(hwprofile.TierCompact, func() time.Time { return cur })
	for i := 0; i < 100; i++ {
		ts := base.Add(time.Duration(i) * TelemetryBucketInterval)
		cur = ts
		s.RecordSample(TelemetrySampleInput{
			Time:       ts,
			WanRxDelta: uint64(i + 1),
		})
	}
	buckets := s.Buckets(0, 0)
	// 96 flushed buckets in ring + 1 current in-progress bucket = 97.
	if len(buckets) != 97 {
		t.Fatalf("got %d buckets (expected 96 ring + 1 current)", len(buckets))
	}
	// Oldest retained flushed bucket should be index 3 (0, 1, 2 evicted).
	if buckets[0].WanRxBytes != 4 {
		t.Fatalf("oldest bucket WanRxBytes = %d, want 4", buckets[0].WanRxBytes)
	}
	if buckets[len(buckets)-1].WanRxBytes != 100 {
		t.Fatalf("newest bucket WanRxBytes = %d, want 100", buckets[len(buckets)-1].WanRxBytes)
	}

	// Incident ring evicts oldest beyond 16.
	for i := 1; i <= 20; i++ {
		inc := s.RecordIncident(IncidentSnapshot{
			Kind:     IncidentKindHealthAlert,
			Severity: IncidentSeverityWarn,
			Summary:  fmt.Sprintf("alert-%d", i),
		})
		if inc.ID != uint64(i) {
			t.Fatalf("incident ID = %d, want %d", inc.ID, i)
		}
	}
	incs := s.Incidents("", 0)
	if len(incs) != 16 {
		t.Fatalf("got %d incidents, want 16", len(incs))
	}
	if incs[0].ID != 20 || incs[len(incs)-1].ID != 5 {
		t.Fatalf("incident order/eviction wrong: newest=%d oldest=%d", incs[0].ID, incs[len(incs)-1].ID)
	}
}

func TestTelemetryBucketAggregationRolloverAndSummary(t *testing.T) {
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	now := t0
	s := NewTelemetryStore(hwprofile.TierStandard, func() time.Time { return now })

	if flushed := s.RecordSample(TelemetrySampleInput{
		Time:             t0.Add(2 * time.Minute),
		WanRxDelta:       1000,
		WanTxDelta:       500,
		RxBps:            100,
		TxBps:            50,
		CPUPercent:       20,
		MemAvailBytes:    200 << 20,
		MemTotalBytes:    512 << 20,
		Conntrack:        400,
		FFEOverflowDelta: 2,
		TempC:            55.5,
		DNSQueriesDelta:  10,
		DNSBlockedDelta:  2,
		DNSFailedDelta:   1,
		DNSAvgLatencyMs:  10,
		OnlineDevices:    8,
	}); flushed != nil {
		t.Fatalf("unexpected flush on first sample: %+v", flushed)
	}
	if flushed := s.RecordSample(TelemetrySampleInput{
		Time:             t0.Add(10 * time.Minute),
		WanRxDelta:       3000,
		WanTxDelta:       1500,
		RxBps:            400,
		TxBps:            200,
		CPUPercent:       40,
		MemAvailBytes:    180 << 20,
		Conntrack:        900,
		FFEOverflowDelta: 3,
		TempC:            61.25,
		DNSQueriesDelta:  30,
		DNSBlockedDelta:  6,
		DNSFailedDelta:   0,
		DNSAvgLatencyMs:  30,
		OnlineDevices:    12,
	}); flushed != nil {
		t.Fatalf("unexpected flush within same 15m bucket: %+v", flushed)
	}

	// Rollover into 10:15 bucket returns finalized 10:00 bucket.
	now = t0.Add(15 * time.Minute)
	flushed := s.RecordSample(TelemetrySampleInput{
		Time:            now,
		WanRxDelta:      2000,
		WanTxDelta:      3000,
		RxBps:           250,
		TxBps:           500,
		CPUPercent:      60,
		MemAvailBytes:   150 << 20,
		Conntrack:       1200,
		TempC:           65,
		DNSQueriesDelta: 10,
		DNSBlockedDelta: 2,
		DNSFailedDelta:  2,
		DNSAvgLatencyMs: 50,
		OnlineDevices:   15,
	})
	if flushed == nil {
		t.Fatal("expected flushed bucket on rollover")
	}
	if flushed.Time != "2026-12-29T10:00:00Z" || flushed.DurationSec != 480 {
		t.Fatalf("unexpected flushed time/duration: %+v", flushed)
	}
	if flushed.WanRxBytes != 4000 || flushed.WanTxBytes != 2000 || flushed.UploadRatio != 0.5 {
		t.Fatalf("unexpected flushed bytes/ratio: %+v", flushed)
	}
	if flushed.CPUAverage != 30 || flushed.CPUPeak != 40 || flushed.MinMemAvailBytes != 180<<20 {
		t.Fatalf("unexpected cpu/mem stats: %+v", flushed)
	}
	// Weighted DNS latency: (10*10 + 30*30) / 40 = 25ms.
	if flushed.DNSQueries != 40 || flushed.DNSBlocked != 8 || flushed.DNSFailures != 1 || flushed.DNSAvgLatencyMs != 25 {
		t.Fatalf("unexpected dns stats: %+v", flushed)
	}
	if flushed.FFEOverflow != 5 || flushed.MaxTempC != 61.25 || flushed.OnlineDevicesPeak != 12 {
		t.Fatalf("unexpected hw stats: %+v", flushed)
	}

	s.RecordIncident(IncidentSnapshot{Kind: IncidentKindPCDNAlert, Severity: IncidentSeverityWarn, Summary: "high upload"})
	s.RecordIncident(IncidentSnapshot{Kind: IncidentKindConntrackSpike, Severity: IncidentSeverityError, Summary: "ct spike"})
	s.RecordIncident(IncidentSnapshot{Kind: IncidentKindPCDNAlert, Severity: IncidentSeverityWarn, Summary: "high upload 2"})

	sum := s.Summary(time.Hour)
	if sum.BucketCount != 2 || sum.TotalWanRxBytes != 6000 || sum.TotalWanTxBytes != 5000 {
		t.Fatalf("unexpected summary totals: %+v", sum)
	}
	if sum.CPUAverage != 40 || sum.CPUPeak != 60 || sum.MinMemAvailBytes != 150<<20 || sum.ConntrackPeak != 1200 {
		t.Fatalf("unexpected summary resource stats: %+v", sum)
	}
	// Weighted DNS latency across 50 queries: (25*40 + 50*10) / 50 = 30ms.
	if sum.DNSQueries != 50 || sum.DNSBlocked != 10 || sum.DNSBlockRate != 0.2 || sum.DNSAvgLatencyMs != 30 {
		t.Fatalf("unexpected summary dns stats: %+v", sum)
	}
	if sum.IncidentCount != 3 || sum.IncidentsByKind[IncidentKindPCDNAlert] != 2 || sum.IncidentsByKind[IncidentKindConntrackSpike] != 1 {
		t.Fatalf("unexpected summary incidents: %+v", sum)
	}

	// Backward clock jump marks prior in-progress bucket suspect.
	back := s.RecordSample(TelemetrySampleInput{
		Time:       t0.Add(-30 * time.Minute),
		WanRxDelta: 99,
	})
	if back == nil || !back.ClockSuspect {
		t.Fatalf("expected backward clock jump to flush prior bucket as ClockSuspect, got %+v", back)
	}

	// Window and limit filtering.
	now = t0.Add(20 * time.Minute)
	limited := s.Buckets(30*time.Minute, 1)
	if len(limited) != 1 || limited[0].Time != "2026-12-29T10:15:00Z" {
		t.Fatalf("unexpected limited buckets: %+v", limited)
	}
	if got := s.Incidents(IncidentKindPCDNAlert, 1); len(got) != 1 || got[0].Summary != "high upload 2" {
		t.Fatalf("unexpected filtered incidents: %+v", got)
	}
}

func TestTelemetryIncidentSanitizationAndCloning(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	s := NewTelemetryStore(hwprofile.TierStandard, func() time.Time { return now })

	extra := map[string]string{
		"api_token":     "super-secret-value",
		"wifi_password": "pw",
		"reason":        "upload\nspike\tdetected",
	}
	for i := 0; i < 20; i++ {
		extra[fmt.Sprintf("k%02d", i)] = strings.Repeat("v", 250)
	}
	devs := make([]IncidentDevice, 8)
	for i := range devs {
		devs[i] = IncidentDevice{MAC: fmt.Sprintf("02:00:00:00:00:%02x", i), Name: "dev\nname", RxBps: -10, TxBps: int64(i * 100)}
	}
	domains := []string{"A.EXAMPLE.", "b.example", "c.example", "d.example", "e.example", "f.example"}

	recorded := s.RecordIncident(IncidentSnapshot{
		Kind:       " PCDN_Alert ",
		Severity:   "warning",
		Summary:    "line1\nline2",
		TopDevices: devs,
		TopDomains: domains,
		Extra:      extra,
	})
	if recorded.Kind != IncidentKindPCDNAlert || recorded.Severity != IncidentSeverityWarn {
		t.Fatalf("unexpected normalized kind/severity: %+v", recorded)
	}
	if len(recorded.TopDevices) != 5 || len(recorded.TopDomains) != 5 || len(recorded.Extra) != maxIncidentExtraKeys {
		t.Fatalf("caps not enforced: devs=%d domains=%d extra=%d", len(recorded.TopDevices), len(recorded.TopDomains), len(recorded.Extra))
	}
	if recorded.TopDevices[0].RxBps != 0 || recorded.TopDevices[0].Name != "dev name" {
		t.Fatalf("device not sanitized: %+v", recorded.TopDevices[0])
	}
	if recorded.TopDomains[0] != "a.example" {
		t.Fatalf("domain not normalized: %+v", recorded.TopDomains)
	}
	if recorded.Extra["api_token"] != "[redacted]" {
		t.Fatalf("sensitive extra key not redacted: %+v", recorded.Extra["api_token"])
	}
	if strings.Contains(recorded.Summary, "\n") {
		t.Fatalf("control chars not stripped: %q", recorded.Summary)
	}

	// Mutating returned copy must not affect stored snapshot.
	recorded.TopDomains[0] = "mutated.example"
	recorded.Extra["api_token"] = "leaked"
	fetched := s.Incidents("", 1)[0]
	if fetched.TopDomains[0] != "a.example" || fetched.Extra["api_token"] != "[redacted]" {
		t.Fatalf("stored incident mutated by caller: %+v", fetched)
	}
}

func TestTelemetryStoreConcurrentAccess(t *testing.T) {
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	s := NewTelemetryStore(hwprofile.TierCompact, func() time.Time { return now })
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				s.RecordSample(TelemetrySampleInput{
					Time:       now.Add(time.Duration(i) * time.Minute),
					WanRxDelta: uint64(id + 1),
					CPUPercent: float64(i % 100),
				})
				if i%10 == 0 {
					s.RecordIncident(IncidentSnapshot{Kind: IncidentKindHealthAlert, Severity: IncidentSeverityInfo, Summary: "tick"})
				}
				if i%15 == 0 {
					_ = s.Buckets(time.Hour, 10)
					_ = s.Incidents("", 5)
					_ = s.Summary(time.Hour)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestTelemetryUnalignedWindowAndClearIncidentDomains(t *testing.T) {
	// Unaligned 12:07 query for 1h MUST include 11:00-11:15 bucket.
	now := time.Date(2026, 12, 29, 12, 7, 0, 0, time.UTC)
	store := NewTelemetryStore(hwprofile.TierStandard, func() time.Time { return now })
	b1100 := time.Date(2026, 12, 29, 11, 2, 0, 0, time.UTC)
	store.RecordSample(TelemetrySampleInput{
		Time:                 b1100,
		WanRxDelta:           1234,
		DNSQueriesDelta:      10,
		DNSLatencySumMsDelta: 60,
		DNSLatencyCountDelta: 3,
	})
	store.Flush()
	ramBuckets := store.Buckets(time.Hour, 0)
	if len(ramBuckets) != 1 || ramBuckets[0].Time != "2026-12-29T11:00:00Z" || ramBuckets[0].DNSAvgLatencyMs != 20 {
		t.Fatalf("unaligned RAM 1h query missed 11:00 bucket: %+v", ramBuckets)
	}

	store.RecordIncident(IncidentSnapshot{
		Time:       now.Format(time.RFC3339),
		Kind:       IncidentKindDNSErrorSpike,
		Severity:   IncidentSeverityWarn,
		Summary:    "dns spike",
		TopDomains: []string{"private.example"},
	})
	store.ClearIncidentDomains()
	if incs := store.Incidents("", 10); len(incs) != 1 || len(incs[0].TopDomains) != 0 {
		t.Fatalf("ClearIncidentDomains left TopDomains: %+v", incs)
	}
}
