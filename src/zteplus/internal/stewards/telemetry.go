package stewards

import (
	"math"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"zteplus/internal/hwprofile"
	"zteplus/internal/util"
)

// TelemetryBucketInterval is the fixed aggregation window of each telemetry bucket.
const TelemetryBucketInterval = 15 * time.Minute

// Incident kinds recorded in TelemetryStore.
const (
	IncidentKindPCDNAlert      = "pcdn_alert"
	IncidentKindConntrackSpike = "conntrack_spike"
	IncidentKindWANChange      = "wan_change"
	IncidentKindDNSErrorSpike  = "dns_error_spike"
	IncidentKindHealthAlert    = "health_alert"
	IncidentKindDeviceNew      = "device_new"
)

// Incident severity levels.
const (
	IncidentSeverityInfo  = "info"
	IncidentSeverityWarn  = "warn"
	IncidentSeverityError = "error"
)

const (
	maxIncidentTopDevices  = 5
	maxIncidentTopDomains  = 5
	maxIncidentExtraKeys   = 16
	maxIncidentExtraKeyLen = 48
	maxIncidentExtraValLen = 192
	maxIncidentSummaryLen  = 256
	maxIncidentKindLen     = 32
	maxIncidentNameLen     = 64
	maxIncidentDomainLen   = 253
)

// TelemetrySampleInput carries one periodic sample fed into TelemetryStore.
type TelemetrySampleInput struct {
	Time                 time.Time
	WanRxDelta           uint64
	WanTxDelta           uint64
	RxBps                int64
	TxBps                int64
	CPUPercent           float64
	MemAvailBytes        uint64
	MemTotalBytes        uint64
	Conntrack            int
	FFEOverflowDelta     uint64
	TempC                float64
	DNSQueriesDelta      uint64
	DNSBlockedDelta      uint64
	DNSFailedDelta       uint64
	DNSLatencySumMsDelta uint64
	DNSLatencyCountDelta uint64
	DNSAvgLatencyMs      float64
	OnlineDevices        int
	ClockSuspect         bool
}

// TelemetryBucket is one 15-minute aggregated telemetry record.
type TelemetryBucket struct {
	Time              string  `json:"time"` // RFC3339, 15m floor (UTC)
	DurationSec       int     `json:"duration_sec"`
	WanRxBytes        uint64  `json:"wan_rx_bytes"`
	WanTxBytes        uint64  `json:"wan_tx_bytes"`
	PeakRxBps         int64   `json:"peak_rx_bps"`
	PeakTxBps         int64   `json:"peak_tx_bps"`
	UploadRatio       float64 `json:"upload_ratio"`
	CPUAverage        float64 `json:"cpu_average"`
	CPUPeak           float64 `json:"cpu_peak"`
	MinMemAvailBytes  uint64  `json:"min_mem_avail_bytes"`
	ConntrackPeak     int     `json:"conntrack_peak"`
	FFEOverflow       uint64  `json:"ffe_overflow"`
	MaxTempC          float64 `json:"max_temp_c"`
	DNSQueries        uint64  `json:"dns_queries"`
	DNSBlocked        uint64  `json:"dns_blocked"`
	DNSFailures       uint64  `json:"dns_failures"`
	DNSAvgLatencyMs   float64 `json:"dns_avg_latency_ms"`
	OnlineDevicesPeak int     `json:"online_devices_peak"`
	ClockSuspect      bool    `json:"clock_suspect,omitempty"`
}

// IncidentDevice summarizes one top device captured inside an IncidentSnapshot.
type IncidentDevice struct {
	MAC        string `json:"mac"`
	Name       string `json:"name,omitempty"`
	IP         string `json:"ip,omitempty"`
	RxBps      int64  `json:"rx_bps"`
	TxBps      int64  `json:"tx_bps"`
	ConnCount  int    `json:"conn_count"`
	RateSource string `json:"rate_source,omitempty"`
}

// IncidentSnapshot captures a compact point-in-time anomaly snapshot.
type IncidentSnapshot struct {
	ID            uint64            `json:"id"`
	Time          string            `json:"time"` // RFC3339 (UTC)
	Kind          string            `json:"kind"`
	Severity      string            `json:"severity"`
	Summary       string            `json:"summary"`
	UploadRatio   float64           `json:"upload_ratio,omitempty"`
	WanRxBps      int64             `json:"wan_rx_bps,omitempty"`
	WanTxBps      int64             `json:"wan_tx_bps,omitempty"`
	Conntrack     int               `json:"conntrack,omitempty"`
	MemAvailBytes uint64            `json:"mem_avail_bytes,omitempty"`
	CPUPercent    float64           `json:"cpu_percent,omitempty"`
	TopDevices    []IncidentDevice  `json:"top_devices,omitempty"`
	TopDomains    []string          `json:"top_domains,omitempty"`
	Extra         map[string]string `json:"extra,omitempty"`
}

// TelemetrySummary is a compact aggregate across a query window.
type TelemetrySummary struct {
	Tier              string         `json:"tier"`
	WindowSec         int64          `json:"window_sec"`
	BucketIntervalSec int            `json:"bucket_interval_sec"`
	BucketCount       int            `json:"bucket_count"`
	BucketCapacity    int            `json:"bucket_capacity"`
	IncidentCount     int            `json:"incident_count"`
	IncidentCapacity  int            `json:"incident_capacity"`
	TotalWanRxBytes   uint64         `json:"total_wan_rx_bytes"`
	TotalWanTxBytes   uint64         `json:"total_wan_tx_bytes"`
	UploadRatio       float64        `json:"upload_ratio"`
	PeakRxBps         int64          `json:"peak_rx_bps"`
	PeakTxBps         int64          `json:"peak_tx_bps"`
	CPUAverage        float64        `json:"cpu_average"`
	CPUPeak           float64        `json:"cpu_peak"`
	MinMemAvailBytes  uint64         `json:"min_mem_avail_bytes"`
	ConntrackPeak     int            `json:"conntrack_peak"`
	FFEOverflow       uint64         `json:"ffe_overflow"`
	MaxTempC          float64        `json:"max_temp_c"`
	OnlineDevicesPeak int            `json:"online_devices_peak"`
	DNSQueries        uint64         `json:"dns_queries"`
	DNSBlocked        uint64         `json:"dns_blocked"`
	DNSFailures       uint64         `json:"dns_failures"`
	DNSBlockRate      float64        `json:"dns_block_rate"`
	DNSAvgLatencyMs   float64        `json:"dns_avg_latency_ms"`
	IncidentsByKind   map[string]int `json:"incidents_by_kind"`
	SuspectClockCount int            `json:"suspect_clock_count,omitempty"`
	OldestBucketTime  string         `json:"oldest_bucket_time,omitempty"`
	NewestBucketTime  string         `json:"newest_bucket_time,omitempty"`
}

type telemetryBucketRecord struct {
	bucket       TelemetryBucket
	floor        time.Time
	cpuSamples   int
	dnsLatWeight uint64
}

type telemetryBucketAccum struct {
	floor        time.Time
	firstAt      time.Time
	lastAt       time.Time
	samples      int
	wanRx        uint64
	wanTx        uint64
	peakRxBps    int64
	peakTxBps    int64
	cpuSum       float64
	cpuSamples   int
	cpuPeak      float64
	minMemAvail  uint64
	ctPeak       int
	ffeOverflow  uint64
	maxTempC     float64
	dnsQueries   uint64
	dnsBlocked   uint64
	dnsFailures  uint64
	dnsLatSum    float64
	dnsLatWeight uint64
	onlinePeak   int
	clockSuspect bool
}

func (a *telemetryBucketAccum) add(in TelemetrySampleInput, at time.Time) {
	if a.samples == 0 {
		a.firstAt = at
		a.lastAt = at
	} else {
		if at.Before(a.firstAt) {
			a.firstAt = at
		}
		if at.After(a.lastAt) {
			a.lastAt = at
		}
	}
	a.samples++
	a.wanRx += in.WanRxDelta
	a.wanTx += in.WanTxDelta
	if in.RxBps > a.peakRxBps {
		a.peakRxBps = in.RxBps
	}
	if in.TxBps > a.peakTxBps {
		a.peakTxBps = in.TxBps
	}
	if !math.IsNaN(in.CPUPercent) && !math.IsInf(in.CPUPercent, 0) && in.CPUPercent >= 0 {
		cpu := in.CPUPercent
		if cpu > 100 {
			cpu = 100
		}
		a.cpuSum += cpu
		a.cpuSamples++
		if cpu > a.cpuPeak {
			a.cpuPeak = cpu
		}
	}
	if in.MemAvailBytes > 0 && (a.minMemAvail == 0 || in.MemAvailBytes < a.minMemAvail) {
		a.minMemAvail = in.MemAvailBytes
	}
	if in.Conntrack > a.ctPeak {
		a.ctPeak = in.Conntrack
	}
	a.ffeOverflow += in.FFEOverflowDelta
	if !math.IsNaN(in.TempC) && !math.IsInf(in.TempC, 0) && in.TempC > a.maxTempC {
		a.maxTempC = in.TempC
	}
	a.dnsQueries += in.DNSQueriesDelta
	a.dnsBlocked += in.DNSBlockedDelta
	a.dnsFailures += in.DNSFailedDelta
	if in.DNSLatencyCountDelta > 0 {
		a.dnsLatSum += float64(in.DNSLatencySumMsDelta)
		a.dnsLatWeight += in.DNSLatencyCountDelta
	} else if !math.IsNaN(in.DNSAvgLatencyMs) && !math.IsInf(in.DNSAvgLatencyMs, 0) && in.DNSAvgLatencyMs > 0 {
		weight := in.DNSQueriesDelta
		if weight == 0 {
			weight = 1
		}
		a.dnsLatSum += in.DNSAvgLatencyMs * float64(weight)
		a.dnsLatWeight += weight
	}
	if in.OnlineDevices > a.onlinePeak {
		a.onlinePeak = in.OnlineDevices
	}
	if in.ClockSuspect {
		a.clockSuspect = true
	}
}

func (a *telemetryBucketAccum) finalize() telemetryBucketRecord {
	dur := 0
	if a.lastAt.After(a.firstAt) {
		dur = int(a.lastAt.Sub(a.firstAt).Seconds())
		maxDur := int(TelemetryBucketInterval.Seconds())
		if dur > maxDur {
			dur = maxDur
		}
	}
	cpuAvg := 0.0
	if a.cpuSamples > 0 {
		cpuAvg = a.cpuSum / float64(a.cpuSamples)
	}
	dnsLat := 0.0
	if a.dnsLatWeight > 0 {
		dnsLat = a.dnsLatSum / float64(a.dnsLatWeight)
	}
	b := TelemetryBucket{
		Time:              a.floor.UTC().Format(time.RFC3339),
		DurationSec:       dur,
		WanRxBytes:        a.wanRx,
		WanTxBytes:        a.wanTx,
		PeakRxBps:         a.peakRxBps,
		PeakTxBps:         a.peakTxBps,
		UploadRatio:       round3(util.ClampRatio(a.wanTx, a.wanRx)),
		CPUAverage:        round2(cpuAvg),
		CPUPeak:           round2(a.cpuPeak),
		MinMemAvailBytes:  a.minMemAvail,
		ConntrackPeak:     a.ctPeak,
		FFEOverflow:       a.ffeOverflow,
		MaxTempC:          round2(a.maxTempC),
		DNSQueries:        a.dnsQueries,
		DNSBlocked:        a.dnsBlocked,
		DNSFailures:       a.dnsFailures,
		DNSAvgLatencyMs:   round2(dnsLat),
		OnlineDevicesPeak: a.onlinePeak,
		ClockSuspect:      a.clockSuspect,
	}
	return telemetryBucketRecord{
		bucket:       b,
		floor:        a.floor,
		cpuSamples:   a.cpuSamples,
		dnsLatWeight: a.dnsLatWeight,
	}
}

type incidentRecord struct {
	snap IncidentSnapshot
	at   time.Time
}

// TelemetryStore holds tier-adaptive, fixed-capacity in-memory rings for
// 15-minute telemetry buckets and incident snapshots (zero flash wear).
type TelemetryStore struct {
	mu             sync.Mutex
	tier           hwprofile.Tier
	bucketCap      int
	incidentCap    int
	now            func() time.Time
	buckets        *util.Ring[telemetryBucketRecord]
	incidents      *util.Ring[incidentRecord]
	cur            telemetryBucketAccum
	hasCur         bool
	nextIncidentID uint64
}

// TelemetryCapacityForTier returns the fixed ring capacities (15m buckets, incidents)
// for a hardware profile tier. Unknown tiers fall back to TierStandard.
func TelemetryCapacityForTier(tier hwprofile.Tier) (buckets, incidents int) {
	switch tier {
	case hwprofile.TierCompact:
		return 96, 16 // 24h @ 15m
	case hwprofile.TierPro:
		return 672, 64 // 7d @ 15m
	case hwprofile.TierUltra:
		return 1344, 96 // 14d @ 15m
	default:
		return 288, 32 // 72h @ 15m (standard)
	}
}

// NewTelemetryStore creates a thread-safe, pure in-memory TelemetryStore sized
// for tier. If now is nil, time.Now is used.
func NewTelemetryStore(tier hwprofile.Tier, now func() time.Time) *TelemetryStore {
	if now == nil {
		now = time.Now
	}
	normTier := normalizeTelemetryTier(tier)
	bucketCap, incidentCap := TelemetryCapacityForTier(normTier)
	return &TelemetryStore{
		tier:        normTier,
		bucketCap:   bucketCap,
		incidentCap: incidentCap,
		now:         now,
		buckets:     util.NewRing[telemetryBucketRecord](bucketCap),
		incidents:   util.NewRing[incidentRecord](incidentCap),
	}
}

func normalizeTelemetryTier(tier hwprofile.Tier) hwprofile.Tier {
	switch tier {
	case hwprofile.TierCompact, hwprofile.TierStandard, hwprofile.TierPro, hwprofile.TierUltra:
		return tier
	default:
		return hwprofile.TierStandard
	}
}

// RecordSample folds in into the active 15-minute bucket. When the sample
// crosses into a different 15-minute slot (forward rollover or backward clock
// jump), the completed bucket is appended to the FIFO ring and a copy is
// returned so callers can optionally archive it to USB when !ClockSuspect.
func (s *TelemetryStore) RecordSample(in TelemetrySampleInput) *TelemetryBucket {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := in.Time
	if at.IsZero() {
		at = s.now()
	}
	at = at.UTC()
	floor := at.Truncate(TelemetryBucketInterval)
	var flushed *TelemetryBucket
	if s.hasCur && !floor.Equal(s.cur.floor) {
		if floor.Before(s.cur.floor) {
			// Backward NTP clock jump: mark the prior in-progress bucket suspect
			// so cold storage skips it, then start fresh at the corrected time.
			s.cur.clockSuspect = true
		}
		rec := s.cur.finalize()
		s.buckets.Add(rec)
		b := rec.bucket
		flushed = &b
		s.cur = telemetryBucketAccum{floor: floor}
	} else if !s.hasCur {
		s.cur = telemetryBucketAccum{floor: floor}
		s.hasCur = true
	}
	s.cur.add(in, at)
	return flushed
}

// Flush finalizes the current in-progress bucket into the FIFO ring, returning
// a copy if one was non-empty.
func (s *TelemetryStore) Flush() *TelemetryBucket {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasCur || s.cur.samples == 0 {
		return nil
	}
	rec := s.cur.finalize()
	s.buckets.Add(rec)
	s.cur = telemetryBucketAccum{}
	s.hasCur = false
	b := rec.bucket
	return &b
}

// RecordIncident sanitizes inc, assigns a monotonic ID and UTC timestamp, caps
// slice/map sizes, redacts sensitive Extra keys, stores it in the ring, and
// returns a deep copy.
func (s *TelemetryStore) RecordIncident(inc IncidentSnapshot) IncidentSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextIncidentID++
	at := parseOrDefaultTime(inc.Time, s.now())
	clean := sanitizeIncident(inc, s.nextIncidentID, at)
	s.incidents.Add(incidentRecord{snap: cloneIncident(clean), at: at})
	return cloneIncident(clean)
}

// Buckets returns aggregated 15-minute buckets oldest-first, including the
// current in-progress bucket when non-empty. If window > 0, only buckets whose
// floor is at or after now-window are included. If limit > 0, at most the
// newest limit buckets are returned.
func (s *TelemetryStore) Buckets(window time.Duration, limit int) []TelemetryBucket {
	s.mu.Lock()
	now := s.now().UTC()
	recs := s.collectBucketRecordsLocked(window, now)
	s.mu.Unlock()
	if limit > 0 && len(recs) > limit {
		recs = recs[len(recs)-limit:]
	}
	out := make([]TelemetryBucket, len(recs))
	for i, r := range recs {
		out[i] = r.bucket
	}
	return out
}

func (s *TelemetryStore) collectBucketRecordsLocked(window time.Duration, now time.Time) []telemetryBucketRecord {
	var cutoff time.Time
	if window > 0 {
		cutoff = now.Add(-window).Truncate(TelemetryBucketInterval)
	}
	var out []telemetryBucketRecord
	s.buckets.ForEach(func(r telemetryBucketRecord) {
		if !cutoff.IsZero() && r.floor.Before(cutoff) {
			return
		}
		out = append(out, r)
	})
	if s.hasCur && s.cur.samples > 0 {
		r := s.cur.finalize()
		if cutoff.IsZero() || !r.floor.Before(cutoff) {
			out = append(out, r)
		}
	}
	return out
}

// Incidents returns stored incident snapshots newest-first, optionally filtered
// by kind. If limit > 0, at most limit snapshots are returned.
func (s *TelemetryStore) Incidents(kind string, limit int) []IncidentSnapshot {
	wantKind := strings.ToLower(strings.TrimSpace(kind))
	s.mu.Lock()
	all := s.incidents.Snapshot()
	s.mu.Unlock()
	out := make([]IncidentSnapshot, 0, min(len(all), max(limit, 0)))
	for i := len(all) - 1; i >= 0; i-- {
		if wantKind != "" && all[i].snap.Kind != wantKind {
			continue
		}
		out = append(out, cloneIncident(all[i].snap))
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// ClearIncidentDomains strips retained TopDomains slices from all in-memory
// incident snapshots so cleared DNS domain history cannot leak via incidents.
func (s *TelemetryStore) ClearIncidentDomains() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.incidents.Snapshot()
	if len(snap) == 0 {
		return
	}
	next := util.NewRing[incidentRecord](s.incidentCap)
	for _, rec := range snap {
		rec.snap.TopDomains = nil
		next.Add(rec)
	}
	s.incidents = next
}

// Summary computes a compact aggregate over window (0 = all retained buckets).
func (s *TelemetryStore) Summary(window time.Duration) TelemetrySummary {
	s.mu.Lock()
	now := s.now().UTC()
	recs := s.collectBucketRecordsLocked(window, now)
	allInc := s.incidents.Snapshot()
	sum := TelemetrySummary{
		Tier:              string(s.tier),
		BucketIntervalSec: int(TelemetryBucketInterval.Seconds()),
		BucketCount:       len(recs),
		BucketCapacity:    s.bucketCap,
		IncidentCapacity:  s.incidentCap,
		IncidentsByKind:   map[string]int{},
	}
	s.mu.Unlock()

	if window > 0 {
		sum.WindowSec = int64(window / time.Second)
	}
	var cpuWeightedSum float64
	var cpuWeight int
	var dnsLatWeightedSum float64
	var dnsLatWeight uint64
	for i, r := range recs {
		b := r.bucket
		if i == 0 {
			sum.OldestBucketTime = b.Time
		}
		sum.NewestBucketTime = b.Time
		sum.TotalWanRxBytes += b.WanRxBytes
		sum.TotalWanTxBytes += b.WanTxBytes
		if b.PeakRxBps > sum.PeakRxBps {
			sum.PeakRxBps = b.PeakRxBps
		}
		if b.PeakTxBps > sum.PeakTxBps {
			sum.PeakTxBps = b.PeakTxBps
		}
		if r.cpuSamples > 0 {
			cpuWeightedSum += b.CPUAverage * float64(r.cpuSamples)
			cpuWeight += r.cpuSamples
		}
		if b.CPUPeak > sum.CPUPeak {
			sum.CPUPeak = b.CPUPeak
		}
		if b.MinMemAvailBytes > 0 && (sum.MinMemAvailBytes == 0 || b.MinMemAvailBytes < sum.MinMemAvailBytes) {
			sum.MinMemAvailBytes = b.MinMemAvailBytes
		}
		if b.ConntrackPeak > sum.ConntrackPeak {
			sum.ConntrackPeak = b.ConntrackPeak
		}
		sum.FFEOverflow += b.FFEOverflow
		if b.MaxTempC > sum.MaxTempC {
			sum.MaxTempC = b.MaxTempC
		}
		if b.OnlineDevicesPeak > sum.OnlineDevicesPeak {
			sum.OnlineDevicesPeak = b.OnlineDevicesPeak
		}
		sum.DNSQueries += b.DNSQueries
		sum.DNSBlocked += b.DNSBlocked
		sum.DNSFailures += b.DNSFailures
		if r.dnsLatWeight > 0 {
			dnsLatWeightedSum += b.DNSAvgLatencyMs * float64(r.dnsLatWeight)
			dnsLatWeight += r.dnsLatWeight
		}
		if b.ClockSuspect {
			sum.SuspectClockCount++
		}
	}
	sum.UploadRatio = round3(util.ClampRatio(sum.TotalWanTxBytes, sum.TotalWanRxBytes))
	if cpuWeight > 0 {
		sum.CPUAverage = round2(cpuWeightedSum / float64(cpuWeight))
	}
	sum.DNSBlockRate = round4(util.ClampRatio(sum.DNSBlocked, sum.DNSQueries))
	if dnsLatWeight > 0 {
		sum.DNSAvgLatencyMs = round2(dnsLatWeightedSum / float64(dnsLatWeight))
	}

	var cutoff time.Time
	if window > 0 {
		cutoff = now.Add(-window)
	}
	for _, rec := range allInc {
		if !cutoff.IsZero() && rec.at.Before(cutoff) {
			continue
		}
		sum.IncidentCount++
		sum.IncidentsByKind[rec.snap.Kind]++
	}
	return sum
}

func parseOrDefaultTime(raw string, fallback time.Time) time.Time {
	if s := strings.TrimSpace(raw); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC()
		}
	}
	return fallback.UTC()
}

func sanitizeIncident(inc IncidentSnapshot, id uint64, at time.Time) IncidentSnapshot {
	out := IncidentSnapshot{
		ID:            id,
		Time:          at.UTC().Format(time.RFC3339),
		Kind:          normalizeIncidentKind(inc.Kind),
		Severity:      normalizeIncidentSeverity(inc.Severity),
		Summary:       sanitizeText(inc.Summary, maxIncidentSummaryLen),
		UploadRatio:   round3(finiteNonNeg(inc.UploadRatio)),
		WanRxBps:      max(inc.WanRxBps, 0),
		WanTxBps:      max(inc.WanTxBps, 0),
		Conntrack:     max(inc.Conntrack, 0),
		MemAvailBytes: inc.MemAvailBytes,
		CPUPercent:    round2(min(finiteNonNeg(inc.CPUPercent), 100)),
	}
	if len(inc.TopDevices) > 0 {
		n := min(len(inc.TopDevices), maxIncidentTopDevices)
		out.TopDevices = make([]IncidentDevice, 0, n)
		for _, d := range inc.TopDevices[:n] {
			out.TopDevices = append(out.TopDevices, IncidentDevice{
				MAC:        sanitizeText(d.MAC, 32),
				Name:       sanitizeText(d.Name, maxIncidentNameLen),
				IP:         sanitizeText(d.IP, 64),
				RxBps:      max(d.RxBps, 0),
				TxBps:      max(d.TxBps, 0),
				ConnCount:  max(d.ConnCount, 0),
				RateSource: sanitizeText(d.RateSource, 16),
			})
		}
	}
	if len(inc.TopDomains) > 0 {
		out.TopDomains = make([]string, 0, min(len(inc.TopDomains), maxIncidentTopDomains))
		for _, d := range inc.TopDomains {
			clean := strings.TrimSuffix(strings.ToLower(sanitizeText(d, maxIncidentDomainLen)), ".")
			if clean == "" {
				continue
			}
			out.TopDomains = append(out.TopDomains, clean)
			if len(out.TopDomains) >= maxIncidentTopDomains {
				break
			}
		}
	}
	if len(inc.Extra) > 0 {
		keys := make([]string, 0, len(inc.Extra))
		for k := range inc.Extra {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		out.Extra = make(map[string]string, min(len(keys), maxIncidentExtraKeys))
		for _, k := range keys {
			ck := sanitizeText(k, maxIncidentExtraKeyLen)
			if ck == "" {
				continue
			}
			if _, exists := out.Extra[ck]; exists {
				continue
			}
			val := sanitizeText(inc.Extra[k], maxIncidentExtraValLen)
			if isSensitiveExtraKey(ck) {
				val = "[redacted]"
			}
			out.Extra[ck] = val
			if len(out.Extra) >= maxIncidentExtraKeys {
				break
			}
		}
		if len(out.Extra) == 0 {
			out.Extra = nil
		}
	}
	return out
}

func cloneIncident(inc IncidentSnapshot) IncidentSnapshot {
	out := inc
	if len(inc.TopDevices) > 0 {
		out.TopDevices = append([]IncidentDevice(nil), inc.TopDevices...)
	}
	if len(inc.TopDomains) > 0 {
		out.TopDomains = append([]string(nil), inc.TopDomains...)
	}
	if len(inc.Extra) > 0 {
		out.Extra = make(map[string]string, len(inc.Extra))
		for k, v := range inc.Extra {
			out.Extra[k] = v
		}
	}
	return out
}

func normalizeIncidentKind(raw string) string {
	k := strings.ToLower(sanitizeText(raw, maxIncidentKindLen))
	switch k {
	case IncidentKindPCDNAlert,
		IncidentKindConntrackSpike,
		IncidentKindWANChange,
		IncidentKindDNSErrorSpike,
		IncidentKindHealthAlert,
		IncidentKindDeviceNew:
		return k
	case "":
		return IncidentKindHealthAlert
	default:
		var b strings.Builder
		b.Grow(len(k))
		for _, r := range k {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
				b.WriteRune(r)
			}
		}
		if b.Len() == 0 {
			return IncidentKindHealthAlert
		}
		return b.String()
	}
}

func normalizeIncidentSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case IncidentSeverityError, "critical", "fatal":
		return IncidentSeverityError
	case IncidentSeverityWarn, "warning":
		return IncidentSeverityWarn
	default:
		return IncidentSeverityInfo
	}
}

func sanitizeText(raw string, maxRunes int) string {
	s := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(raw))
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 {
		s = util.LimitString(s, maxRunes)
	}
	return s
}

func isSensitiveExtraKey(k string) bool {
	lk := strings.ToLower(k)
	for _, needle := range []string{"token", "password", "passwd", "secret", "cookie", "auth", "pppoe", "psk", "credential", "api_key", "apikey", "priv_key", "private_key", "ssh_key"} {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	return lk == "key"
}

func finiteNonNeg(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
