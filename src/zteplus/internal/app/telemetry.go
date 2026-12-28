package app

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/util"
)

const (
	telemetryIncidentCooldown = 15 * time.Minute
	healthIncidentCooldown    = 5 * time.Minute
	hwSampleCacheTTL          = 60 * time.Second
	maxEverSeenMACs           = 1024
)

type telemetryRuntimeState struct {
	mu                    sync.Mutex
	haveDNS               bool
	lastDNSQ              uint64
	lastDNSB              uint64
	lastDNSF              uint64
	haveDNSLat            bool
	lastDNSLatSumMs       uint64
	lastDNSLatCount       uint64
	haveFFE               bool
	lastFFEOverflow       uint64
	hwCheckedAt           time.Time
	cachedTempC           float64
	cachedConntrackMax    int
	cachedFFEFlows        int
	cachedFFEOverflow     uint64
	lastConntrackIncident time.Time
	lastDNSErrIncident    time.Time
	lastHealthIncident    map[string]time.Time
	dnsClearMu            sync.Mutex
	dnsClearGen           uint64
	usbEjectedVols        map[string]struct{}
}

func (a *App) isUSBVolumeEjected(volID string) bool {
	if volID == "" {
		return false
	}
	if m := a.pluginHost.signed.Load(); m != nil && m.IsVolumeEjected(volID) {
		return true
	}
	return a.isUSBVolumeEjectedLocal(volID)
}

// Manager callbacks are leaf operations; never call back into Manager under mu.
func (a *App) isUSBVolumeEjectedLocal(volID string) bool {
	a.teleState.mu.Lock()
	defer a.teleState.mu.Unlock()
	_, ok := a.teleState.usbEjectedVols[volID]
	return ok
}

func (a *App) markUSBVolumeEjected(volID string)  { a.setUSBVolumeEjected(volID, true) }
func (a *App) clearUSBVolumeEjected(volID string) { a.setUSBVolumeEjected(volID, false) }

func (a *App) setUSBVolumeEjected(volID string, ejected bool) {
	if volID == "" {
		return
	}
	a.teleState.mu.Lock()
	defer a.teleState.mu.Unlock()
	if !ejected {
		delete(a.teleState.usbEjectedVols, volID)
		return
	}
	if a.teleState.usbEjectedVols == nil {
		a.teleState.usbEjectedVols = make(map[string]struct{})
	}
	a.teleState.usbEjectedVols[volID] = struct{}{}
}

func (a *App) clearUSBVolumesEjectedExcept(keepVolID string) {
	a.teleState.mu.Lock()
	defer a.teleState.mu.Unlock()
	for id := range a.teleState.usbEjectedVols {
		if id != keepVolID {
			delete(a.teleState.usbEjectedVols, id)
		}
	}
}

// telemetryClockSuspect reports whether the wall clock is unsafe for dated
// telemetry buckets or device-traffic ledgers (either pre-build-epoch or
// clamped to build epoch without a successful SNTP sync).
func (a *App) telemetryClockSuspect() bool {
	st := a.clockStatus()
	return st.Suspect || (st.Clamped && !st.SNTPOK)
}

func (a *App) sysRunner() netcap.CmdRunner {
	if a.sysCmdRunner != nil {
		return a.sysCmdRunner
	}
	return commandRunner{}
}

func (a *App) readIPv6Neighbors() map[string][]string {
	var (
		out []byte
		err error
	)
	if a.ip6NeighRunner != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		out, err = a.ip6NeighRunner(ctx)
		cancel()
	} else if a.opts.Plane == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		out, _, err = a.sysRunner().Run(ctx, "ip", "-6", "neigh")
		cancel()
	} else {
		return nil
	}
	if err != nil {
		return nil
	}
	res := stewards.ParseIPv6Neigh(out)
	if res == nil {
		return map[string][]string{}
	}
	return res
}

func (a *App) refreshCachedHWTelemetry(now time.Time) (tempC float64, conntrackMax, ffeFlows int, ffeOverflow uint64) {
	a.teleState.mu.Lock()
	stale := a.teleState.hwCheckedAt.IsZero() || now.Sub(a.teleState.hwCheckedAt) >= hwSampleCacheTTL
	tempC = a.teleState.cachedTempC
	conntrackMax = a.teleState.cachedConntrackMax
	ffeFlows = a.teleState.cachedFFEFlows
	ffeOverflow = a.teleState.cachedFFEOverflow
	a.teleState.mu.Unlock()
	if !stale {
		return tempC, conntrackMax, ffeFlows, ffeOverflow
	}
	conntrackMax = a.hw.ConntrackMax
	if a.opts.Plane == nil && a.stock != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		rep, err := a.stock.InspectHardwarePerf(ctx)
		cancel()
		if err == nil {
			if rep.ConntrackMax > 0 {
				conntrackMax = rep.ConntrackMax
			}
			if rep.FFE.Available {
				ffeFlows = rep.FFE.Current
				ffeOverflow = rep.FFE.OverflowCnt
			}
			var maxT float64
			for _, tr := range rep.Thermals {
				if tr.TempC > maxT {
					maxT = tr.TempC
				}
			}
			tempC = maxT
		}
	}
	a.teleState.mu.Lock()
	a.teleState.hwCheckedAt = now
	a.teleState.cachedTempC = tempC
	a.teleState.cachedConntrackMax = conntrackMax
	a.teleState.cachedFFEFlows = ffeFlows
	a.teleState.cachedFFEOverflow = ffeOverflow
	a.teleState.mu.Unlock()
	return tempC, conntrackMax, ffeFlows, ffeOverflow
}

func (a *App) recordTelemetrySample(s model.TrafficSample) {
	if a.telemetry == nil {
		return
	}
	now := s.Time
	if now.IsZero() {
		now = a.now()
	}

	tempC, conntrackMax, _, ffeOverflow := a.refreshCachedHWTelemetry(now)
	var dnsQ, dnsB, dnsF, dnsLatSum, dnsLatCount uint64
	var dnsAn dnsguard.DNSAnalytics
	dnsDomainGen := a.snapshotDNSClearGen()
	if a.dns != nil {
		dnsAn = a.dns.Analytics(5)
		if dnsAn.QueriesTotal > 0 {
			dnsQ = uint64(dnsAn.QueriesTotal)
		}
		if dnsAn.BlockedTotal > 0 {
			dnsB = uint64(dnsAn.BlockedTotal)
		}
		if dnsAn.FailedTotal > 0 {
			dnsF = uint64(dnsAn.FailedTotal)
		}
		dnsLatSum, dnsLatCount = a.dns.LatencyTotals()
	}

	onlineDevs := 0
	if a.devs != nil {
		for _, d := range a.devs.List() {
			if d.Online && !d.Internal {
				onlineDevs++
			}
		}
	}

	wanRxD, wanTxD := s.RxDelta, s.TxDelta
	var dnsQD, dnsBD, dnsFD, dnsLatSumD, dnsLatCntD, ffeOvD uint64
	var triggerConntrack, triggerDNSErr bool
	a.teleState.mu.Lock()
	if a.teleState.haveDNS {
		if dnsQ >= a.teleState.lastDNSQ {
			dnsQD = dnsQ - a.teleState.lastDNSQ
		}
		if dnsB >= a.teleState.lastDNSB {
			dnsBD = dnsB - a.teleState.lastDNSB
		}
		if dnsF >= a.teleState.lastDNSF {
			dnsFD = dnsF - a.teleState.lastDNSF
		}
	}
	a.teleState.haveDNS = true
	a.teleState.lastDNSQ = dnsQ
	a.teleState.lastDNSB = dnsB
	a.teleState.lastDNSF = dnsF

	if a.teleState.haveDNSLat {
		if dnsLatSum >= a.teleState.lastDNSLatSumMs && dnsLatCount >= a.teleState.lastDNSLatCount {
			dnsLatSumD = dnsLatSum - a.teleState.lastDNSLatSumMs
			dnsLatCntD = dnsLatCount - a.teleState.lastDNSLatCount
		}
	}
	a.teleState.haveDNSLat = true
	a.teleState.lastDNSLatSumMs = dnsLatSum
	a.teleState.lastDNSLatCount = dnsLatCount

	if a.teleState.haveFFE && ffeOverflow >= a.teleState.lastFFEOverflow {
		ffeOvD = ffeOverflow - a.teleState.lastFFEOverflow
	}
	a.teleState.haveFFE = true
	a.teleState.lastFFEOverflow = ffeOverflow

	if conntrackMax > 0 && s.Conntrack*100 >= conntrackMax*80 {
		if a.teleState.lastConntrackIncident.IsZero() || now.Sub(a.teleState.lastConntrackIncident) >= telemetryIncidentCooldown {
			a.teleState.lastConntrackIncident = now
			triggerConntrack = true
		}
	}
	a.teleState.mu.Unlock()

	if a.dns != nil {
		if q, f, _ := a.dns.RecentOutcomes(); (q >= 10 && f*100 >= q*30) || f >= 10 {
			a.teleState.mu.Lock()
			if a.teleState.lastDNSErrIncident.IsZero() || now.Sub(a.teleState.lastDNSErrIncident) >= telemetryIncidentCooldown {
				a.teleState.lastDNSErrIncident = now
				triggerDNSErr = true
			}
			a.teleState.mu.Unlock()
		}
	}

	clockSuspect := a.telemetryClockSuspect()
	if s.PrevRxDelta > 0 || s.PrevTxDelta > 0 {
		prevAt := s.PrevDeltaTS
		if prevAt.IsZero() {
			prevAt = now
		}
		a.telemetry.RecordSample(stewards.TelemetrySampleInput{
			Time:         prevAt,
			WanRxDelta:   s.PrevRxDelta,
			WanTxDelta:   s.PrevTxDelta,
			CPUPercent:   -1,
			ClockSuspect: clockSuspect,
		})
	}

	a.telemetry.RecordSample(stewards.TelemetrySampleInput{
		Time:                 now,
		WanRxDelta:           wanRxD,
		WanTxDelta:           wanTxD,
		RxBps:                s.RxBps,
		TxBps:                s.TxBps,
		CPUPercent:           s.CPUPercent,
		MemAvailBytes:        s.MemAvailable,
		MemTotalBytes:        s.MemTotal,
		Conntrack:            s.Conntrack,
		FFEOverflowDelta:     ffeOvD,
		TempC:                tempC,
		DNSQueriesDelta:      dnsQD,
		DNSBlockedDelta:      dnsBD,
		DNSFailedDelta:       dnsFD,
		DNSLatencySumMsDelta: dnsLatSumD,
		DNSLatencyCountDelta: dnsLatCntD,
		OnlineDevices:        onlineDevs,
		ClockSuspect:         clockSuspect,
	})
	if triggerConntrack {
		a.recordIncident(stewards.IncidentSnapshot{
			Kind:     stewards.IncidentKindConntrackSpike,
			Severity: stewards.IncidentSeverityWarn,
			Summary:  fmt.Sprintf("连接追踪接近上限 (%d/%d)", s.Conntrack, conntrackMax),
			Extra:    map[string]string{"conntrack_max": strconv.Itoa(conntrackMax)},
		})
	}
	if triggerDNSErr {
		var topFail []string
		for i := 0; i < len(dnsAn.TopFailing) && i < 5; i++ {
			topFail = append(topFail, dnsAn.TopFailing[i].Domain)
		}
		a.recordIncidentWithDomainGen(stewards.IncidentSnapshot{
			Kind:       stewards.IncidentKindDNSErrorSpike,
			Severity:   stewards.IncidentSeverityWarn,
			Summary:    "近期 DNS 解析失败激增",
			TopDomains: topFail,
		}, dnsDomainGen, true)
	}
}

func (a *App) topIncidentDevices() []stewards.IncidentDevice {
	if a.devs == nil {
		return nil
	}
	var list []model.Device
	for _, d := range a.devs.List() {
		if d.Internal || !d.Online {
			continue
		}
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].TxBps != list[j].TxBps {
			return list[i].TxBps > list[j].TxBps
		}
		ti := list[i].RxBps + list[i].TxBps
		tj := list[j].RxBps + list[j].TxBps
		if ti != tj {
			return ti > tj
		}
		return list[i].MAC < list[j].MAC
	})
	if len(list) > 5 {
		list = list[:5]
	}
	out := make([]stewards.IncidentDevice, 0, len(list))
	for _, d := range list {
		name := d.Alias
		if name == "" {
			name = d.Hostname
		}
		out = append(out, stewards.IncidentDevice{
			MAC:        d.MAC,
			Name:       name,
			IP:         d.IP,
			RxBps:      d.RxBps,
			TxBps:      d.TxBps,
			ConnCount:  d.ConnCount,
			RateSource: d.RateSource,
		})
	}
	return out
}

func (a *App) recordIncident(inc stewards.IncidentSnapshot) stewards.IncidentSnapshot {
	return a.recordIncidentWithDomainGen(inc, 0, false)
}

func (a *App) snapshotDNSClearGen() uint64 {
	a.teleState.dnsClearMu.Lock()
	defer a.teleState.dnsClearMu.Unlock()
	return a.teleState.dnsClearGen
}

func (a *App) recordIncidentWithDomainGen(inc stewards.IncidentSnapshot, domainGen uint64, hasDomainGen bool) stewards.IncidentSnapshot {
	if a.telemetry == nil {
		return inc
	}
	if inc.Time == "" {
		inc.Time = a.now().UTC().Format(time.RFC3339)
	}
	if a.mon != nil {
		wan, live := a.mon.Snapshot()
		if inc.WanRxBps == 0 {
			inc.WanRxBps = wan.RxBps
		}
		if inc.WanTxBps == 0 {
			inc.WanTxBps = wan.TxBps
		}
		if inc.Conntrack == 0 {
			inc.Conntrack = wan.Conntrack
		}
		if inc.UploadRatio == 0 {
			inc.UploadRatio = wan.Ratio
		}
		if inc.MemAvailBytes == 0 {
			inc.MemAvailBytes = live.MemAvailable
		}
		if inc.CPUPercent == 0 {
			inc.CPUPercent = live.CPUPercent
		}
	}
	if len(inc.TopDevices) == 0 {
		inc.TopDevices = a.topIncidentDevices()
	}
	a.teleState.dnsClearMu.Lock()
	if hasDomainGen && len(inc.TopDomains) > 0 && domainGen != a.teleState.dnsClearGen {
		inc.TopDomains = nil
	}
	saved := a.telemetry.RecordIncident(inc)
	a.teleState.dnsClearMu.Unlock()
	return saved
}

func (a *App) onPCDNAlert(e model.Event) {
	ratio := 0.0
	if raw := strings.TrimSpace(e.Data["ratio"]); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil {
			ratio = v
		}
	}
	domainGen := a.snapshotDNSClearGen()
	var topDomains []string
	if a.dns != nil {
		an := a.dns.Analytics(5)
		for _, d := range an.TopQueried {
			topDomains = append(topDomains, d.Domain)
		}
	}
	inc := a.recordIncidentWithDomainGen(stewards.IncidentSnapshot{
		Kind:        stewards.IncidentKindPCDNAlert,
		Severity:    stewards.IncidentSeverityWarn,
		Summary:     e.Message,
		UploadRatio: ratio,
		TopDomains:  topDomains,
		Extra:       e.Data,
	}, domainGen, true)
	if m := a.pluginHost.signed.Load(); m != nil {
		payload := map[string]any{
			"message": e.Message,
			"ratio":   inc.UploadRatio,
		}
		if raw := strings.TrimSpace(e.Data["upload_mib"]); raw != "" {
			payload["upload_mib"] = raw
		}
		m.PublishHostEvent("pcdn_alert", payload)
	}
}

func (a *App) publishHealthAlertEvent(code, message string) {
	severity := stewards.IncidentSeverityWarn
	if code == "dns_down" {
		severity = stewards.IncidentSeverityError
	}
	now := a.now()
	a.teleState.mu.Lock()
	if a.teleState.lastHealthIncident == nil {
		a.teleState.lastHealthIncident = map[string]time.Time{}
	}
	last := a.teleState.lastHealthIncident[code]
	shouldRecord := last.IsZero() || now.Sub(last) >= healthIncidentCooldown
	if shouldRecord {
		a.teleState.lastHealthIncident[code] = now
	}
	a.teleState.mu.Unlock()
	if shouldRecord {
		a.recordIncident(stewards.IncidentSnapshot{
			Kind:     stewards.IncidentKindHealthAlert,
			Severity: severity,
			Summary:  message,
			Extra:    map[string]string{"code": code},
		})
	}
	if m := a.pluginHost.signed.Load(); m != nil {
		m.PublishHostEvent("health_alert", map[string]any{
			"code":     code,
			"message":  message,
			"severity": severity,
		})
	}
}

func (a *App) publishDayRolledEvent(source string) {
	day := a.now().Format("2006-01-02")
	var emit bool
	a.hostEvents.mu.Lock()
	if a.hostEvents.lastRolledDay != day {
		a.hostEvents.lastRolledDay = day
		emit = true
	}
	a.hostEvents.mu.Unlock()
	if !emit {
		return
	}
	if m := a.pluginHost.signed.Load(); m != nil {
		m.PublishHostEvent("day_rolled", map[string]any{
			"day":    day,
			"source": source,
		})
	}
}

// ReadTelemetryBuckets returns aggregated in-memory 15-minute buckets oldest-first.
func (a *App) ReadTelemetryBuckets(window time.Duration, limit int) []stewards.TelemetryBucket {
	if a.telemetry == nil {
		return []stewards.TelemetryBucket{}
	}
	return a.telemetry.Buckets(window, limit)
}

// TelemetrySummary returns the compact in-memory telemetry aggregate over window.
func (a *App) TelemetrySummary(window time.Duration) stewards.TelemetrySummary {
	if a.telemetry == nil {
		return stewards.TelemetrySummary{Tier: string(a.hw.Tier), IncidentsByKind: map[string]int{}}
	}
	return a.telemetry.Summary(window)
}

// ReadIncidents returns in-memory incident snapshots newest-first.
func (a *App) ReadIncidents(kind string, since time.Time, limit int) []stewards.IncidentSnapshot {
	if a.telemetry == nil {
		return []stewards.IncidentSnapshot{}
	}
	all := a.telemetry.Incidents(kind, 0)
	sinceUTC := since.UTC()
	out := make([]stewards.IncidentSnapshot, 0, len(all))
	for _, inc := range all {
		if !since.IsZero() {
			if at, err := time.Parse(time.RFC3339, inc.Time); err == nil && at.Before(sinceUTC) {
				continue
			}
		}
		out = append(out, inc)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (a *App) windowWANTotals(days int) (rx, tx uint64, complete bool) {
	if days <= 0 {
		days = 1
	}
	now := a.now()
	today := util.DayFloor(now)
	since := today.AddDate(0, 0, -(days - 1))
	sinceFloor := since.UTC().Truncate(stewards.TelemetryBucketInterval)
	nowFloor := now.UTC().Truncate(stewards.TelemetryBucketInterval)
	window := now.Sub(since) + stewards.TelemetryBucketInterval
	if a.telemetry != nil {
		buckets := a.telemetry.Buckets(window, 0)
		seenSlots := make(map[time.Time]bool, len(buckets))
		hasSuspect := false
		for _, b := range buckets {
			at, err := time.Parse(time.RFC3339, strings.TrimSpace(b.Time))
			if err != nil {
				continue
			}
			at = at.UTC()
			if at.Before(sinceFloor) {
				continue
			}
			rx += b.WanRxBytes
			tx += b.WanTxBytes
			if b.ClockSuspect {
				hasSuspect = true
			}
			seenSlots[at.Truncate(stewards.TelemetryBucketInterval)] = true
		}
		if !hasSuspect && len(seenSlots) > 0 {
			complete = true
			for slot := sinceFloor; !slot.After(nowFloor); slot = slot.Add(stewards.TelemetryBucketInterval) {
				if !seenSlots[slot] {
					complete = false
					break
				}
			}
		}
	}
	if days == 1 && a.mon != nil {
		wan := a.mon.WAN()
		if wan.DailyRxBytes > rx {
			rx = wan.DailyRxBytes
		}
		if wan.DailyTxBytes > tx {
			tx = wan.DailyTxBytes
		}
	}
	return rx, tx, complete
}

// ReadKernelLogs returns secret-scrubbed dmesg lines and critical highlights.
func (a *App) ReadKernelLogs(ctx context.Context, opts netcap.LogTailOpts) (netcap.LogTailReport, error) {
	if opts.Now.IsZero() {
		opts.Now = a.now()
	}
	opts.ScrubSecrets = true
	return netcap.ReadKernelLogs(ctx, a.sysRunner(), opts)
}

// ReadBootLogs returns secret-scrubbed ssh-boot and zteplus-boot logs.
func (a *App) ReadBootLogs(opts netcap.LogTailOpts) (netcap.LogTailReport, error) {
	now := opts.Now
	if now.IsZero() {
		now = a.now()
	}
	return netcap.ReadBootLogs(netcap.BootLogOpts{
		Lines:        opts.Lines,
		MaxBytes:     opts.MaxBytes,
		Contains:     opts.Contains,
		Level:        opts.Level,
		SinceMinutes: opts.SinceMinutes,
		Now:          now,
	})
}

// ConntrackSummary aggregates /proc/net/nf_conntrack and enriches TopClients
// with known device MACs and aliases.
func (a *App) ConntrackSummary(opts netcap.ConntrackSummaryOpts) (server.ConntrackSummaryView, error) {
	sum, err := netcap.ConntrackSummarySnapshot(opts)
	if err != nil {
		return server.ConntrackSummaryView{}, err
	}
	var devs []model.Device
	if a.devs != nil {
		devs = a.devs.List()
	}
	return server.EnrichConntrackSummary(sum, devs), nil
}

// ProcessTop inspects top processes strictly from /proc/<pid>/{stat,status}.
func (a *App) ProcessTop(opts netcap.ProcessTopOpts) (netcap.ProcessTopReport, error) {
	return netcap.ProcessTopSnapshot(opts)
}

// NetworkInspect returns bounded IPv4/IPv6 routes, policy rules, table 90, and IPv6 neighbors.
func (a *App) NetworkInspect(ctx context.Context) (netcap.NetworkInspectReport, error) {
	return netcap.NetworkInspectSnapshot(ctx, a.sysRunner())
}

// DNSAnalytics returns the full bounded DNS analytics view for admin/MCP only.
// Never expose this to RPKG plugins; use a.dns.PublicStats instead.
func (a *App) DNSAnalytics(limit int) dnsguard.DNSAnalytics {
	if a.dns == nil {
		return dnsguard.DNSAnalytics{}
	}
	return a.dns.Analytics(limit)
}

func (a *App) pluginIssuesCount() int {
	inv := a.RPKGList()
	if !inv.Available {
		return 0
	}
	issues := inv.Quarantined
	for _, p := range inv.Items {
		if p.State == "backoff" || p.State == "failed" {
			issues++
		}
	}
	return issues
}
