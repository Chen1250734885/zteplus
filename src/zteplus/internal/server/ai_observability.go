package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"zteplus/internal/dnsguard"
	"zteplus/internal/mcp"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/rpkghost"
	"zteplus/internal/stewards"
)

// ConntrackClientView enriches netcap.ConntrackClientRank with local device
// identity (MAC and alias/hostname) when known by DeviceRegistry.
type ConntrackClientView struct {
	netcap.ConntrackClientRank
	MAC   string `json:"mac,omitempty"`
	Alias string `json:"alias,omitempty"`
}

// ConntrackSummaryView is the device-enriched conntrack aggregation returned by
// App.ConntrackSummary and router_iptables_stats(conntrack_summary=true).
type ConntrackSummaryView struct {
	Total          int                        `json:"total"`
	Max            int                        `json:"max,omitempty"`
	Percent        float64                    `json:"percent,omitempty"`
	UnrepliedCount int                        `json:"unreplied_count"`
	ByProto        map[string]int             `json:"by_proto"`
	ByState        map[string]int             `json:"by_state"`
	TopClients     []ConntrackClientView      `json:"top_clients"`
	TopDstPorts    []netcap.ConntrackPortRank `json:"top_dst_ports"`
}

func canonicalIPKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}

// EnrichConntrackSummary attaches device MAC and display alias to TopClients
// entries using canonical IPv4/IPv6 matching, preferring online owners over
// offline devices when an address is shared.
func EnrichConntrackSummary(sum netcap.ConntrackSummary, devs []model.Device) ConntrackSummaryView {
	byIP := make(map[string]model.Device, len(devs)*2)
	put := func(raw string, d model.Device) {
		key := canonicalIPKey(raw)
		if key == "" {
			return
		}
		if prev, exists := byIP[key]; exists && (prev.Online || !d.Online) {
			return
		}
		byIP[key] = d
	}
	for _, d := range devs {
		if d.Internal {
			continue
		}
		put(d.IP, d)
		put(d.IPv6, d)
		for _, ip6 := range d.IPv6Addrs {
			put(ip6, d)
		}
	}
	clients := make([]ConntrackClientView, len(sum.TopClients))
	for i, c := range sum.TopClients {
		cv := ConntrackClientView{ConntrackClientRank: c}
		if d, ok := byIP[canonicalIPKey(c.IP)]; ok {
			cv.MAC = d.MAC
			for _, name := range []string{d.Alias, d.StockAlias, d.MeshName, d.Hostname} {
				if trimmed := strings.TrimSpace(name); trimmed != "" {
					cv.Alias = trimmed
					break
				}
			}
		}
		clients[i] = cv
	}
	ports := sum.TopDstPorts
	if ports == nil {
		ports = []netcap.ConntrackPortRank{}
	}
	byProto := sum.ByProto
	if byProto == nil {
		byProto = map[string]int{}
	}
	byState := sum.ByState
	if byState == nil {
		byState = map[string]int{}
	}
	return ConntrackSummaryView{
		Total:          sum.Total,
		Max:            sum.Max,
		Percent:        sum.Percent,
		UnrepliedCount: sum.UnrepliedCount,
		ByProto:        byProto,
		ByState:        byState,
		TopClients:     clients,
		TopDstPorts:    ports,
	}
}

// Narrow optional backend interfaces keep existing server.Backend mocks intact.
type kernelLogsBackend interface {
	ReadKernelLogs(ctx context.Context, opts netcap.LogTailOpts) (netcap.LogTailReport, error)
}

type bootLogsBackend interface {
	ReadBootLogs(opts netcap.LogTailOpts) (netcap.LogTailReport, error)
}

type conntrackSummaryBackend interface {
	ConntrackSummary(opts netcap.ConntrackSummaryOpts) (ConntrackSummaryView, error)
}

type telemetryBackend interface {
	ReadTelemetryBuckets(window time.Duration, limit int) []stewards.TelemetryBucket
	TelemetrySummary(window time.Duration) stewards.TelemetrySummary
	ReadIncidents(kind string, since time.Time, limit int) []stewards.IncidentSnapshot
}

type dnsAnalyticsBackend interface {
	DNSAnalytics(limit int) dnsguard.DNSAnalytics
}

type processTopBackend interface {
	ProcessTop(opts netcap.ProcessTopOpts) (netcap.ProcessTopReport, error)
}

type networkInspectBackend interface {
	NetworkInspect(ctx context.Context) (netcap.NetworkInspectReport, error)
}

var allDigestSections = []string{"health", "traffic", "devices", "dns", "incidents", "wifi", "errors"}

func parseTelemetryWindow(raw string) (label string, dur time.Duration, days int, err error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "24h":
		return "24h", 24 * time.Hour, 1, nil
	case "72h":
		return "72h", 72 * time.Hour, 3, nil
	case "7d":
		return "7d", 7 * 24 * time.Hour, 7, nil
	case "30d":
		return "30d", 30 * 24 * time.Hour, 30, nil
	default:
		return "", 0, 0, fmt.Errorf("window must be one of: 24h, 72h, 7d, 30d")
	}
}

func validateLogLevel(raw string) (string, error) {
	lv := strings.ToLower(strings.TrimSpace(raw))
	switch lv {
	case "", "all":
		return lv, nil
	case "warn_error":
		return "warn_error", nil
	default:
		return "", fmt.Errorf("level must be one of: all, warn_error")
	}
}

func (s *Server) registerDigestTool(srv *mcp.Server) {
	srv.RegisterTool(mcp.ToolDef{
		Name:        "router_digest",
		Title:       "Compact Router Digest",
		Description: "Return a compact structured JSON bundle (~4-8 KiB) combining health, traffic/telemetry & PCDN suspects (with local-transfer caveats), device/rate-source coverage, DNS analytics, recent incidents, per-band Wi-Fi quality (no client identifiers), and recent warn/error highlights for a chosen window. Read-only; no fixed report template.",
		InputSchema: `{
  "properties": {
    "sections": {
      "description": "Optional subset of sections (default: all 7)",
      "items": {
        "enum": [
          "health",
          "traffic",
          "devices",
          "dns",
          "incidents",
          "wifi",
          "errors"
        ],
        "type": "string"
      },
      "type": "array"
    },
    "window": {
      "description": "Aggregation window (default '24h')",
      "enum": [
        "24h",
        "72h",
        "7d",
        "30d"
      ],
      "type": "string"
    }
  },
  "type": "object"
}`,
		ReadOnly:   true,
		Idempotent: true,
		Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
			args, err := mcp.DecodeArgs[struct {
				Window   string   `json:"window"`
				Sections []string `json:"sections"`
			}](raw)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			winLabel, winDur, winDays, err := parseTelemetryWindow(args.Window)
			if err != nil {
				return mcp.ErrorResult(err.Error()), nil
			}
			want := make(map[string]bool, len(allDigestSections))
			if len(args.Sections) == 0 {
				for _, sec := range allDigestSections {
					want[sec] = true
				}
			} else {
				for _, rawSec := range args.Sections {
					sec := strings.ToLower(strings.TrimSpace(rawSec))
					if !slices.Contains(allDigestSections, sec) {
						return mcp.ErrorResult(fmt.Sprintf("unknown section %q (allowed: %s)", rawSec, strings.Join(allDigestSections, ", "))), nil
					}
					want[sec] = true
				}
			}

			now := time.Now().UTC()
			out := map[string]any{
				"window":       winLabel,
				"generated_at": now.Format(time.RFC3339),
			}
			var st *model.Status
			getStatus := func() model.Status {
				if st == nil {
					v := s.be.Status()
					v.UptimeS = int64(time.Since(s.started).Seconds())
					v.UpdatePending = s.be.UpdatePending()
					st = &v
				}
				return *st
			}

			if want["health"] {
				cur := getStatus()
				health := map[string]any{
					"uptime_s":       cur.UptimeS,
					"safe_mode":      cur.SafeMode,
					"update_pending": cur.UpdatePending,
					"model":          cur.Model,
					"kernel":         cur.Kernel,
					"plugin_free":    cur.Storage.PluginFreeBytes,
					"plugin_floor":   cur.Storage.PluginFloorBytes,
					"runtime_free":   cur.Storage.RuntimeFreeBytes,
					"active_alerts":  len(cur.Alerts),
					"conntrack":      cur.WAN.Conntrack,
				}
				if cur.Clock != nil {
					health["clock"] = map[string]any{
						"suspect": cur.Clock.Suspect,
						"sntp_ok": cur.Clock.SNTPOK,
						"clamped": cur.Clock.Clamped,
					}
				}
				if cur.CPU != nil {
					health["cpu"] = cur.CPU
				}
				if samples := s.be.Live(1); len(samples) > 0 {
					health["cpu_percent"] = samples[0].CPUPercent
					health["mem_total_bytes"] = samples[0].MemTotal
					health["mem_avail_bytes"] = samples[0].MemAvailable
				}
				if cur.Plugins.Installed > 0 || cur.Plugins.Running > 0 {
					health["plugin_running"] = cur.Plugins.Running
				}
				if b, ok := s.be.(interface{ RPKGList() rpkghost.Inventory }); ok {
					inv := b.RPKGList()
					if inv.Available {
						issues := inv.Quarantined
						for _, p := range inv.Items {
							if p.State == "backoff" || p.State == "failed" {
								issues++
							}
						}
						if issues > 0 {
							health["plugin_issues"] = issues
						}
					}
				}
				if hw, err := s.be.InspectStockHardwarePerf(ctx); err == nil {
					if hw.ConntrackMax > 0 {
						health["conntrack_max"] = hw.ConntrackMax
					}
					if hw.FFE.Available {
						health["ffe_flows"] = hw.FFE.Current
						health["ffe_overflow"] = hw.FFE.OverflowCnt
					}
					var maxTemp float64
					for _, tr := range hw.Thermals {
						if tr.TempC > maxTemp {
							maxTemp = tr.TempC
						}
					}
					if maxTemp > 0 {
						health["max_temp_c"] = maxTemp
					}
				}
				if usbBe, ok := s.be.(interface{ USBStorageStatusAny() any }); ok {
					health["usb_storage"] = compactUSBHealth(usbBe.USBStorageStatusAny())
				}
				out["health"] = health
			}

			if want["traffic"] {
				cur := getStatus()
				tr := map[string]any{
					"wan": map[string]any{
						"iface":                 cur.WAN.Iface,
						"rx_bps":                cur.WAN.RxBps,
						"tx_bps":                cur.WAN.TxBps,
						"daily_rx_bytes":        cur.WAN.DailyRxBytes,
						"daily_tx_bytes":        cur.WAN.DailyTxBytes,
						"upload_download_ratio": cur.WAN.Ratio,
						"pcdn_alert":            cur.WAN.PCDNAlert,
						"conntrack_entries":     cur.WAN.Conntrack,
					},
				}
				if tb, ok := s.be.(telemetryBackend); ok {
					tr["telemetry"] = tb.TelemetrySummary(winDur)
				}
				if dt, ok := s.be.(deviceTrafficBackend); ok {
					rep := dt.DeviceTraffic(winDays, false)
					top := slices.Clone(rep.Devices)
					slices.SortFunc(top, func(a, b stewards.DeviceTrafficItem) int {
						if a.TotalBytes != b.TotalBytes {
							if a.TotalBytes > b.TotalBytes {
								return -1
							}
							return 1
						}
						return strings.Compare(a.MAC, b.MAC)
					})
					if len(top) > 5 {
						top = top[:5]
					}
					var suspects []stewards.DeviceTrafficItem
					for _, d := range rep.Devices {
						if d.PCDNSuspect {
							suspects = append(suspects, d)
							if len(suspects) >= 5 {
								break
							}
						}
					}
					tr["device_days"] = rep.Days
					if rep.WANTotalRxBytes > 0 || rep.WANTotalTxBytes > 0 {
						tr["wan_total_rx_bytes"] = rep.WANTotalRxBytes
						tr["wan_total_tx_bytes"] = rep.WANTotalTxBytes
					}
					tr["top_devices"] = top
					if len(suspects) > 0 {
						tr["pcdn_suspects"] = suspects
					}
					tr["caveat"] = "wifi/port/mixed counters include LAN-to-LAN traffic; inspect traffic_scope and possible_local_transfer before treating a device as PCDN."
				}
				out["traffic"] = tr
			}

			if want["devices"] {
				devs := s.be.Devices()
				var online, offline, paused, internal int
				rateSources := map[string]int{
					"wifi":               0,
					"port":               0,
					"laninfo":            0,
					"conntrack_estimate": 0,
				}
				for _, d := range devs {
					if d.Internal {
						internal++
						continue
					}
					if d.Paused {
						paused++
					}
					if d.Online {
						online++
						switch d.RateSource {
						case "wifi", "port", "laninfo":
							rateSources[d.RateSource]++
						default:
							rateSources["conntrack_estimate"]++
						}
					} else {
						offline++
					}
				}
				out["devices"] = map[string]any{
					"total":        online + offline,
					"online":       online,
					"offline":      offline,
					"paused":       paused,
					"internal":     internal,
					"rate_sources": rateSources,
				}
			}

			if want["dns"] {
				dnsSt := s.be.DNS()
				dnsOut := map[string]any{
					"running":        dnsSt.Running,
					"active_scope":   dnsSt.ActiveScope,
					"capture_active": dnsSt.DNSCaptureActive,
					"strategy":       dnsSt.Config.Strategy,
					"cache_hit_rate": dnsSt.Cache.HitRate,
					"cache_entries":  dnsSt.Cache.Entries,
				}
				if da, ok := s.be.(dnsAnalyticsBackend); ok {
					an := da.DNSAnalytics(5)
					if len(an.Upstreams) > 6 {
						an.Upstreams = an.Upstreams[:6]
					}
					dnsOut["analytics"] = map[string]any{
						"day":             an.Day,
						"queries_today":   an.QueriesToday,
						"blocked_today":   an.BlockedToday,
						"failed_today":    an.FailedToday,
						"queries_total":   an.QueriesTotal,
						"blocked_total":   an.BlockedTotal,
						"failed_total":    an.FailedTotal,
						"block_rate":      an.BlockRate,
						"top_blocked":     an.TopBlocked,
						"top_failing":     an.TopFailing,
						"top_devices":     an.TopDevices,
						"upstreams":       an.Upstreams,
						"tracked_domains": an.TrackedDomains,
						"tracked_devices": an.TrackedDevices,
					}
				} else {
					ads := s.be.Adblock()
					dnsOut["blocked_today"] = ads.BlockedToday
					dnsOut["allowed_today"] = ads.AllowedToday
					dnsOut["errors_today"] = ads.ErrorsToday
				}
				out["dns"] = dnsOut
			}

			if want["incidents"] {
				if tb, ok := s.be.(telemetryBackend); ok {
					since := now.Add(-winDur)
					incs := tb.ReadIncidents("", since, 10)
					for i := range incs {
						if len(incs[i].TopDevices) > 3 {
							incs[i].TopDevices = incs[i].TopDevices[:3]
						}
						if len(incs[i].TopDomains) > 3 {
							incs[i].TopDomains = incs[i].TopDomains[:3]
						}
					}
					if incs == nil {
						incs = []stewards.IncidentSnapshot{}
					}
					out["incidents"] = map[string]any{
						"count": len(incs),
						"items": incs,
					}
				} else {
					out["incidents"] = map[string]any{"count": 0, "items": []stewards.IncidentSnapshot{}}
				}
			}

			if want["wifi"] {
				if rep, err := s.be.InspectStockWiFi(ctx); err == nil {
					out["wifi"] = map[string]any{
						"collected_at": rep.CollectedAt,
						"band_quality": rep.Quality(),
					}
				} else {
					out["wifi"] = map[string]any{"available": false}
				}
			}

			if want["errors"] {
				cur := getStatus()
				daemonRep, _ := s.be.ReadLogs(ctx, netcap.LogTailOpts{
					Source:       "daemon",
					Lines:        6,
					Level:        "warn_error",
					ScrubSecrets: true,
				})
				initRep, _ := s.be.ReadLogs(ctx, netcap.LogTailOpts{
					Source:       "init",
					Lines:        4,
					Level:        "warn_error",
					ScrubSecrets: true,
				})
				var warnAlerts []map[string]any
				for i := len(cur.Alerts) - 1; i >= 0 && len(warnAlerts) < 5; i-- {
					al := cur.Alerts[i]
					if al.Level == "warn" || al.Level == "error" {
						warnAlerts = append(warnAlerts, map[string]any{
							"code":    al.Code,
							"level":   al.Level,
							"message": netcap.ScrubSecrets(al.Message),
							"time":    al.Time.UTC().Format(time.RFC3339),
						})
					}
				}
				if warnAlerts == nil {
					warnAlerts = []map[string]any{}
				}
				dLines := daemonRep.Lines
				if dLines == nil {
					dLines = []string{}
				}
				iLines := initRep.Lines
				if iLines == nil {
					iLines = []string{}
				}
				out["errors"] = map[string]any{
					"daemon_lines": dLines,
					"init_lines":   iLines,
					"alerts":       warnAlerts,
				}
			}

			return mcp.JSONResult(out, fmt.Sprintf("digest window=%s sections=%d", winLabel, len(want))), nil
		},
	})
}

func compactUSBHealth(raw any) map[string]any {
	b, err := json.Marshal(raw)
	if err != nil {
		return map[string]any{"bound": false}
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return map[string]any{"bound": false}
	}
	boundID, _ := m["bound_volume_id"].(string)
	out := map[string]any{"bound": boundID != ""}
	if ejected, ok := m["ejected"].(bool); ok && ejected {
		out["ejected"] = true
	}
	if av, ok := m["active_volume"].(map[string]any); ok {
		if free, ok := av["free_bytes"]; ok {
			out["free_bytes"] = free
		}
	}
	return out
}
