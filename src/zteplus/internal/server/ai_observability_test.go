package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zteplus/internal/auth"
	"zteplus/internal/devmock"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

type manyDailyBackend struct {
	*devmock.Backend
	rows []stewards.DeviceTrafficDailyRow
}

func (b *manyDailyBackend) DeviceTraffic(days int, includeDaily bool) stewards.DeviceTrafficReport {
	rep := stewards.DeviceTrafficReport{
		Days:          days,
		RetentionDays: 30,
		Devices:       []stewards.DeviceTrafficItem{},
	}
	if includeDaily {
		rep.Daily = append([]stewards.DeviceTrafficDailyRow(nil), b.rows...)
	}
	return rep
}

func TestMCPObservabilityToolsAndDigest(t *testing.T) {
	_, _, ts := testServer(t, false)
	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// 1. router_logs: kernel, boot + level + since_minutes.
	for _, tc := range []struct {
		source string
		want   string
	}{
		{"kernel", "nf_conntrack"},
		{"boot", "ntp timeout"},
	} {
		code, payload, isErr, raw := mcpCallTool(t, ts, tok, "router_logs", map[string]any{
			"source":        tc.source,
			"level":         "warn_error",
			"since_minutes": 60,
		})
		if code != http.StatusOK || isErr {
			t.Fatalf("router_logs(%s) failed: code=%d isErr=%v raw=%s", tc.source, code, isErr, raw)
		}
		b, _ := json.Marshal(payload)
		if !strings.Contains(string(b), tc.want) {
			t.Fatalf("router_logs(%s) missing %q: %s", tc.source, tc.want, b)
		}
	}
	if code, _, isErr, _ := mcpCallTool(t, ts, tok, "router_logs", map[string]any{"source": "daemon", "level": "invalid"}); code != http.StatusOK || !isErr {
		t.Fatal("expected error for invalid log level")
	}
	if code, _, isErr, _ := mcpCallTool(t, ts, tok, "router_logs", map[string]any{"source": "daemon", "since_minutes": 99999}); code != http.StatusOK || !isErr {
		t.Fatal("expected error for out-of-range since_minutes")
	}

	// 2. router_iptables_stats: conntrack_summary + conntrack_top_n.
	code, iptOut, isErr, raw := mcpCallTool(t, ts, tok, "router_iptables_stats", map[string]any{
		"conntrack_summary": true,
		"conntrack_top_n":   5,
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("router_iptables_stats failed: %s", raw)
	}
	cs, ok := iptOut["conntrack_summary"].(map[string]any)
	if !ok || cs["total"] == nil {
		t.Fatalf("missing conntrack_summary: %s", raw)
	}
	topClients, _ := cs["top_clients"].([]any)
	if len(topClients) == 0 {
		t.Fatalf("expected non-empty top_clients: %s", raw)
	}
	firstClient, _ := topClients[0].(map[string]any)
	if firstClient["mac"] == "" || firstClient["alias"] == "" {
		t.Fatalf("expected enriched mac/alias on top_clients[0]: %+v", firstClient)
	}

	// 3. traffic_stats: include_devices, include_telemetry, include_incidents.
	code, trOut, isErr, raw := mcpCallTool(t, ts, tok, "traffic_stats", map[string]any{
		"include_devices":   true,
		"device_days":       30,
		"include_daily":     true,
		"include_telemetry": true,
		"telemetry_window":  "72h",
		"include_incidents": true,
		"incident_limit":    5,
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("traffic_stats failed: %s", raw)
	}
	for _, key := range []string{"devices", "telemetry", "incidents"} {
		if _, ok := trOut[key]; !ok {
			t.Fatalf("traffic_stats missing %q: %s", key, raw)
		}
	}
	if code, _, isErr, _ := mcpCallTool(t, ts, tok, "traffic_stats", map[string]any{"telemetry_window": "bad"}); code != http.StatusOK || !isErr {
		t.Fatal("expected error for invalid telemetry_window")
	}

	// 4. dns_status: include_analytics + analytics_limit.
	code, dnsOut, isErr, raw := mcpCallTool(t, ts, tok, "dns_status", map[string]any{
		"include_analytics": true,
		"analytics_limit":   5,
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("dns_status failed: %s", raw)
	}
	if _, ok := dnsOut["analytics"].(map[string]any); !ok {
		t.Fatalf("dns_status missing analytics: %s", raw)
	}
	if _, ok := dnsOut["config"].(map[string]any); !ok {
		t.Fatalf("dns_status broke top-level config field: %s", raw)
	}

	// 5. stock_hardware_perf: include_processes, include_routes.
	code, hwOut, isErr, raw := mcpCallTool(t, ts, tok, "stock_hardware_perf", map[string]any{
		"include_processes": true,
		"include_routes":    true,
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("stock_hardware_perf failed: %s", raw)
	}
	for _, key := range []string{"processes", "network_inspect", "conntrack_max"} {
		if _, ok := hwOut[key]; !ok {
			t.Fatalf("stock_hardware_perf missing %q: %s", key, raw)
		}
	}

	// 6. router_digest: default all 7 sections, compact JSON, privacy boundaries.
	code, digOut, isErr, raw := mcpCallTool(t, ts, tok, "router_digest", map[string]any{"window": "24h"})
	if code != http.StatusOK || isErr {
		t.Fatalf("router_digest failed: %s", raw)
	}
	for _, sec := range []string{"health", "traffic", "devices", "dns", "incidents", "wifi", "errors"} {
		if _, ok := digOut[sec]; !ok {
			t.Fatalf("router_digest missing section %q: %s", sec, raw)
		}
	}
	if len(raw) > 16<<10 {
		t.Fatalf("router_digest payload too large: %d bytes", len(raw))
	}
	wifiBytes, _ := json.Marshal(digOut["wifi"])
	if strings.Contains(string(wifiBytes), "02:11:22") {
		t.Fatalf("router_digest wifi leaked client MAC: %s", wifiBytes)
	}
	dnsBytes, _ := json.Marshal(digOut["dns"])
	if strings.Contains(string(dnsBytes), "top_queried") {
		t.Fatalf("router_digest dns should omit top_queried: %s", dnsBytes)
	}
	trBytes, _ := json.Marshal(digOut["traffic"])
	if !strings.Contains(string(trBytes), "possible_local_transfer") {
		t.Fatalf("router_digest traffic missing local-transfer caveat: %s", trBytes)
	}

	// Subset sections filtering and invalid section/window rejection.
	code, subOut, isErr, raw := mcpCallTool(t, ts, tok, "router_digest", map[string]any{
		"window":   "7d",
		"sections": []string{"health", "dns"},
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("router_digest subset failed: %s", raw)
	}
	if subOut["window"] != "7d" || subOut["health"] == nil || subOut["dns"] == nil || subOut["wifi"] != nil || subOut["traffic"] != nil {
		t.Fatalf("router_digest subset mismatch: %+v", subOut)
	}
	if code, _, isErr, _ := mcpCallTool(t, ts, tok, "router_digest", map[string]any{"sections": []string{"bogus"}}); code != http.StatusOK || !isErr {
		t.Fatal("expected error for unknown digest section")
	}
	if code, _, isErr, _ := mcpCallTool(t, ts, tok, "router_digest", map[string]any{"window": "1y"}); code != http.StatusOK || !isErr {
		t.Fatal("expected error for invalid digest window")
	}
}

func TestTrafficStatsDailyRowBoundAndHTTP30Days(t *testing.T) {
	base, err := devmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(base.Close)
	hash, err := auth.HashPassword("test-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := base.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	rows := make([]stewards.DeviceTrafficDailyRow, 600)
	for i := range rows {
		rows[i] = stewards.DeviceTrafficDailyRow{
			Date: fmt.Sprintf("2026-%02d-%02d", (i/30)%12+1, (i%28)+1),
			MAC:  fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256),
			Name: fmt.Sprintf("dev-%d", i),
		}
	}
	be := &manyDailyBackend{Backend: base, rows: rows}
	srv := server.New(be, server.Config{
		Listen:      "127.0.0.1:0",
		MaxFailures: 3, Window: 60e9, Lockout: 120e9,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	c := newClient(t, ts)
	c.login()
	tok := enableAI(t, c)

	// HTTP endpoint accepts days=30 and rejects >30 back to default 7.
	resp, _, rawBody := c.do(http.MethodGet, "/api/v1/traffic/devices?days=30", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/traffic/devices?days=30 = %d: %s", resp.StatusCode, rawBody)
	}
	var dtRep stewards.DeviceTrafficReport
	if err := json.Unmarshal(rawBody, &dtRep); err != nil {
		t.Fatal(err)
	}
	if dtRep.Days != 30 {
		t.Fatalf("GET /api/v1/traffic/devices?days=30 returned days=%d, want 30", dtRep.Days)
	}
	resp90, _, raw90 := c.do(http.MethodGet, "/api/v1/traffic/devices?days=90", nil, false)
	if resp90.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/traffic/devices?days=90 = %d: %s", resp90.StatusCode, raw90)
	}
	var dtRep90 stewards.DeviceTrafficReport
	if err := json.Unmarshal(raw90, &dtRep90); err != nil {
		t.Fatal(err)
	}
	if dtRep90.Days != 7 {
		t.Fatalf("GET /api/v1/traffic/devices?days=90 returned days=%d, want default 7", dtRep90.Days)
	}

	// MCP traffic_stats(include_daily=true) caps daily rows to 500 most recent.
	code, out, isErr, raw := mcpCallTool(t, ts, tok, "traffic_stats", map[string]any{
		"include_devices": true,
		"device_days":     30,
		"include_daily":   true,
	})
	if code != http.StatusOK || isErr {
		t.Fatalf("traffic_stats failed: %s", raw)
	}
	devMap, _ := out["devices"].(map[string]any)
	if trunc, _ := devMap["daily_truncated"].(bool); !trunc {
		t.Fatalf("expected daily_truncated=true: %s", raw)
	}
	if total, _ := devMap["daily_total_count"].(float64); int(total) != 600 {
		t.Fatalf("expected daily_total_count=600, got %v", devMap["daily_total_count"])
	}
	dailySlice, _ := devMap["daily"].([]any)
	if len(dailySlice) != 500 {
		t.Fatalf("expected 500 daily rows, got %d", len(dailySlice))
	}
	firstKept, _ := dailySlice[0].(map[string]any)
	if firstKept["name"] != "dev-100" {
		t.Fatalf("expected most recent 500 rows starting at dev-100, got %+v", firstKept)
	}
}

func TestEnrichConntrackSummaryCanonicalIPv6AndOnlinePrecedence(t *testing.T) {
	sum := netcap.ConntrackSummary{
		TopClients: []netcap.ConntrackClientRank{
			{IP: "2001:0db8:0000:0000:0000:0000:0000:0005", Total: 10},
			{IP: "192.168.5.50", Total: 5},
		},
	}
	devs := []model.Device{
		{MAC: "02:aa:bb:cc:dd:01", Alias: "old-offline", IP: "192.168.5.50", IPv6: "2001:db8::5", Online: false},
		{MAC: "02:aa:bb:cc:dd:02", Alias: "active-online", IP: "192.168.5.50", IPv6: "2001:db8::5", Online: true},
		{MAC: "02:aa:bb:cc:dd:03", Alias: "later-offline", IP: "192.168.5.50", IPv6: "2001:db8::5", Online: false},
	}
	view := server.EnrichConntrackSummary(sum, devs)
	if len(view.TopClients) != 2 {
		t.Fatalf("unexpected top clients: %+v", view.TopClients)
	}
	for _, c := range view.TopClients {
		if c.MAC != "02:aa:bb:cc:dd:02" || c.Alias != "active-online" {
			t.Fatalf("expected canonical IPv6 + online precedence (02:aa:bb:cc:dd:02), got %+v", c)
		}
	}
}
