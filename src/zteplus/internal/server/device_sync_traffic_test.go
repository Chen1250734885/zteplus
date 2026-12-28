package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"zteplus/internal/stewards"
)

func TestDeviceStockAliasSyncAndPushBack(t *testing.T) {
	_, be, ts := testServer(t, true)
	c := newClient(t, ts)
	c.login()

	// Initially stock_web_ready is false.
	resp, data, _ := c.do(http.MethodGet, "/api/v1/devices", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /devices status = %d", resp.StatusCode)
	}
	if ready, _ := data["stock_web_ready"].(bool); ready {
		t.Fatalf("expected stock_web_ready=false initially")
	}

	// Overwrite sync updates devices that have stock_alias and leaves empty ones untouched.
	resp, syncData, raw := c.do(http.MethodPost, "/api/v1/devices/sync-stock-aliases", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST sync-stock-aliases status=%d body=%s", resp.StatusCode, raw)
	}
	if updated, _ := syncData["updated"].(float64); updated < 3 {
		t.Fatalf("expected >= 3 updated aliases, got %+v", syncData)
	}
	if skipped, _ := syncData["skipped"].(float64); skipped < 2 {
		t.Fatalf("expected >= 2 skipped devices without stock alias, got %+v", syncData)
	}
	// Verify device 02:11:22:33:44:05 (no stock_alias) kept its local alias "家人手机".
	var kept bool
	for _, d := range be.Devices() {
		if d.MAC == "02:11:22:33:44:05" && d.Alias == "家人手机" {
			kept = true
		}
		if d.MAC == "02:11:22:33:44:03" && d.Alias != "客厅大电视" {
			t.Fatalf("02:11:22:33:44:03 alias = %q, want 客厅大电视", d.Alias)
		}
	}
	if !kept {
		t.Fatal("device without stock_alias lost its existing alias during sync")
	}

	// PATCH with sync_stock=true before stock web credential saved: local save still succeeds, reports stock_sync_ok=false.
	resp, patchData, raw := c.do(http.MethodPatch, "/api/v1/devices/02:11:22:33:44:01", map[string]any{
		"alias":      "新名字A",
		"sync_stock": true,
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH device status=%d body=%s", resp.StatusCode, raw)
	}
	if patchData["alias"] != "新名字A" || patchData["stock_sync_ok"] != false || patchData["stock_sync_error"] == "" {
		t.Fatalf("unexpected fail-soft patch response: %+v", patchData)
	}

	// Verify stock web password, then PATCH with sync_stock=true succeeds.
	if _, err := be.VerifyStockWeb(t.Context(), "admin-pass", false, false); err != nil {
		t.Fatalf("VerifyStockWeb: %v", err)
	}
	resp, data, _ = c.do(http.MethodGet, "/api/v1/devices", nil, false)
	if ready, _ := data["stock_web_ready"].(bool); !ready {
		t.Fatalf("expected stock_web_ready=true after VerifyStockWeb")
	}
	resp, patchData, raw = c.do(http.MethodPatch, "/api/v1/devices/02:11:22:33:44:01", map[string]any{
		"alias":      "新名字B",
		"sync_stock": true,
	}, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH device status=%d body=%s", resp.StatusCode, raw)
	}
	if patchData["alias"] != "新名字B" || patchData["stock_sync_ok"] != true || patchData["stock_alias"] != "新名字B" {
		t.Fatalf("unexpected synced patch response: %+v", patchData)
	}
}

func TestDeviceTrafficEndpointsAndExport(t *testing.T) {
	_, _, ts := testServer(t, true)
	c := newClient(t, ts)
	c.login()

	resp, _, raw := c.do(http.MethodGet, "/api/v1/traffic/devices?days=7", nil, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET traffic/devices status=%d body=%s", resp.StatusCode, raw)
	}
	var rep stewards.DeviceTrafficReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.Days != 7 || len(rep.Devices) < 4 || !rep.ExportOverdue {
		t.Fatalf("unexpected initial 7d report: days=%d devices=%d overdue=%v", rep.Days, len(rep.Devices), rep.ExportOverdue)
	}
	hasSuspect := false
	for _, d := range rep.Devices {
		if d.PCDNSuspect {
			hasSuspect = true
		}
	}
	if !hasSuspect {
		t.Fatalf("expected at least one PCDN suspect in mock data: %+v", rep.Devices)
	}

	// GET export is read-only: returns JSON with daily rows and does NOT clear export_overdue.
	resp, _, raw = c.do(http.MethodGet, "/api/v1/traffic/devices/export?days=7&format=json", nil, false)
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("GET export json status=%d disp=%q", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}
	var jsonExp stewards.DeviceTrafficReport
	if err := json.Unmarshal(raw, &jsonExp); err != nil || len(jsonExp.Daily) == 0 {
		t.Fatalf("json export missing daily rows: err=%v len=%d", err, len(jsonExp.Daily))
	}
	_, _, rawCheck := c.do(http.MethodGet, "/api/v1/traffic/devices?days=7", nil, false)
	var repStillOverdue stewards.DeviceTrafficReport
	_ = json.Unmarshal(rawCheck, &repStillOverdue)
	if !repStillOverdue.ExportOverdue {
		t.Fatal("GET export should not mutate export_overdue")
	}

	// POST export (CSRF-protected) returns UTF-8 BOM CSV and clears export_overdue.
	resp, _, raw = c.do(http.MethodPost, "/api/v1/traffic/devices/export?days=30&format=csv", nil, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST export csv status=%d body=%s", resp.StatusCode, raw)
	}
	if !bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) || !strings.Contains(string(raw), "疑似PCDN") {
		t.Fatalf("invalid CSV export header: %q", string(raw[:min(len(raw), 120)]))
	}
	_, _, rawAfter := c.do(http.MethodGet, "/api/v1/traffic/devices?days=7", nil, false)
	var repAfter stewards.DeviceTrafficReport
	_ = json.Unmarshal(rawAfter, &repAfter)
	if repAfter.ExportOverdue || repAfter.LastExportedAt == "" {
		t.Fatalf("expected export_overdue=false after POST export, got %+v", repAfter)
	}
}
