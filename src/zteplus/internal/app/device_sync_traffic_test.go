package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stockweb"
)

func TestAppSyncStockAliasesAndPushBack(t *testing.T) {
	var mu sync.Mutex
	pushed := map[string]string{}
	rejectRename := false

	stockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		tag := q.Get("_tag")
		switch tag {
		case "":
			w.Header().Set("x_xsrf_token", "tok1")
			fmt.Fprint(w, "<html></html>")
		case "login_token_json":
			fmt.Fprint(w, `{"_sessionToken":"tok1","logintoken":"salt"}`)
		case "login_entry":
			w.Header().Set("Set-Cookie", "SID=s1; Path=/")
			fmt.Fprint(w, `{"sess_token":"tok2"}`)
		case "vue_nowversion_lua":
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR><OBJ_DEVINFO_ID><Instance><ParaName>ModelName</ParaName><ParaValue>ZXSLC SR7100</ParaValue></Instance></OBJ_DEVINFO_ID></ajax_response_xml_root>`)
		case "vue_logout_data":
			fmt.Fprint(w, `{"need_refresh":true}`)
		case "localnet_lan_detailinfo_lua":
			_ = r.ParseForm()
			mu.Lock()
			fail := rejectRename
			if !fail {
				pushed[strings.ToLower(r.FormValue("MACAddress"))] = r.FormValue("DevName")
			}
			mu.Unlock()
			if fail {
				fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>-1</IF_ERRORID><IF_ERRORSTR>FAIL</IF_ERRORSTR></ajax_response_xml_root>`)
				return
			}
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		default:
			fmt.Fprint(w, `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>`)
		}
	}))
	defer stockSrv.Close()

	dir := t.TempDir()
	arp := filepath.Join(dir, "arp")
	if err := os.WriteFile(arp, []byte(
		"IP address HW type Flags HW address Mask Device\n"+
			"192.168.5.11 0x1 0x2 02:11:22:33:44:01 * br0\n"+
			"192.168.5.12 0x1 0x2 02:11:22:33:44:02 * br0\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	sw := stockweb.NewService(stockweb.ServiceOptions{
		BaseURL:  stockSrv.URL,
		CredPath: filepath.Join(dir, "stock-web.cred"),
	})
	a := newTestApp(t)
	a.stockWeb = sw
	a.devs = stewards.NewDeviceRegistry(arp, "", map[string]config.DeviceOverride{
		"02:11:22:33:44:01": {Alias: "旧名称", Role: "adblock_only"},
		"02:11:22:33:44:02": {Alias: "本地保留名", Role: "adblock_only"},
	}, time.Now)
	a.devs.Refresh()
	a.mesh = stewards.NewMeshDataObserver(func(context.Context) stewards.MeshSnapshotResult {
		return stewards.MeshSnapshotResult{
			MeshDisabled: true,
			ClientLinks: map[string]stewards.DeviceLinkMeta{
				"02:11:22:33:44:01": {Active: true, StockAlias: "客厅电视"},
				"02:11:22:33:44:02": {Active: true, StockAlias: ""},
			},
		}
	}, time.Now)

	// 1. Direct overwrite sync updates 01 and leaves 02 untouched.
	res, err := a.SyncStockAliases(t.Context())
	if err != nil {
		t.Fatalf("SyncStockAliases: %v", err)
	}
	if !res.OK || res.Updated != 1 || res.Skipped != 1 {
		t.Fatalf("unexpected sync result: %+v", res)
	}
	cfgDevs := a.store.Get().Devices
	if cfgDevs["02:11:22:33:44:01"].Alias != "客厅电视" {
		t.Fatalf("persisted alias for 01 = %q, want 客厅电视", cfgDevs["02:11:22:33:44:01"].Alias)
	}
	if cfgDevs["02:11:22:33:44:02"].Alias != "" && cfgDevs["02:11:22:33:44:02"].Alias != "本地保留名" {
		t.Fatalf("unexpected alias for 02: %q", cfgDevs["02:11:22:33:44:02"].Alias)
	}
	if d, ok := a.devs.Get("02:11:22:33:44:02"); !ok || d.Alias != "本地保留名" {
		t.Fatalf("device 02 alias changed unexpectedly: %+v", d)
	}

	// 1b. Pushing device alias before saving stock :80 credential returns clear guidance
	// noting that AI MCP does not need to be enabled.
	if err := a.SetStockDeviceName(t.Context(), "02:11:22:33:44:01", "未验证测试"); err == nil ||
		!strings.Contains(err.Error(), "尚未验证并保存原厂后台密码") ||
		!strings.Contains(err.Error(), "无需开启 AI 接口") {
		t.Fatalf("SetStockDeviceName without saved credential = %v, want unsaved credential guidance", err)
	}

	// 2. Verify stock :80 credential (without enabling AI MCP!) and push-back rename.
	if _, err := sw.VerifyAndSave(t.Context(), "admin-pass", false); err != nil {
		t.Fatalf("VerifyAndSave: %v", err)
	}
	if !a.StockWebCredentialSaved() {
		t.Fatal("expected StockWebCredentialSaved=true")
	}
	newAlias := "主卧电视"
	dev, err := a.UpdateDevice("02:11:22:33:44:01", server.DevicePatch{
		Alias:     &newAlias,
		SyncStock: true,
	})
	if err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	if dev.Alias != "主卧电视" || dev.StockSyncOK == nil || !*dev.StockSyncOK {
		t.Fatalf("expected synced push-back success, got %+v", dev)
	}
	mu.Lock()
	gotPushed := pushed["02:11:22:33:44:01"]
	mu.Unlock()
	if gotPushed != "主卧电视" {
		t.Fatalf("stock :80 received DevName=%q, want 主卧电视", gotPushed)
	}

	// 3. When stock :80 rejects the rename, local save still succeeds (fail-soft).
	mu.Lock()
	rejectRename = true
	mu.Unlock()
	alias2 := "书房电视"
	dev2, err := a.UpdateDevice("02:11:22:33:44:01", server.DevicePatch{
		Alias:     &alias2,
		SyncStock: true,
	})
	if err != nil {
		t.Fatalf("UpdateDevice should not fail when stock push-back fails: %v", err)
	}
	if dev2.Alias != "书房电视" || dev2.StockSyncOK == nil || *dev2.StockSyncOK || dev2.StockSyncError == "" {
		t.Fatalf("expected local save + stock_sync_ok=false, got %+v", dev2)
	}
	if a.store.Get().Devices["02:11:22:33:44:01"].Alias != "书房电视" {
		t.Fatal("local config alias was rolled back on stock push failure")
	}
}

func TestAppDeviceTrafficPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	runDir := filepath.Join(dir, "run")
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.Local)

	opts := Options{
		ConfigPath:      cfgPath,
		RuntimeDir:      runDir,
		PluginDir:       filepath.Join(dir, "plugins"),
		PluginConfigDir: filepath.Join(dir, "plugin-cfg"),
		BinDir:          filepath.Join(dir, "bin"),
		Plane:           &fakePlane{},
		NoClockWrite:    true,
		Now:             func() time.Time { return now },
		FreeSpace:       func(string) (int64, error) { return 30 << 20, nil },
	}
	a1, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	a1.devTraffic.RecordDelta("02:aa:bb:cc:dd:11", 4096, 8192, "wifi", now)
	a1.MarkDeviceTrafficExported()
	if err := a1.Close(t.Context()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-open App against the same config directory and verify ledger reloaded.
	a2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close(t.Context())
	rep := a2.DeviceTraffic(7, false)
	if len(rep.Devices) != 1 || rep.Devices[0].RxBytes != 4096 || rep.Devices[0].TxBytes != 8192 {
		t.Fatalf("reloaded DeviceTraffic mismatch: %+v", rep)
	}
	if rep.LastExportedAt == "" || rep.ExportOverdue {
		t.Fatalf("reloaded export timestamp mismatch: %+v", rep)
	}
}
