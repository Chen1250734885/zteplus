package workflow

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

func syntheticSR7310ConfigBlob(t *testing.T, hostName string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr7310")
	if !ok {
		t.Fatal("sr7310 profile missing")
	}
	xmlDoc := []byte(`<DB>
<Tbl name="DevInfo" RowCount="1">
<Row No="0">
<DM name="HostName" val="` + hostName + `"/>
</Row>
</Tbl>
<Tbl name="PortControl" RowCount="1">
<Row No="0">
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="0"/>
</Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="0"/>
<DM name="Lan_Enable" val="0"/>
<DM name="Wan_Enable" val="0"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="root"/>
<DM name="TS_UPwd" val=""/>
</Row>
</Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
<Tbl name="CloudServer" RowCount="1">
<Row No="0">
<DM name="AutoUpgrade" val="0"/>
<DM name="ScheduledUpgrade" val="1"/>
</Row>
</Tbl>
</DB>
`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode synthetic SR7310 config: %v", err)
	}
	return blob
}

func TestSR7310SharedKeyBackupInspectAndStockTuning(t *testing.T) {
	blob := syntheticSR7310ConfigBlob(t, "ZXSLC SR7310-000000")
	workDir := t.TempDir()

	newDeps := func() Deps {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{
				Model:    "ZXSLC SR7310",
				Firmware: "V1.0.0.4B8.8000",
				Hardware: "V1.0.0",
			},
		}
		return Deps{
			NewWeb: func(Request) WebAPI { return web },
			Probe:  func(context.Context, string, int, time.Duration) bool { return false },
		}
	}

	// 1. Auto-detect BackupStock resolves sr7310 via Web DeviceInfo even though
	// SR7110Key80718010 is shared with be5100.
	resAuto, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
	}, newDeps(), nil)
	if err != nil {
		t.Fatalf("BackupStock(auto): %v", err)
	}
	if resAuto.ProfileID != "sr7310" || !resAuto.CleanStock {
		t.Fatalf("BackupStock(auto) = (profile=%q, clean=%v), want (sr7310, true)", resAuto.ProfileID, resAuto.CleanStock)
	}

	// 2. Explicitly pinned --profile sr7310 must NOT be rejected by ProfileByKey returning be5100.
	resPinned, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "sr7310",
	}, newDeps(), nil)
	if err != nil {
		t.Fatalf("BackupStock(pinned sr7310): %v", err)
	}
	if resPinned.ProfileID != "sr7310" {
		t.Fatalf("BackupStock(pinned) profile = %q, want sr7310", resPinned.ProfileID)
	}

	// 3. Cross-family pinning (--profile sr7410 against SR7110Key80718010) must still fail closed.
	if _, err := BackupStock(context.Background(), Request{
		Host:        "192.168.6.1",
		WebPassword: "test-pw",
		WorkDir:     workDir,
		ProfileID:   "sr7410",
	}, newDeps(), nil); err == nil {
		t.Fatal("BackupStock(pinned sr7410 on SR7310) unexpectedly succeeded")
	}

	// 4. PopulateInspectFromConfigBin preserves sr7310 instead of regressing to be5100.
	inspectRes := &InspectResult{
		Host:      "192.168.6.1",
		ProfileID: "sr7310",
		Model:     "ZXSLC SR7310",
		Firmware:  "V1.0.0.4B8.8000",
	}
	if !PopulateInspectFromConfigBin(inspectRes, resAuto.ConfigPath, "") {
		t.Fatal("PopulateInspectFromConfigBin returned false")
	}
	if inspectRes.ProfileID != "sr7310" {
		t.Fatalf("PopulateInspectFromConfigBin clobbered profile_id to %q, want sr7310", inspectRes.ProfileID)
	}

	// 5. findVerifiedBackupForStockTuning matches the sr7310 backup without losing its profile_id.
	cand, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", "sr7310", "V1.0.0.4B8.8000")
	if err != nil {
		t.Fatalf("findVerifiedBackupForStockTuning: %v", err)
	}
	if cand == nil || cand.ProfileID != "sr7310" {
		t.Fatalf("stock tuning candidate = %+v, want profile sr7310", cand)
	}
}

func TestSR7310RestoreAcceptsOwnBackupAndRejectsBE5100XMLHint(t *testing.T) {
	workDir := t.TempDir()
	sr7310Blob := syntheticSR7310ConfigBlob(t, "ZXSLC SR7310-000000")
	be5100Blob := syntheticSR7310ConfigBlob(t, "ZXSLC SR7100-000000")

	mkDeps := func(blob []byte) (Deps, *fakeWeb, *fakeShell) {
		web := &fakeWeb{
			password:   "test-pw",
			configBlob: blob,
			deviceInfo: WebDeviceInfo{
				Model:    "ZXSLC SR7310",
				Firmware: "V1.0.0.4B8.8000",
			},
		}
		sh := newFakeShell()
		sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7310\n", code: 0}
		deps := Deps{
			NewWeb:  func(Request) WebAPI { return web },
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return false },
		}
		return deps, web, sh
	}

	// Backup SR7310 -> RestoreStock(full + restore config.bin) must succeed.
	deps1, web1, _ := mkDeps(sr7310Blob)
	bk, err := BackupStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, deps1, nil)
	if err != nil {
		t.Fatalf("BackupStock: %v", err)
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, deps1, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    bk.ConfigPath,
	}, nil); err != nil {
		t.Fatalf("RestoreStock(SR7310 own backup): %v", err)
	}
	if len(web1.uploaded) != 1 {
		t.Fatalf("expected 1 uploaded config.bin, got %d", len(web1.uploaded))
	}

	// Backup with BE5100 DevInfo.HostName (no manifest) must be rejected on SR7310.
	bePath := t.TempDir() + "/be5100-raw.bin"
	if err := os.WriteFile(bePath, be5100Blob, 0o600); err != nil {
		t.Fatal(err)
	}
	deps2, _, _ := mkDeps(sr7310Blob)
	_, err = RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, deps2, RestoreOptions{
		Tier:             RestoreFull,
		ConfirmFull:      true,
		RestoreConfigBin: true,
		ConfigBinPath:    bePath,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("RestoreStock(be5100 XML onto SR7310) err = %v, want mismatch error", err)
	}
}

func syntheticSharedKeyBlobWithDevInfo(t *testing.T, devInfoXML string) []byte {
	t.Helper()
	p, ok := ztecfg.ProfileByID("sr7310")
	if !ok {
		t.Fatal("sr7310 profile missing")
	}
	xmlDoc := []byte(`<DB>` + devInfoXML + `
<Tbl name="PortControl" RowCount="1">
<Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/></Row>
</Tbl>
<Tbl name="PluginInfo" RowCount="0"/>
</DB>
`)
	blob, err := ztecfg.Encode(xmlDoc, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode synthetic shared-key config: %v", err)
	}
	return blob
}

func TestResolveContainerProfilePrecedenceAndAttrOrder(t *testing.T) {
	// 1. Reversed attribute order in both <Tbl> and <DM>, stale be5100 manifest -> XML wins (sr7310).
	blobReversed := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl RowCount="1" name="DevInfo"><Row No="0"><DM val="ZXSLC SR7310" name="ModelName"/><DM val="MyRouter" name="HostName"/></Row></Tbl>`)
	cRev, err := ztecfg.DecodeAuto(blobReversed)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly := ResolveContainerProfile("be5100", cRev)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(stale be5100 + reversed SR7310 ModelName) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}

	// 2. ProductClass wins over customized HostName.
	blobPC := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM val="BE6800 Pro+" name="ProductClass"/><DM name="HostName" val="HomeRouter"/></Row></Tbl>`)
	cPC, err := ztecfg.DecodeAuto(blobPC)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly = ResolveContainerProfile("auto", cPC)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(ProductClass) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}

	// 3. No DevInfo + valid non-auto manifest sr7310 -> preserves sr7310 (fromKeyOnly=false).
	blobNoDev := syntheticSharedKeyBlobWithDevInfo(t, "")
	cNoDev, err := ztecfg.DecodeAuto(blobNoDev)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly = ResolveContainerProfile("sr7310", cNoDev)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(manifest sr7310, no DevInfo) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}

	// 4. No DevInfo + auto manifest -> ProfileByKey fallback sets fromKeyOnly=true.
	prof, ok, fromKeyOnly = ResolveContainerProfile("auto", cNoDev)
	if !ok || prof.ID != "be5100" || !fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(auto, no DevInfo) = (%q, %v, %v), want (be5100, true, true)",
			prof.ID, ok, fromKeyOnly)
	}

	// 5. Spoofed cross-family DevInfo (SR7410 inside SR7110-key container) is ignored by AcceptsKey.
	blobSpoof := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7410"/></Row></Tbl>`)
	cSpoof, err := ztecfg.DecodeAuto(blobSpoof)
	if err != nil {
		t.Fatal(err)
	}
	prof, ok, fromKeyOnly = ResolveContainerProfile("sr7310", cSpoof)
	if !ok || prof.ID != "sr7310" || fromKeyOnly {
		t.Fatalf("ResolveContainerProfile(spoofed SR7410 XML + sr7310 manifest) = (%q, %v, %v), want (sr7310, true, false)",
			prof.ID, ok, fromKeyOnly)
	}
}

func TestSR7310StaleManifestRestoreStockTuningAndBackupXMLDetection(t *testing.T) {
	// A. Stale be5100 manifest + SR7310 XML is recognized as sr7310 in both RestoreStock and stock_tuning.
	workDir := t.TempDir()
	sr7310Blob := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM val="ZXSLC SR7310" name="ModelName"/><DM name="HostName" val="CustomRouter"/></Row></Tbl>`)

	bdir := workDir + "/backups/20261220-120000-stock"
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := bdir + "/config.bin"
	if err := os.WriteFile(cfgPath, sr7310Blob, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, sz, err := FileDigest(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	clean := true
	if err := WriteManifest(bdir, Manifest{
		SchemaVersion: 1,
		Host:          "192.168.6.1",
		ProfileID:     "be5100", // stale mislabeled manifest
		Firmware:      "V1.0.0.4B8.8000",
		CleanStock:    &clean,
		Files:         []ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
	}); err != nil {
		t.Fatal(err)
	}

	// stock_tuning must match this backup for sr7310 and reject it for be5100.
	candSR73, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", "sr7310", "V1.0.0.4B8.8000")
	if err != nil || candSR73 == nil || candSR73.ProfileID != "sr7310" {
		t.Fatalf("findVerifiedBackupForStockTuning(sr7310) = (%+v, %v), want sr7310", candSR73, err)
	}
	candBE, err := findVerifiedBackupForStockTuning(workDir, "192.168.6.1", "be5100", "V1.0.0.4B8.8000")
	if err != nil || candBE != nil {
		t.Fatalf("findVerifiedBackupForStockTuning(be5100) = (%+v, %v), want nil", candBE, err)
	}

	// RestoreStock on SR7310 accepts stale-be5100 manifest whose XML is SR7310.
	webSR73 := &fakeWeb{
		password:   "test-pw",
		configBlob: sr7310Blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7310", Firmware: "V1.0.0.4B8.8000"},
	}
	shSR73 := newFakeShell()
	shSR73.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7310\n", code: 0}
	depsSR73 := Deps{
		NewWeb:  func(Request) WebAPI { return webSR73 },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shSR73, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsSR73, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cfgPath,
	}, nil); err != nil {
		t.Fatalf("RestoreStock(stale be5100 manifest + SR7310 XML onto SR7310): %v", err)
	}

	// RestoreStock on BE5100 rejects that same stale-be5100 manifest because XML says SR7310.
	webBE := &fakeWeb{
		password:   "test-pw",
		configBlob: sr7310Blob,
		deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
	}
	shBE := newFakeShell()
	shBE.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7100\n", code: 0}
	depsBE := Deps{
		NewWeb:  func(Request) WebAPI { return webBE },
		OpenSSH: func(context.Context, Request) (Transport, error) { return shBE, nil },
		Probe:   func(context.Context, string, int, time.Duration) bool { return false },
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsBE, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cfgPath,
	}, nil); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("RestoreStock(SR7310 XML onto BE5100) err = %v, want mismatch error", err)
	}

	// B. External BE5100 .bin with customized HostName (but ModelName=ZXSLC SR7100) is blocked on SR7310.
	beCustomHostBlob := syntheticSharedKeyBlobWithDevInfo(t,
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7100"/><DM name="HostName" val="MyCustomHomeWiFi"/></Row></Tbl>`)
	beCustomPath := t.TempDir() + "/be5100-custom-host.bin"
	if err := os.WriteFile(beCustomPath, beCustomHostBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: workDir,
	}, depsSR73, RestoreOptions{
		Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: beCustomPath,
	}, nil); err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("RestoreStock(BE5100 with customized HostName onto SR7310) err = %v, want mismatch error", err)
	}

	// C. BackupStock(auto) when web.DeviceInfo omits Model still identifies sr7310 from XML DevInfo.
	webNoModel := &fakeWeb{
		password:   "test-pw",
		configBlob: sr7310Blob,
		deviceInfo: WebDeviceInfo{Model: "", Firmware: "V1.0.0.4B8.8000"},
	}
	depsNoModel := Deps{
		NewWeb: func(Request) WebAPI { return webNoModel },
		Probe:  func(context.Context, string, int, time.Duration) bool { return false },
	}
	bk, err := BackupStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "auto",
	}, depsNoModel, nil)
	if err != nil {
		t.Fatalf("BackupStock(auto, missing web model): %v", err)
	}
	if bk.ProfileID != "sr7310" {
		t.Fatalf("BackupStock(auto, missing web model) profile = %q, want sr7310", bk.ProfileID)
	}

	// D. BackupStock(pinned be5100) aborts when XML DevInfo reports sr7310 even if web.DeviceInfo omits Model.
	if _, err := BackupStock(context.Background(), Request{
		Host: "192.168.6.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "be5100",
	}, depsNoModel, nil); err == nil || !strings.Contains(err.Error(), "sr7310") {
		t.Fatalf("BackupStock(pinned be5100 on SR7310 XML) err = %v, want sr7310 mismatch abort", err)
	}
}

func TestSR7310SharedBaseSR7110DevInfoBackupInspectTuningRestore(t *testing.T) {
	// Issue #52: BE6800 Pro+ (ZXSLC SR7310, V1.0.0.4B8.8000) shares the 4B8
	// firmware base (FwDescription: ZXSLC SR7110, SR7110Key80718010). A stock
	// config.bin whose DevInfo carries the shared base code SR7110 in
	// ModelName, ProductClass, or HostName must succeed in auto and pinned
	// sr7310 workflows while keeping cross-model protections intact.
	cases := []struct {
		name       string
		devInfoXML string
	}{
		{
			name:       "ModelName shared SR7110",
			devInfoXML: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/></Row></Tbl>`,
		},
		{
			name:       "ProductClass shared SR7110",
			devInfoXML: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ProductClass" val="ZXSLC SR7110"/></Row></Tbl>`,
		},
		{
			name:       "HostName shared SR7110",
			devInfoXML: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="HostName" val="ZXSLC SR7110-000000"/></Row></Tbl>`,
		},
		{
			name:       "ModelName shared SR7110 with SR7310 HostName",
			devInfoXML: `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/><DM name="HostName" val="ZXSLC SR7310-000000"/></Row></Tbl>`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blob := syntheticSharedKeyBlobWithDevInfo(t, tc.devInfoXML)
			workDir := t.TempDir()
			newDeps := func() (Deps, *fakeWeb) {
				web := &fakeWeb{
					password:   "test-pw",
					configBlob: blob,
					deviceInfo: WebDeviceInfo{
						Model:    "ZXSLC SR7310",
						Firmware: "V1.0.0.4B8.8000",
						Hardware: "V1.0.0",
						Serial:   "SR7310-UNIT-001",
					},
				}
				sh := newFakeShell()
				sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7310\n", code: 0}
				return Deps{
					NewWeb:  func(Request) WebAPI { return web },
					OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
					Probe:   func(context.Context, string, int, time.Duration) bool { return false },
				}, web
			}

			// 1. Auto-detect BackupStock resolves and saves as sr7310.
			depsAuto, _ := newDeps()
			resAuto, err := BackupStock(context.Background(), Request{
				Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: workDir, ProfileID: "auto",
			}, depsAuto, nil)
			if err != nil {
				t.Fatalf("BackupStock(auto): %v", err)
			}
			if resAuto.ProfileID != "sr7310" || !resAuto.CleanStock {
				t.Fatalf("BackupStock(auto) = (%q, clean=%v), want (sr7310, true)", resAuto.ProfileID, resAuto.CleanStock)
			}

			// 2. Pinned sr7310 BackupStock also succeeds as sr7310.
			depsPinned, _ := newDeps()
			resPinned, err := BackupStock(context.Background(), Request{
				Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "sr7310",
			}, depsPinned, nil)
			if err != nil {
				t.Fatalf("BackupStock(pinned sr7310): %v", err)
			}
			if resPinned.ProfileID != "sr7310" {
				t.Fatalf("BackupStock(pinned sr7310) profile = %q, want sr7310", resPinned.ProfileID)
			}

			// 3. PopulateInspectFromConfigBin preserves sr7310 without regressing to sr7110.
			inspectRes := &InspectResult{
				Host:      "192.168.0.1",
				ProfileID: "sr7310",
				Model:     "ZXSLC SR7310",
				Firmware:  "V1.0.0.4B8.8000",
				WebOK:     true,
			}
			if !PopulateInspectFromConfigBin(inspectRes, resAuto.ConfigPath, "") {
				t.Fatal("PopulateInspectFromConfigBin returned false")
			}
			if inspectRes.ProfileID != "sr7310" {
				t.Fatalf("PopulateInspectFromConfigBin clobbered profile_id to %q, want sr7310", inspectRes.ProfileID)
			}

			// 4. Stock tuning backup discovery matches sr7310 and still isolates sr7110/be5100.
			cand, err := findVerifiedBackupForStockTuning(workDir, "192.168.0.1", "sr7310", "V1.0.0.4B8.8000")
			if err != nil || cand == nil || cand.ProfileID != "sr7310" {
				t.Fatalf("findVerifiedBackupForStockTuning(sr7310) = (%+v, %v), want sr7310", cand, err)
			}
			for _, other := range []string{"sr7110", "be5100"} {
				if got, err := findVerifiedBackupForStockTuning(workDir, "192.168.0.1", other, "V1.0.0.4B8.8000"); err != nil || got != nil {
					t.Fatalf("findVerifiedBackupForStockTuning(%s) = (%+v, %v), want nil", other, got, err)
				}
			}

			// 5. Restoring the device's own verified sr7310 backup succeeds.
			depsRestore, webRestore := newDeps()
			if _, err := RestoreStock(context.Background(), Request{
				Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: workDir,
			}, depsRestore, RestoreOptions{
				Tier:             RestoreFull,
				ConfirmFull:      true,
				RestoreConfigBin: true,
				ConfigBinPath:    resAuto.ConfigPath,
			}, nil); err != nil {
				t.Fatalf("RestoreStock(own sr7310 backup): %v", err)
			}
			if len(webRestore.uploaded) != 1 {
				t.Fatalf("expected 1 uploaded config.bin, got %d", len(webRestore.uploaded))
			}
		})
	}
}

func TestSR7310SharedBaseCrossModelProtectionsRemainStrict(t *testing.T) {
	// 1. Unique SR7110 identifiers (E3710P / BE5100 Pro+) or another sibling
	// (SR7100) must still abort BackupStock on SR7310 in both auto and pinned modes.
	rejectDevInfos := []struct {
		name string
		xml  string
	}{
		{"unique E3710P", `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="E3710P"/></Row></Tbl>`},
		{"unique BE5100 Pro+", `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE5100 Pro+"/></Row></Tbl>`},
		{"combined BE5100 Pro+ and SR7110", `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE5100 Pro+ / ZXSLC SR7110"/></Row></Tbl>`},
		{"shared SR7110 with BE5100 ProductClass", `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/><DM name="ProductClass" val="ZXSLC SR7100"/></Row></Tbl>`},
		{"explicit BE5100 ModelName", `<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7100"/></Row></Tbl>`},
	}
	for _, tc := range rejectDevInfos {
		t.Run(tc.name, func(t *testing.T) {
			blob := syntheticSharedKeyBlobWithDevInfo(t, tc.xml)
			deps := Deps{
				NewWeb: func(Request) WebAPI {
					return &fakeWeb{
						password:   "test-pw",
						configBlob: blob,
						deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7310", Firmware: "V1.0.0.4B8.8000"},
					}
				},
				Probe: func(context.Context, string, int, time.Duration) bool { return false },
			}
			for _, pid := range []string{"auto", "sr7310"} {
				if _, err := BackupStock(context.Background(), Request{
					Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: pid,
				}, deps, nil); err == nil {
					t.Fatalf("BackupStock(profile=%s) on %s unexpectedly succeeded", pid, tc.name)
				}
			}
		})
	}

	// 2. Restoring a genuine SR7110 backup (manifested as sr7110 or loose raw .bin
	// without manifest) onto SR7310 must still be rejected before upload.
	t.Run("rejects manifested and raw SR7110 backups on SR7310 restore", func(t *testing.T) {
		sr7110Blob := syntheticSR7110ConfigBlob(t, "ZXSLC SR7110-000000")
		sr7110WorkDir := t.TempDir()
		sr7110Web := &fakeWeb{
			password:   "test-pw",
			configBlob: sr7110Blob,
			deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7110", Firmware: "V1.0.0.4B8.8000", Serial: "SR7110-SN-001"},
		}
		sr7110Bk, err := BackupStock(context.Background(), Request{
			Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: sr7110WorkDir,
		}, Deps{
			NewWeb: func(Request) WebAPI { return sr7110Web },
			Probe:  func(context.Context, string, int, time.Duration) bool { return false },
		}, nil)
		if err != nil {
			t.Fatalf("BackupStock(sr7110): %v", err)
		}

		rawPath := t.TempDir() + "/sr7110-raw.bin"
		if err := os.WriteFile(rawPath, sr7110Blob, 0o600); err != nil {
			t.Fatal(err)
		}

		for label, cfgPath := range map[string]string{
			"manifested sr7110": sr7110Bk.ConfigPath,
			"raw sr7110 .bin":   rawPath,
		} {
			sr73Web := &fakeWeb{
				password:   "test-pw",
				configBlob: sr7110Blob,
				deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7310", Firmware: "V1.0.0.4B8.8000", Serial: "SR7310-SN-002"},
			}
			sh := newFakeShell()
			sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7310\n", code: 0}
			_, err := RestoreStock(context.Background(), Request{
				Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: t.TempDir(),
			}, Deps{
				NewWeb:  func(Request) WebAPI { return sr73Web },
				OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
				Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			}, RestoreOptions{
				Tier: RestoreFull, ConfirmFull: true, RestoreConfigBin: true, ConfigBinPath: cfgPath,
			}, nil)
			if err == nil || !strings.Contains(err.Error(), "不一致") || len(sr73Web.uploaded) != 0 {
				t.Fatalf("RestoreStock(%s onto SR7310) = (err=%v, uploads=%d), want mismatch rejection with 0 uploads",
					label, err, len(sr73Web.uploaded))
			}
		}
	})

	// 3. Pinning sr7310 against a real SR7110 Web UI still fails closed.
	t.Run("rejects pinned sr7310 on real SR7110 web", func(t *testing.T) {
		sr7110Blob := syntheticSR7110ConfigBlob(t, "ZXSLC SR7110-000000")
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					configBlob: sr7110Blob,
					deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7110", Firmware: "V1.0.0.4B8.8000"},
				}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		if _, err := BackupStock(context.Background(), Request{
			Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "sr7310",
		}, deps, nil); err == nil || !strings.Contains(err.Error(), "sr7110") {
			t.Fatalf("BackupStock(pinned sr7310 on real SR7110) err = %v, want sr7110 mismatch", err)
		}
	})

	// 4. When Web omits Model but SSH boardtype confirms SR7310, auto backup
	// promotes a shared-base SR7110 DevInfo backup to sr7310 cleanly.
	t.Run("missing web model promotes shared SR7110 DevInfo via SSH boardtype SR7310", func(t *testing.T) {
		blob := syntheticSharedKeyBlobWithDevInfo(t,
			`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="HostName" val="ZXSLC SR7110-000000"/></Row></Tbl>`)
		sh := newFakeShell()
		sh.commands["cat /proc/zte/verinfo/softVersion 2>/dev/null"] = fakeResult{stdout: "V1.0.0.4B8.8000\n", code: 0}
		sh.commands["cat /proc/capability/boardtype 2>/dev/null"] = fakeResult{stdout: "type : SR7310\n", code: 0}
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					configBlob: blob,
					deviceInfo: WebDeviceInfo{Model: "", Firmware: "V1.0.0.4B8.8000"},
				}
			},
			OpenSSH: func(context.Context, Request) (Transport, error) { return sh, nil },
			Probe:   func(context.Context, string, int, time.Duration) bool { return true },
		}
		bk, err := BackupStock(context.Background(), Request{
			Host: "192.168.0.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "auto",
		}, deps, nil)
		if err != nil {
			t.Fatalf("BackupStock(auto, missing web model + SSH boardtype SR7310): %v", err)
		}
		if bk.ProfileID != "sr7310" {
			t.Fatalf("BackupStock profile = %q, want sr7310", bk.ProfileID)
		}
	})

	// 5. BE5100 (SR7100) also shares the 4B8 SR7110 base and keeps its own
	// identity in BackupStock and PopulateInspectFromConfigBin.
	t.Run("BE5100 with shared SR7110 DevInfo keeps be5100 identity", func(t *testing.T) {
		blob := syntheticSharedKeyBlobWithDevInfo(t,
			`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ProductClass" val="ZXSLC SR7110"/></Row></Tbl>`)
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					configBlob: blob,
					deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
				}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		bk, err := BackupStock(context.Background(), Request{
			Host: "192.168.5.1", WebPassword: "test-pw", WorkDir: t.TempDir(), ProfileID: "auto",
		}, deps, nil)
		if err != nil {
			t.Fatalf("BackupStock(BE5100 with shared SR7110 DevInfo): %v", err)
		}
		if bk.ProfileID != "be5100" {
			t.Fatalf("BackupStock profile = %q, want be5100", bk.ProfileID)
		}
		ins := &InspectResult{
			Host:      "192.168.5.1",
			ProfileID: "be5100",
			Model:     "ZXSLC SR7100",
			Firmware:  "V1.0.0.4B8.8000",
			WebOK:     true,
		}
		if !PopulateInspectFromConfigBin(ins, bk.ConfigPath, "") {
			t.Fatal("PopulateInspectFromConfigBin returned false")
		}
		if ins.ProfileID != "be5100" {
			t.Fatalf("PopulateInspectFromConfigBin clobbered be5100 to %q", ins.ProfileID)
		}

		// Conversely, when Web returns an unrecognized model string on a real SR7110,
		// the default be5100 fallback must NOT masquerade as a verified hint and
		// override SR7110 DevInfo back to be5100.
		for _, unknownModel := range []string{"ZTE Router", "BE5100Pro+"} {
			insUnknown := &InspectResult{
				Host:      "192.168.5.1",
				ProfileID: "be5100",
				Model:     unknownModel,
				Firmware:  "V1.0.0.4B8.8000",
				WebOK:     true,
			}
			if !PopulateInspectFromConfigBin(insUnknown, bk.ConfigPath, "") {
				t.Fatalf("PopulateInspectFromConfigBin(%q) returned false", unknownModel)
			}
			if insUnknown.ProfileID != "sr7110" {
				t.Fatalf("PopulateInspectFromConfigBin(%q) = %q, want sr7110", unknownModel, insUnknown.ProfileID)
			}
		}
	})

	// 6. ResolveContainerProfile precedence for shared-base vs specific tokens.
	t.Run("ResolveContainerProfile shared-base precedence", func(t *testing.T) {
		cShared, err := ztecfg.DecodeAuto(syntheticSharedKeyBlobWithDevInfo(t,
			`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="HostName" val="ZXSLC SR7110-000000"/></Row></Tbl>`))
		if err != nil {
			t.Fatal(err)
		}
		if prof, ok, fromKey := ResolveContainerProfile("sr7310", cShared); !ok || prof.ID != "sr7310" || fromKey {
			t.Fatalf("ResolveContainerProfile(sr7310, shared SR7110) = (%q, %v, %v), want (sr7310, true, false)", prof.ID, ok, fromKey)
		}
		if prof, ok, fromKey := ResolveContainerProfile("sr7110", cShared); !ok || prof.ID != "sr7110" || fromKey {
			t.Fatalf("ResolveContainerProfile(sr7110, shared SR7110) = (%q, %v, %v), want (sr7110, true, false)", prof.ID, ok, fromKey)
		}
		if prof, ok, fromKey := ResolveContainerProfile("", cShared); !ok || prof.ID != "sr7110" || fromKey {
			t.Fatalf("ResolveContainerProfile('', shared SR7110) = (%q, %v, %v), want (sr7110, true, false)", prof.ID, ok, fromKey)
		}

		cUniqueProPlus, err := ztecfg.DecodeAuto(syntheticSharedKeyBlobWithDevInfo(t,
			`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="BE5100 Pro+"/></Row></Tbl>`))
		if err != nil {
			t.Fatal(err)
		}
		if prof, ok, fromKey := ResolveContainerProfile("sr7310", cUniqueProPlus); !ok || prof.ID != "sr7110" || fromKey {
			t.Fatalf("ResolveContainerProfile(sr7310, BE5100 Pro+) = (%q, %v, %v), want (sr7110, true, false)", prof.ID, ok, fromKey)
		}

		cMixed, err := ztecfg.DecodeAuto(syntheticSharedKeyBlobWithDevInfo(t,
			`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7110"/><DM name="HostName" val="ZXSLC SR7310-000000"/></Row></Tbl>`))
		if err != nil {
			t.Fatal(err)
		}
		if prof, ok, fromKey := ResolveContainerProfile("", cMixed); !ok || prof.ID != "sr7310" || fromKey {
			t.Fatalf("ResolveContainerProfile('', mixed SR7110+SR7310) = (%q, %v, %v), want (sr7310, true, false)", prof.ID, ok, fromKey)
		}
	})
}
