package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"zteplus/internal/config"
)

func TestSyncInstallRecordRequiresFlashHeadroom(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	const old = `{"version":"2.3.6"}`
	if err := os.WriteFile(a.installRecordPath(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		free int64
		err  error
	}{{0, os.ErrPermission}, {config.DefaultFlashFloorBytes, nil}, {config.DefaultFlashFloorBytes + 128, nil}} {
		a.freeFunc = func(string) (int64, error) { return tc.free, tc.err }
		a.syncInstallRecordVersion("2.3.9")
		if got, err := os.ReadFile(a.installRecordPath()); err != nil || string(got) != old {
			t.Fatalf("unsafe record write with free=%d err=%v: %q, %v", tc.free, tc.err, got, err)
		}
	}
}

func TestSyncInstallRecordVersionPreservesFieldsAndSkipsMissing(t *testing.T) {
	a := newFeatureApp(t, nil, nil)

	// 1. Missing install-record.json must not be created out of thin air.
	a.syncInstallRecordVersion("v2.3.9")
	if _, err := os.Stat(a.installRecordPath()); !os.IsNotExist(err) {
		t.Fatalf("expected missing install-record.json to stay absent, err=%v", err)
	}

	// 2. Existing install-record.json updates version while preserving every other field.
	initial := map[string]any{
		"schema_version":   1,
		"product":          "zteplus",
		"version":          "2.3.6",
		"pre_existing_ssh": true,
		"original_switches": map[string]any{
			"CloudServer.AutoUpgrade": "1",
			"TimeUpgrade.TimerSwitch": "1",
		},
	}
	raw, err := json.MarshalIndent(initial, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.installRecordPath(), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	a.syncInstallRecordVersion("v2.3.9")

	updatedRaw, err := os.ReadFile(a.installRecordPath())
	if err != nil {
		t.Fatal(err)
	}
	var updated map[string]any
	if err := json.Unmarshal(updatedRaw, &updated); err != nil {
		t.Fatal(err)
	}
	if got := updated["version"]; got != "2.3.9" {
		t.Fatalf("synced version = %v, want 2.3.9", got)
	}
	if got, _ := updated["pre_existing_ssh"].(bool); !got {
		t.Fatalf("pre_existing_ssh lost: %+v", updated)
	}
	sw, _ := updated["original_switches"].(map[string]any)
	if sw["CloudServer.AutoUpgrade"] != "1" || sw["TimeUpgrade.TimerSwitch"] != "1" {
		t.Fatalf("original_switches mutated: %+v", sw)
	}

	// 3. Rollback sync restores previous version cleanly.
	a.syncInstallRecordVersion("2.3.6")
	rolledRaw, err := os.ReadFile(a.installRecordPath())
	if err != nil {
		t.Fatal(err)
	}
	var rolled map[string]any
	if err := json.Unmarshal(rolledRaw, &rolled); err != nil {
		t.Fatal(err)
	}
	if got := rolled["version"]; got != "2.3.6" {
		t.Fatalf("rolled-back version = %v, want 2.3.6", got)
	}

	// 4. Placeholder / empty values are ignored.
	a.syncInstallRecordVersion("未知版本")
	a.syncInstallRecordVersion("")
	stillRaw, err := os.ReadFile(a.installRecordPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(stillRaw) != string(rolledRaw) {
		t.Fatalf("expected invalid version sync to be a no-op, got %s", stillRaw)
	}
	if filepath.Base(a.installRecordPath()) != "install-record.json" {
		t.Fatalf("unexpected path: %s", a.installRecordPath())
	}
}

func TestSyncInstallRecordBootSkipsCurrentELF(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	var state updateStateDisk
	state.TargetVersion = currentReleaseVersion()
	state.TargetELFSHA256 = "force-verification"
	if err := a.writeUpdateStateDisk(state); err != nil {
		t.Fatal(err)
	}
	calls := 0
	a.opts.UpdateSelfExecutable = func() (string, error) {
		calls++
		return "", os.ErrNotExist
	}
	for _, version := range []string{"v" + state.TargetVersion, "0.0.0"} {
		raw, _ := json.Marshal(map[string]string{"version": version})
		if err := os.WriteFile(a.installRecordPath(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		a.maybeStartUpdateConfirm(context.Background())
		if version != "0.0.0" && calls != 0 {
			t.Fatal("current install record triggered ELF verification")
		}
	}
	if calls != 1 {
		t.Fatalf("stale record: executable lookups = %d, want 1", calls)
	}
}
