package workflow

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestInspectPrefersLiveConsoleVersionOverStaleInstallRecord(t *testing.T) {
	env := newTestEnv(t)
	env.shell.files[PkgDir] = []byte{}
	recBytes, _ := json.Marshal(installRecord{
		SchemaVersion: 1,
		Product:       "zteplus",
		Version:       "2.3.6",
	})
	env.shell.files[RemoteRecordPath] = recBytes
	env.deps.Probe = func(_ context.Context, _ string, port int, _ time.Duration) bool {
		return port == WebPort || port == SSHPort || port == ConsolePort
	}
	env.deps.ProbeConsoleVersion = func(_ context.Context, _ string, port int, _ time.Duration) (string, error) {
		if port != ConsolePort {
			t.Fatalf("unexpected probe port %d", port)
		}
		return "2.3.9", nil
	}

	res, err := Inspect(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if res.ZTEPlus.Version != "2.3.9" {
		t.Fatalf("ZTEPlus.Version = %q, want 2.3.9 (live console version)", res.ZTEPlus.Version)
	}

	// An old console may omit the version. A previous OTA target must not
	// override the installation record after a downgrade.
	env.deps.ProbeConsoleVersion = func(context.Context, string, int, time.Duration) (string, error) {
		return "", nil
	}
	env.shell.files[BinDir+"/update-state.json"] = []byte(`{"target_version":"2.3.9","confirmed_at":"2026-12-29T01:00:00Z"}`)
	res, err = Inspect(context.Background(), env.req(), env.deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.ZTEPlus.Version; got != "2.3.6" {
		t.Fatalf("version = %q, want 2.3.6 from installation record", got)
	}
}
