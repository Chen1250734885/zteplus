package workflow

import (
	"context"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

func TestInspectAutoUnregisteredDoesNotFallbackToBE5100(t *testing.T) {
	for _, tc := range []struct {
		name     string
		model    string
		firmware string
	}{
		{"AX5400 Pro E3630", "ZXHN E3630", "V1.0.0.10B5.0000"},
		{"Nebula SR1000", "ZXSLC SR1000", "V1.0.0.6B6.8000"},
		{"China Mobile E2633", "ZXHN E2633", "V1.0.9"},
		{"Carrier E1630", "ZXHN E1630", "V1.0.0.1B1.8000"},
		{"Unregistered BE3600 Pro+", "BE3600 Pro+", "V1.0.0.1B2.8000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := Deps{
				NewWeb: func(Request) WebAPI {
					return &fakeWeb{
						password:   "test-pw",
						deviceInfo: WebDeviceInfo{Model: tc.model, Firmware: tc.firmware},
					}
				},
				OpenSSH: func(context.Context, Request) (Transport, error) {
					return nil, sshclient.ErrHostKeyChanged
				},
				Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
					return port == WebPort || port == SSHPort
				},
			}
			res, err := Inspect(context.Background(), Request{
				Host:        "192.168.5.1",
				WebPassword: "test-pw",
				ProfileID:   "auto",
			}, deps, nil)
			if err != nil {
				t.Fatalf("Inspect(auto): %v", err)
			}
			if res.ProfileID != "" || res.SupportTier != "" {
				t.Fatalf("Inspect(auto) fell back to profile=%q tier=%q, want empty", res.ProfileID, res.SupportTier)
			}
			if !res.Unregistered {
				t.Fatal("expected res.Unregistered=true for unregistered device")
			}
			if res.Model != tc.model || res.Firmware != tc.firmware {
				t.Fatalf("Inspect model/fw = (%q, %q), want (%q, %q)", res.Model, res.Firmware, tc.model, tc.firmware)
			}
			hasUnregWarn := false
			for _, w := range res.Warnings {
				if strings.Contains(w, "低于支持基线") {
					t.Errorf("unregistered model got BE5100 firmware warning: %q", w)
				}
				if strings.Contains(w, "暂未登记适配") {
					hasUnregWarn = true
				}
			}
			if !hasUnregWarn {
				t.Fatalf("expected unregistered warning, got %v", res.Warnings)
			}
		})
	}
}

func TestInspectPinnedForceTryMarksUnregisteredOnlyForUnknownDevice(t *testing.T) {
	t.Run("pinned be5100 on unregistered SR1000 sets Unregistered", func(t *testing.T) {
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					deviceInfo: WebDeviceInfo{Model: "ZXSLC SR1000", Firmware: "V1.0.0.6B6.8000"},
				}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		res, err := Inspect(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			ProfileID:   "be5100",
		}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect(pinned): %v", err)
		}
		if res.ProfileID != "be5100" || !res.Unregistered {
			t.Fatalf("Inspect(pinned unregistered) = (profile=%q, unregistered=%v), want (be5100, true)", res.ProfileID, res.Unregistered)
		}
	})

	t.Run("pinned be5100 on real SR7100 stays normal", func(t *testing.T) {
		deps := Deps{
			NewWeb: func(Request) WebAPI {
				return &fakeWeb{
					password:   "test-pw",
					deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"},
				}
			},
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		}
		res, err := Inspect(context.Background(), Request{
			Host:        "192.168.5.1",
			WebPassword: "test-pw",
			ProfileID:   "be5100",
		}, deps, nil)
		if err != nil {
			t.Fatalf("Inspect(pinned): %v", err)
		}
		if res.ProfileID != "be5100" || res.Unregistered {
			t.Fatalf("Inspect(pinned real SR7100) = (profile=%q, unregistered=%v), want (be5100, false)", res.ProfileID, res.Unregistered)
		}
	})
}

func TestBackupStockAutoRejectsExplicitUnregisteredBoardCode(t *testing.T) {
	be, ok := ztecfg.ProfileByID("be5100")
	if !ok {
		t.Fatal("be5100 profile missing")
	}
	// Even if an unregistered model like ZXSLC SR7115 uses a key present in
	// be5100's legacy fallback key pool, auto BackupStock must not mislabel it.
	blob, err := ztecfg.Encode([]byte(`<DB><Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7115"/></Row></Tbl></DB>`),
		ztecfg.KeyPair{Key: "SR7115Key80718010", IV: "SR7115Iv80718010"}, be.DefaultChunkSize())
	if err != nil {
		t.Fatal(err)
	}
	deps := Deps{
		NewWeb: func(Request) WebAPI {
			return &fakeWeb{
				password:   "test-pw",
				configBlob: blob,
				deviceInfo: WebDeviceInfo{Model: "ZXSLC SR7115", Firmware: "V1.0.0.4B8.8000"},
			}
		},
		Probe: func(context.Context, string, int, time.Duration) bool { return false },
	}
	if _, err := BackupStock(context.Background(), Request{
		Host:        "192.168.5.1",
		WebPassword: "test-pw",
		WorkDir:     t.TempDir(),
		ProfileID:   "auto",
	}, deps, nil); err == nil || !strings.Contains(err.Error(), "未登记机型") {
		t.Fatalf("BackupStock(auto SR7115) err = %v, want unregistered rejection", err)
	}
}
