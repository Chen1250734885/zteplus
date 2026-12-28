package workflow

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/ztecfg"
)

type lanInspectWeb struct {
	info WebDeviceInfo
}

func (w *lanInspectWeb) Login(context.Context, string) error               { return nil }
func (w *lanInspectWeb) DeviceInfo(context.Context) (WebDeviceInfo, error) { return w.info, nil }
func (w *lanInspectWeb) DownloadConfig(context.Context) ([]byte, error)    { return nil, nil }
func (w *lanInspectWeb) UploadConfig(context.Context, []byte) error        { return nil }
func (w *lanInspectWeb) WaitForReboot(context.Context, int, func(string)) error {
	return nil
}
func (w *lanInspectWeb) CloseIdleConnections() {}

func TestInspectDetectsRouterModeWANIPMismatch(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }
	cases := []struct {
		name         string
		host         string
		lanIP        string
		dhcpOn       *bool
		sshOpen      bool
		wantMismatch bool
	}{
		{
			name:         "router mode accessed via upstream WAN IP flags mismatch",
			host:         "192.168.1.88",
			lanIP:        "192.168.5.1",
			dhcpOn:       boolPtr(true),
			sshOpen:      false,
			wantMismatch: true,
		},
		{
			name:         "router mode accessed via own LAN IP is clean",
			host:         "192.168.5.1",
			lanIP:        "192.168.5.1",
			dhcpOn:       boolPtr(true),
			sshOpen:      false,
			wantMismatch: false,
		},
		{
			name:         "AP bridge mode (DHCP disabled) never false-positives",
			host:         "192.168.1.88",
			lanIP:        "192.168.5.1",
			dhcpOn:       boolPtr(false),
			sshOpen:      false,
			wantMismatch: false,
		},
		{
			name:         "explicit port forward never false-positives",
			host:         "172.20.10.4:8080",
			lanIP:        "192.168.5.1",
			dhcpOn:       boolPtr(true),
			sshOpen:      false,
			wantMismatch: false,
		},
		{
			name:         "SSH already open on host never false-positives",
			host:         "192.168.1.88",
			lanIP:        "192.168.5.1",
			dhcpOn:       boolPtr(true),
			sshOpen:      true,
			wantMismatch: false,
		},
		{
			name:         "public IPAddr from malformed device ignored",
			host:         "192.168.1.88",
			lanIP:        "8.8.8.8",
			dhcpOn:       boolPtr(true),
			sshOpen:      false,
			wantMismatch: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deps := Deps{
				NewWeb: func(Request) WebAPI {
					return &lanInspectWeb{info: WebDeviceInfo{
						Model:             "ZXSLC SR7410",
						Firmware:          "V1.0.0.8B4.8000",
						LANIP:             tc.lanIP,
						DHCPServerEnabled: tc.dhcpOn,
					}}
				},
				Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
					if port == WebPort {
						return true
					}
					if port == SSHPort {
						return tc.sshOpen
					}
					return false
				},
			}
			res, err := Inspect(context.Background(), Request{
				Host:        tc.host,
				WebPassword: "pw",
			}, deps, nil)
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if res.LANIPMismatch != tc.wantMismatch {
				t.Fatalf("LANIPMismatch = %v, want %v (lan=%q warnings=%v)", res.LANIPMismatch, tc.wantMismatch, res.LANIP, res.Warnings)
			}
			if tc.wantMismatch {
				found := false
				for _, w := range res.Warnings {
					if strings.Contains(w, "与路由器本机 LAN 地址") && strings.Contains(w, tc.lanIP) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected LAN mismatch warning, got %v", res.Warnings)
				}
			}
		})
	}
}

func TestPopulateInspectFromConfigBinDetectsWANIPMismatchFallback(t *testing.T) {
	xmlDoc := []byte(`<DB>` +
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR7410"/></Row></Tbl>` +
		`<Tbl name="IPv4Address" RowCount="2">` +
		`<Row No="0"><DM name="ViewName" val="DEV.IP.IF1.V4ADDR1"/><DM name="Alias" val="LAN_IPADDR"/><DM name="IPAddress" val="192.168.5.1"/></Row>` +
		`<Row No="1"><DM name="ViewName" val="DEV.IP.IF2.V4ADDR1"/><DM name="Alias" val="IP_IF2"/><DM name="IPAddress" val="192.168.1.88"/></Row>` +
		`</Tbl>` +
		`<Tbl name="DHCP4sPool" RowCount="1"><Row No="0"><DM name="Enable" val="1"/></Row></Tbl>` +
		`</DB>`)
	prof, ok := ztecfg.ProfileByID("sr7410")
	if !ok {
		t.Fatal("missing sr7410 profile")
	}
	blob, err := ztecfg.Encode(xmlDoc, prof.Keys[0], prof.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.bin")
	if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}

	res := &InspectResult{
		Host:  "192.168.1.88",
		WebOK: true,
	}
	if !PopulateInspectFromConfigBin(res, cfgPath, "auto") {
		t.Fatal("PopulateInspectFromConfigBin returned false")
	}
	if res.LANIP != "192.168.5.1" {
		t.Fatalf("LANIP = %q, want 192.168.5.1", res.LANIP)
	}
	if !res.LANIPMismatch {
		t.Fatalf("LANIPMismatch = false, want true (dhcp=%v)", res.DHCPServerEnabled)
	}
}
