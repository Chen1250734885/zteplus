package localui

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
)

func TestIsPrivateRouterIPv4(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"192.168.5.1", true},
		{"192.168.1.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"172.31.255.1", true},
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"198.18.0.1", false}, // RFC 2544 Fake-IP TUN
		{"198.19.0.1", false},
		{"100.64.0.1", false}, // Tailscale / CGNAT
		{"8.8.8.8", false},
		{"172.32.0.1", false},
		{"0.0.0.0", false},
	}
	for _, tc := range cases {
		got := isPrivateRouterIPv4(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("isPrivateRouterIPv4(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestParseLinuxProcNetRoute(t *testing.T) {
	sample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
utun0	00000000	010012C6	0003	0	0	10	00000000	0	0	0
eth0	00000000	0101A8C0	0003	0	0	200	00000000	0	0	0
wlan0	00000000	0105A8C0	0003	0	0	100	00000000	0	0	0
wlan0	0005A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`
	if got := parseLinuxProcNetRoute(sample); got != "192.168.5.1" {
		t.Fatalf("parseLinuxProcNetRoute = %q, want 192.168.5.1", got)
	}
}

func TestParseDarwinRouteAndNetstat(t *testing.T) {
	normal := `   route to: default
destination: default
       mask: default
    gateway: 192.168.31.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	if got := parseDarwinRouteOutput(normal); got != "192.168.31.1" {
		t.Fatalf("parseDarwinRouteOutput(normal) = %q, want 192.168.31.1", got)
	}

	vpnTaken := `   route to: default
destination: default
    gateway: 198.18.0.1
  interface: utun4
`
	if got := parseDarwinRouteOutput(vpnTaken); got != "" {
		t.Fatalf("parseDarwinRouteOutput(vpnTaken) = %q, want empty", got)
	}

	netstat := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            198.18.0.1         UGScg               utun4
default            192.168.5.1        UGScIg                en0
127                127.0.0.1          UCS                   lo0
`
	if got := parseDarwinNetstatOutput(netstat); got != "192.168.5.1" {
		t.Fatalf("parseDarwinNetstatOutput = %q, want 192.168.5.1", got)
	}
}

func TestProbeGatewayCandidatesSkipsSoftRouterAndFallsBackToDefault(t *testing.T) {
	t.Run("skips soft router when 192.168.5.1 answers ZTE fingerprint", func(t *testing.T) {
		base := GatewayInfo{
			Detected:   "192.168.1.1",
			Source:     "default_route",
			Candidates: []string{"192.168.1.1", "192.168.5.1"},
		}
		got := probeGatewayCandidates(context.Background(), base, nil, func(_ context.Context, host string, _ time.Duration) bool {
			return host == "192.168.5.1"
		})
		if !got.Probed {
			t.Fatal("expected Probed=true")
		}
		if got.Recommended != "192.168.5.1" {
			t.Fatalf("Recommended = %q, want 192.168.5.1", got.Recommended)
		}
		if got.GatewayIsZTE == nil || *got.GatewayIsZTE {
			t.Fatalf("GatewayIsZTE = %v, want false", got.GatewayIsZTE)
		}
		if len(got.ZTERouters) != 1 || got.ZTERouters[0] != "192.168.5.1" {
			t.Fatalf("ZTERouters = %v, want [192.168.5.1]", got.ZTERouters)
		}
	})

	t.Run("falls back to 192.168.5.1 when no candidate is ZTE", func(t *testing.T) {
		base := GatewayInfo{
			Detected:   "192.168.1.1",
			Source:     "default_route",
			Candidates: []string{"192.168.1.1", "192.168.5.1"},
		}
		got := probeGatewayCandidates(context.Background(), base, nil, func(_ context.Context, _ string, _ time.Duration) bool {
			return false
		})
		if got.Recommended != "192.168.5.1" {
			t.Fatalf("Recommended = %q, want 192.168.5.1 (must never recommend non-ZTE soft router)", got.Recommended)
		}
		if got.GatewayIsZTE == nil || *got.GatewayIsZTE {
			t.Fatalf("GatewayIsZTE = %v, want false", got.GatewayIsZTE)
		}
		if len(got.ZTERouters) != 0 {
			t.Fatalf("ZTERouters = %v, want empty", got.ZTERouters)
		}
	})

	t.Run("keeps custom-subnet ZTE main router when detected gateway matches", func(t *testing.T) {
		base := GatewayInfo{
			Detected:   "192.168.31.1",
			Source:     "default_route",
			Candidates: []string{"192.168.31.1", "192.168.5.1"},
		}
		got := probeGatewayCandidates(context.Background(), base, nil, func(_ context.Context, host string, _ time.Duration) bool {
			return host == "192.168.31.1"
		})
		if got.Recommended != "192.168.31.1" {
			t.Fatalf("Recommended = %q, want 192.168.31.1", got.Recommended)
		}
		if got.GatewayIsZTE == nil || !*got.GatewayIsZTE {
			t.Fatalf("GatewayIsZTE = %v, want true", got.GatewayIsZTE)
		}
	})
}

func TestScanLANForZTERoutersFindsAPModeIP(t *testing.T) {
	base := GatewayInfo{
		Detected:   "192.168.1.1",
		Source:     "default_route",
		Candidates: []string{"192.168.1.1", "192.168.5.1"},
	}
	subnets := []lanScanSubnet{
		{Prefix: [3]byte{192, 168, 1}, SkipHosts: map[byte]bool{50: true}},
	}
	tcpProbe := func(_ context.Context, host string, port int, _ time.Duration) bool {
		return port == 80 && (host == "192.168.1.1" || host == "192.168.1.123" || host == "192.168.1.50")
	}
	zteProbe := func(_ context.Context, host string, _ time.Duration) bool {
		if host == "192.168.1.50" {
			t.Errorf("scan must skip local host IP 192.168.1.50")
		}
		return host == "192.168.1.123"
	}

	got := scanLANForZTERouters(context.Background(), base, nil, subnets, tcpProbe, zteProbe)
	if !got.Probed || !got.Scanned {
		t.Fatalf("expected Probed=true & Scanned=true, got %+v", got)
	}
	if len(got.ScannedSubnets) != 1 || got.ScannedSubnets[0] != "192.168.1.0/24" {
		t.Fatalf("ScannedSubnets = %v, want [192.168.1.0/24]", got.ScannedSubnets)
	}
	if len(got.ZTERouters) != 1 || got.ZTERouters[0] != "192.168.1.123" {
		t.Fatalf("ZTERouters = %v, want [192.168.1.123]", got.ZTERouters)
	}
	if got.Recommended != "192.168.1.123" {
		t.Fatalf("Recommended = %q, want 192.168.1.123", got.Recommended)
	}
	if got.GatewayIsZTE == nil || *got.GatewayIsZTE {
		t.Fatalf("GatewayIsZTE = %v, want false", got.GatewayIsZTE)
	}
}

type wanMismatchFakeWeb struct {
	fakeConnectWeb
	lanIP  string
	dhcpOn bool
}

func (w *wanMismatchFakeWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	v := w.dhcpOn
	return workflow.WebDeviceInfo{
		Model:             "ZXSLC SR7410",
		Firmware:          "V1.0.0.8B4.8000",
		LANIP:             w.lanIP,
		DHCPServerEnabled: &v,
	}, nil
}

func TestGatewayEndpointsAndConnectLANMismatchEnrichment(t *testing.T) {
	srv := newServer("tok-gw")
	srv.baseWorkDir = t.TempDir()
	srv.profileDir = t.TempDir()
	srv.gatewayProbe = func() GatewayInfo {
		return GatewayInfo{
			Detected:   "192.168.1.1",
			Source:     "default_route",
			Candidates: []string{"192.168.1.1", "192.168.5.1"},
		}
	}
	srv.zteHostProbe = func(_ context.Context, host string, _ time.Duration) bool {
		return host == "192.168.5.1" || host == "192.168.1.123"
	}
	srv.lanTCPProbe = func(_ context.Context, host string, _ int, _ time.Duration) bool {
		return host == "192.168.1.123" || host == "192.168.1.1"
	}
	srv.lanScanSubnets = func(string) []lanScanSubnet {
		return []lanScanSubnet{{Prefix: [3]byte{192, 168, 1}, SkipHosts: map[byte]bool{2: true}}}
	}
	srv.deps = workflow.Deps{
		NewWeb: func(workflow.Request) workflow.WebAPI {
			return &wanMismatchFakeWeb{
				fakeConnectWeb: fakeConnectWeb{wantPassword: "pw"},
				lanIP:          "192.168.5.1",
				dhcpOn:         true,
			}
		},
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == workflow.WebPort
		},
	}

	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	// 1) Unauthorized access rejected.
	if rec := do(t, h, http.MethodGet, "/api/gateway/probe", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /api/gateway/probe = %d, want 401", rec.Code)
	}
	if rec := do(t, h, http.MethodPost, "/api/gateway/scan", nil, hdrs); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/gateway/scan = %d, want 405", rec.Code)
	}

	// 2) GET /api/gateway/probe identifies 192.168.5.1 and skips soft router 192.168.1.1.
	rec := do(t, h, http.MethodGet, "/api/gateway/probe", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/gateway/probe = %d: %s", rec.Code, rec.Body.String())
	}
	var probeEnv struct {
		OK   bool        `json:"ok"`
		Data GatewayInfo `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &probeEnv); err != nil || !probeEnv.OK {
		t.Fatalf("decode probe: err=%v body=%s", err, rec.Body.String())
	}
	if !probeEnv.Data.Probed || probeEnv.Data.Recommended != "192.168.5.1" {
		t.Fatalf("unexpected probe data: %+v", probeEnv.Data)
	}

	// 3) GET /api/gateway/scan discovers AP-mode 192.168.1.123 in scanned subnet.
	rec = do(t, h, http.MethodGet, "/api/gateway/scan", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/gateway/scan = %d: %s", rec.Code, rec.Body.String())
	}
	var scanEnv struct {
		OK   bool        `json:"ok"`
		Data GatewayInfo `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &scanEnv); err != nil || !scanEnv.OK {
		t.Fatalf("decode scan: err=%v body=%s", err, rec.Body.String())
	}
	if !scanEnv.Data.Scanned || len(scanEnv.Data.ZTERouters) != 1 || scanEnv.Data.ZTERouters[0] != "192.168.1.123" {
		t.Fatalf("unexpected scan data: %+v", scanEnv.Data)
	}

	// 4) POST /api/connect via WAN IP detects lan_ip_mismatch and probes lan_ip_reachable=true.
	connectPayload := `{"host":"192.168.1.88","web_password":"pw","auto_backup":false}`
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(connectPayload), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
	}
	var connEnv struct {
		OK   bool                   `json:"ok"`
		Data workflow.InspectResult `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &connEnv); err != nil || !connEnv.OK {
		t.Fatalf("decode connect: err=%v body=%s", err, rec.Body.String())
	}
	if !connEnv.Data.LANIPMismatch || !connEnv.Data.LANIPReachable || connEnv.Data.LANIP != "192.168.5.1" {
		t.Fatalf("connect LAN mismatch = %+v", connEnv.Data)
	}

	// 5) Diagnostics report surfaces lan_ip_mismatch flag without leaking raw IPs.
	rec = do(t, h, http.MethodGet, "/api/diagnostics", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "lan_ip_mismatch") {
		t.Fatalf("diagnostics missing lan_ip_mismatch flag: %s", body)
	}
	if strings.Contains(body, "192.168.1.88") || strings.Contains(body, "192.168.5.1") {
		t.Fatalf("diagnostics leaked raw IP: %s", body)
	}
}

type loginTrackingWeb struct {
	fakeConnectWeb
	host   string
	onAuth func(host, pw string)
}

func (w *loginTrackingWeb) Login(ctx context.Context, pw string) error {
	if w.onAuth != nil {
		w.onAuth(w.host, pw)
	}
	return w.fakeConnectWeb.Login(ctx, pw)
}

func TestConnectRejectsSavedPasswordForDifferentHost(t *testing.T) {
	srv := newServer("tok-cred-isolation")
	srv.baseWorkDir = t.TempDir()
	srv.profileDir = t.TempDir()

	var newWebCalls int
	var loginCalls []string
	wantByHost := map[string]string{
		"192.168.1.88": "secret-router-a",
		"192.168.5.1":  "secret-router-b",
		"router.local": "secret-router-c",
	}
	srv.deps = workflow.Deps{
		NewWeb: func(req workflow.Request) workflow.WebAPI {
			newWebCalls++
			return &loginTrackingWeb{
				fakeConnectWeb: fakeConnectWeb{wantPassword: wantByHost[strings.ToLower(req.Host)]},
				host:           req.Host,
				onAuth: func(host, pw string) {
					loginCalls = append(loginCalls, host+":"+pw)
				},
			}
		},
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == workflow.WebPort
		},
	}

	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	// 1) Initial connect to 192.168.1.88 saves its password tied to 192.168.1.88.
	rec := do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.1.88","web_password":"secret-router-a","remember_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial connect 192.168.1.88 = %d: %s", rec.Code, rec.Body.String())
	}
	if newWebCalls != 1 || len(loginCalls) != 1 || loginCalls[0] != "192.168.1.88:secret-router-a" {
		t.Fatalf("unexpected initial auth calls: newWeb=%d logins=%v", newWebCalls, loginCalls)
	}

	// 2) Reusing saved password against a different host MUST be rejected before dialing.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","use_saved_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cross-host use_saved_password = %d, want 401: %s", rec.Code, rec.Body.String())
	}
	var errResp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error response: %v (body=%s)", err, rec.Body.String())
	}
	if errResp.OK || errResp.Error != "路由器地址已变更，请重新输入该路由器的原厂管理员密码" {
		t.Fatalf("unexpected cross-host error payload: %+v", errResp)
	}
	if newWebCalls != 1 || len(loginCalls) != 1 {
		t.Fatalf("cross-host request must NOT call NewWeb or Login: newWeb=%d logins=%v", newWebCalls, loginCalls)
	}

	// 3) Same host still reuses saved password normally.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.1.88","use_saved_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-host use_saved_password = %d: %s", rec.Code, rec.Body.String())
	}
	if newWebCalls != 2 || len(loginCalls) != 2 || loginCalls[1] != "192.168.1.88:secret-router-a" {
		t.Fatalf("unexpected same-host auth calls: newWeb=%d logins=%v", newWebCalls, loginCalls)
	}

	// 4) Explicit password for 192.168.5.1 connects normally.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","web_password":"secret-router-b","remember_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("explicit connect 192.168.5.1 = %d: %s", rec.Code, rec.Body.String())
	}
	if newWebCalls != 3 || len(loginCalls) != 3 || loginCalls[2] != "192.168.5.1:secret-router-b" {
		t.Fatalf("unexpected explicit auth calls: newWeb=%d logins=%v", newWebCalls, loginCalls)
	}

	// 5) Case-insensitive host match and empty saved host both permit reuse.
	srv.setConfig(serverConfig{Host: "ROUTER.LOCAL", WebPassword: "secret-router-c"})
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"router.local","use_saved_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("case-insensitive host reuse = %d: %s", rec.Code, rec.Body.String())
	}
	srv.setConfig(serverConfig{Host: "", WebPassword: "secret-router-b"})
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","use_saved_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty saved host reuse = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestConfigHostChangeClearsSavedPassword(t *testing.T) {
	srv := newServer("tok-config-cred-isolation")
	srv.baseWorkDir = t.TempDir()
	srv.profileDir = t.TempDir()

	var newWebCalls int
	var loginCalls []string
	wantByHost := map[string]string{
		"192.168.1.88": "secret-router-a",
		"192.168.5.1":  "secret-router-b",
	}
	srv.deps = workflow.Deps{
		NewWeb: func(req workflow.Request) workflow.WebAPI {
			newWebCalls++
			return &loginTrackingWeb{
				fakeConnectWeb: fakeConnectWeb{wantPassword: wantByHost[strings.ToLower(req.Host)]},
				host:           req.Host,
				onAuth: func(host, pw string) {
					loginCalls = append(loginCalls, host+":"+pw)
				},
			}
		},
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == workflow.WebPort
		},
	}

	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	// 1) Initial connect saves Router A's password in memory and on disk.
	rec := do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.1.88","web_password":"secret-router-a","remember_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial connect = %d: %s", rec.Code, rec.Body.String())
	}
	diskProf, diskPW := loadSavedProfile(srv.profileDir)
	if diskProf.ProtectedPassword == "" || diskPW != "secret-router-a" {
		t.Fatalf("expected saved password on disk before host change, got protected=%v pw_len=%d", diskProf.ProtectedPassword != "", len(diskPW))
	}

	// 2) Same-host /api/config preserves saved password.
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"192.168.1.88"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("same-host /api/config = %d: %s", rec.Code, rec.Body.String())
	}
	if srv.config().WebPassword != "secret-router-a" || !srv.profileSnapshot().HasSavedPassword {
		t.Fatalf("same-host /api/config unexpectedly cleared saved password")
	}

	// 3) Changing host via /api/config without web_password clears password in memory and on disk.
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"192.168.5.1"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("host-change /api/config = %d: %s", rec.Code, rec.Body.String())
	}
	var cfgResp struct {
		OK      bool        `json:"ok"`
		Profile profileView `json:"profile"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("decode /api/config response: %v (body=%s)", err, rec.Body.String())
	}
	if !cfgResp.OK || cfgResp.Profile.HasSavedPassword {
		t.Fatalf("expected has_saved_password=false after host change, got %+v", cfgResp.Profile)
	}
	if srv.config().WebPassword != "" {
		t.Fatalf("in-memory WebPassword was not cleared on host change")
	}
	srv.mu.Lock()
	memProtected := srv.profile.ProtectedPassword
	srv.mu.Unlock()
	if memProtected != "" {
		t.Fatalf("in-memory ProtectedPassword was not cleared on host change")
	}
	diskProf, diskPW = loadSavedProfile(srv.profileDir)
	if diskProf.Host != "192.168.5.1" || diskProf.ProtectedPassword != "" || diskPW != "" {
		t.Fatalf("on-disk profile kept password after host change: host=%q protected=%v pw_len=%d", diskProf.Host, diskProf.ProtectedPassword != "", len(diskPW))
	}

	// 4) Subsequent /api/connect with use_saved_password MUST NOT dial 192.168.5.1.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.5.1","use_saved_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("connect after host-change config = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if newWebCalls != 1 || len(loginCalls) != 1 {
		t.Fatalf("connect after host-change config must NOT call NewWeb/Login: newWeb=%d logins=%v", newWebCalls, loginCalls)
	}

	// 5) Explicit empty web_password on host change also clears saved password.
	rec = do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.1.88","web_password":"secret-router-a","remember_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK || !srv.profileSnapshot().HasSavedPassword {
		t.Fatalf("re-seed connect for step 5 = %d (saved=%v): %s", rec.Code, srv.profileSnapshot().HasSavedPassword, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"192.168.5.1","web_password":""}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("explicit-empty host-change /api/config = %d: %s", rec.Code, rec.Body.String())
	}
	if srv.config().WebPassword != "" || srv.profileSnapshot().HasSavedPassword {
		t.Fatalf("explicit empty web_password on host change must clear saved password")
	}
	diskProf, diskPW = loadSavedProfile(srv.profileDir)
	if diskProf.ProtectedPassword != "" || diskPW != "" {
		t.Fatalf("explicit empty web_password left password on disk: protected=%v pw_len=%d", diskProf.ProtectedPassword != "", len(diskPW))
	}

	// 6) Host change WITH explicit new password saves the new password for the new host.
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"192.168.5.1","web_password":"secret-router-b"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("host-change with new password = %d: %s", rec.Code, rec.Body.String())
	}
	diskProf, diskPW = loadSavedProfile(srv.profileDir)
	if srv.config().WebPassword != "secret-router-b" || diskProf.Host != "192.168.5.1" || diskPW != "secret-router-b" {
		t.Fatalf("expected new password saved alongside host change: mem_set=%v host=%q disk_set=%v", srv.config().WebPassword == "secret-router-b", diskProf.Host, diskPW == "secret-router-b")
	}
}

func TestConfigSaveProfileFailureRollsBackAndErrors(t *testing.T) {
	srv := newServer("tok-config-save-fail")
	srv.baseWorkDir = t.TempDir()
	srv.profileDir = t.TempDir()
	srv.deps = workflow.Deps{
		NewWeb: func(req workflow.Request) workflow.WebAPI {
			return &fakeConnectWeb{wantPassword: "secret-router-a"}
		},
		Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
			return port == workflow.WebPort
		},
	}

	h := srv.routes()
	hdrs := map[string]string{"X-ZTEPlus-Token": srv.token}

	rec := do(t, h, http.MethodPost, "/api/connect", strings.NewReader(`{"host":"192.168.1.88","web_password":"secret-router-a","remember_password":true,"auto_backup":false}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial connect = %d: %s", rec.Code, rec.Body.String())
	}

	// Point profileDir at a regular file so saveProfileToDisk fails even under root.
	blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("block"), 0o600); err != nil {
		t.Fatalf("write blocking file: %v", err)
	}
	origDir := srv.profileDir
	srv.mu.Lock()
	srv.profileDir = blockingFile
	srv.mu.Unlock()

	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"192.168.5.1"}`), hdrs)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when saveProfileToDisk fails, got %d: %s", rec.Code, rec.Body.String())
	}
	var errResp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error response: %v (body=%s)", err, rec.Body.String())
	}
	if errResp.OK || !strings.Contains(errResp.Error, "保存本机配置失败") {
		t.Fatalf("unexpected error payload: %+v", errResp)
	}
	// In-memory state must remain untouched when disk persistence fails.
	if cfg := srv.config(); cfg.Host != "192.168.1.88" || cfg.WebPassword != "secret-router-a" {
		t.Fatalf("in-memory config mutated on save failure: host=%q pw_set=%v", cfg.Host, cfg.WebPassword != "")
	}
	srv.mu.Lock()
	memProtected := srv.profile.ProtectedPassword
	memHost := srv.profile.Host
	srv.mu.Unlock()
	if memHost != "192.168.1.88" || memProtected == "" || !srv.profileSnapshot().HasSavedPassword {
		t.Fatalf("in-memory profile mutated on save failure: host=%q protected=%v", memHost, memProtected != "")
	}
	if diskProf, diskPW := loadSavedProfile(origDir); diskProf.Host != "192.168.1.88" || diskPW != "secret-router-a" {
		t.Fatalf("original disk profile unexpectedly altered: host=%q pw_len=%d", diskProf.Host, len(diskPW))
	}

	// Empty profileDir (in-memory only setup) must continue returning 200 OK.
	srv.mu.Lock()
	srv.profileDir = ""
	srv.mu.Unlock()
	rec = do(t, h, http.MethodPost, "/api/config", strings.NewReader(`{"host":"192.168.5.1"}`), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("no-dir /api/config = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if cfg := srv.config(); cfg.Host != "192.168.5.1" || cfg.WebPassword != "" {
		t.Fatalf("no-dir host change did not update in-memory state: host=%q pw_set=%v", cfg.Host, cfg.WebPassword != "")
	}
}

func TestGatewayAutoProbeScanAndLANMismatchUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping localui gateway UI behavior test")
	}

	script := `
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const js = fs.readFileSync("ui/app.js", "utf8");

function makeEl(id, tag = "div") {
  const handlers = {};
  return {
    id, tagName: tag.toUpperCase(), value: "", textContent: "", href: "", title: "",
    placeholder: "", required: false, checked: false, disabled: false, hidden: false,
    className: "", children: [], style: {}, dataset: {}, focusCount: 0,
    classList: {
      add(...cs) { for (const c of cs) if (!this._s.has(c)) this._s.add(c); },
      remove(...cs) { for (const c of cs) this._s.delete(c); },
      toggle(c, on) { if (on === undefined) on = !this._s.has(c); on ? this._s.add(c) : this._s.delete(c); },
      contains(c) { return this._s.has(c); },
      _s: new Set(),
    },
    addEventListener(type, fn) { (handlers[type] = handlers[type] || []).push(fn); },
    appendChild(child) { this.children.push(child); return child; },
    setAttribute(k, v) { this[k] = v; },
    removeAttribute(k) { delete this[k]; },
    getAttribute(k) { return this[k] || ""; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    closest() { return null; },
    focus() { this.focusCount++; },
    fire(type) {
      const ev = { target: this, preventDefault() {}, stopPropagation() {} };
      for (const fn of handlers[type] || []) fn(ev);
    },
  };
}

const byId = new Map();
function el(id, tag) {
  if (!byId.has(id)) byId.set(id, makeEl(id, tag));
  return byId.get(id);
}
for (const [id, tag] of [
  ["workbench", "main"], ["connect-gate", "section"], ["conn-pill", "span"],
  ["conn-host", "span"], ["btn-switch-conn", "button"], ["gate-auto", "div"],
  ["connect-form", "form"], ["gateHost", "input"], ["gatePassword", "input"],
  ["gateWorkDir", "input"], ["gateSshKey", "input"], ["sshKey", "input"],
  ["rememberPassword", "input"], ["autoBackup", "input"], ["btn-forget-saved", "button"],
  ["btn-scan-lan", "button"], ["gateway-chips", "div"], ["gateway-hint", "p"],
  ["gate-error", "div"], ["gate-error-actions", "div"], ["gate-hints", "div"],
  ["lan-mismatch-banner", "div"], ["lan-mismatch-detail", "p"], ["btn-switch-lan-ip", "button"],
  ["net-hints-banner", "div"], ["net-hints-list", "ul"], ["status", "div"],
  ["rescue-gate", "div"], ["rescue-workbench", "div"], ["rescue-items", "div"],
  ["plugin-rescue-result", "p"], ["card-plugin-rescue", "details"],
  ["guide", "section"], ["guide-pill", "span"], ["guide-title", "strong"], ["guide-text", "p"],
  ["preset-full", "div"], ["btn-quick-full", "button"], ["btn-quick-ssh", "button"],
  ["btn-install", "button"], ["log", "pre"], ["run-badge", "span"], ["bar", "div"], ["pct", "span"],
]) el(id, tag);

const document = {
  body: makeEl("body", "body"),
  getElementById(id) { return el(id); },
  createElement(tag) { return makeEl("", tag); },
  querySelector() { return null; },
  querySelectorAll() { return []; },
  addEventListener() {},
};
const window = { location: { search: "", protocol: "http:", pathname: "/" }, history: { replaceState() {} }, addEventListener() {} };

let probeResp = { ok: true, data: { probed: true, detected: "192.168.1.1", gateway_is_zte: false, zte_routers: [], recommended: "192.168.5.1", candidates: ["192.168.5.1", "192.168.1.1"] } };
let scanResp = { ok: true, data: { probed: true, scanned: true, scanned_subnets: ["192.168.1.0/24"], detected: "192.168.1.1", gateway_is_zte: false, zte_routers: ["192.168.1.123"], recommended: "192.168.1.123", candidates: ["192.168.1.123", "192.168.5.1", "192.168.1.1"] } };
let probeHook = null;
let scanHook = null;
let connectHook = null;
const connectBodies = [];

async function fetch(path, opts) {
  if (path === "/api/gateway/probe") {
    const data = probeHook ? await probeHook() : probeResp;
    return { ok: true, json: async () => data };
  }
  if (path === "/api/gateway/scan") {
    const data = scanHook ? await scanHook() : scanResp;
    return { ok: true, json: async () => data };
  }
  if (path === "/api/connect") {
    connectBodies.push(JSON.parse(opts.body));
    const data = connectHook ? await connectHook() : { ok: true, data: { web_ok: true, host: "192.168.5.1", ssh: { open: false, authenticated: false } } };
    return { ok: true, json: async () => data };
  }
  return { ok: true, json: async () => ({ ok: true, data: {} }) };
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

const instrumented = js.replace(
  '  document.addEventListener("DOMContentLoaded", init);',
  '  globalThis.__ui = { state, showGate, renderGatewayChips, probeGatewayQuiet, scanLANRouters, renderStatus, switchToLANIP, connectRouter };\n  document.addEventListener("DOMContentLoaded", init);'
);
const ctx = {
  document, window, location: window.location, EventSource: class { close() {} }, fetch,
  setTimeout(fn) { return { fn }; }, clearTimeout() {},
};
ctx.globalThis = ctx;
vm.runInNewContext(instrumented, ctx, { timeout: 1000 });
const ui = ctx.__ui;

(async () => {
  // 1) Fresh launch with unverified soft-router gateway falls back to 192.168.5.1, never fills 192.168.1.1.
  ui.state.profile = { host: "192.168.5.1", has_saved_profile: false, has_saved_password: false };
  ui.state.gateway = { detected: "192.168.1.1", candidates: ["192.168.1.1", "192.168.5.1"] };
  ui.showGate("");
  assert.equal(el("gateHost").value, "192.168.5.1", "must not blindly fill unverified soft-router gateway");
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  assert.equal(el("gateHost").value, "192.168.5.1");
  assert.equal(el("gateway-hint").hidden, false);
  assert.match(el("gateway-hint").textContent, /192\.168\.1\.1 不是中兴路由器/);
  assert.ok(el("gateway-chips").children.some(c => /非中兴/.test(c.textContent)));

  // 2) Auto probe switches to verified custom-subnet ZTE router when user hasn't edited input,
  //    and never overwrites once user has edited.
  probeResp = { ok: true, data: { probed: true, detected: "192.168.31.1", gateway_is_zte: true, zte_routers: ["192.168.31.1"], recommended: "192.168.31.1", candidates: ["192.168.31.1", "192.168.5.1"] } };
  await ui.probeGatewayQuiet();
  assert.equal(el("gateHost").value, "192.168.31.1");
  assert.ok(el("gateway-chips").children.some(c => c.textContent === "已识别中兴 192.168.31.1"));

  ui.state.gateHostUserEdited = true;
  el("gateHost").value = "192.168.99.1";
  await ui.probeGatewayQuiet();
  assert.equal(el("gateHost").value, "192.168.99.1", "auto probe must never clobber user-edited host");

  // 3) Manual scan does NOT clobber user-edited host, still renders candidate chips;
  //    on a fresh untouched gate it discovers AP-mode ZTE router 192.168.1.123 and fills input.
  await ui.scanLANRouters();
  assert.equal(el("gateHost").value, "192.168.99.1", "manual scan must never clobber user-edited host");
  assert.ok(el("gateway-chips").children.some(c => c.textContent === "已识别中兴 192.168.1.123"));
  assert.equal(el("btn-scan-lan").textContent, "扫描局域网");

  probeResp = { ok: true, data: { probed: true, detected: "192.168.1.1", gateway_is_zte: false, zte_routers: [], recommended: "192.168.5.1", candidates: ["192.168.5.1", "192.168.1.1"] } };
  ui.state.profile = { host: "192.168.5.1", has_saved_profile: false, has_saved_password: false };
  ui.showGate("");
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  await ui.scanLANRouters();
  assert.equal(el("gateHost").value, "192.168.1.123");
  assert.match(el("gateway-hint").textContent, /已发现中兴路由器 192\.168\.1\.123/);
  assert.equal(el("btn-scan-lan").textContent, "扫描局域网");

  // 3b) Delayed automatic discovery resolving AFTER user entered a password must NOT replace #gateHost
  //     and must keep the typed password aimed at the original host; explicitly clicking a different chip clears password.
  const delayedProbe = deferred();
  probeHook = () => delayedProbe.promise;
  el("gatePassword").value = "";
  ui.state.gateway = null;
  ui.state.profile = { host: "192.168.5.1", has_saved_profile: false, has_saved_password: false };
  ui.showGate("");
  assert.equal(el("gateHost").value, "192.168.5.1");
  el("gatePassword").value = "typed-secret-for-5-1";
  delayedProbe.resolve({ ok: true, data: { probed: true, detected: "192.168.31.1", gateway_is_zte: true, zte_routers: ["192.168.31.1"], recommended: "192.168.31.1", candidates: ["192.168.31.1", "192.168.5.1"] } });
  await new Promise(r => setImmediate(r));
  await new Promise(r => setImmediate(r));
  probeHook = null;
  assert.equal(el("gateHost").value, "192.168.5.1", "delayed auto probe must not redirect typed password to another host");
  assert.equal(el("gatePassword").value, "typed-secret-for-5-1", "typed password must stay intact for original host");
  const chip31 = el("gateway-chips").children.find(c => c.textContent === "已识别中兴 192.168.31.1");
  assert.ok(chip31, "delayed auto probe must still render candidate chips");
  chip31.fire("click");
  assert.equal(el("gateHost").value, "192.168.31.1", "explicit chip click must switch #gateHost");
  assert.equal(el("gatePassword").value, "", "explicit chip click to different host must clear #gatePassword");
  assert.equal(el("gatePassword").required, true);

  // 3c) Delayed manual scan resolving AFTER user edited #gateHost must NOT overwrite #gateHost (still renders chips).
  ui.state.gateway = null;
  ui.showGate("");
  el("gateHost").value = "192.168.5.1";
  el("gatePassword").value = "";
  const delayedScanEdit = deferred();
  scanHook = () => delayedScanEdit.promise;
  const scanEditPromise = ui.scanLANRouters();
  el("gateHost").value = "192.168.8.1";
  ui.state.gateHostUserEdited = true;
  ui.state.gatewayAutoFillSeq++;
  delayedScanEdit.resolve(scanResp);
  await scanEditPromise;
  scanHook = null;
  assert.equal(el("gateHost").value, "192.168.8.1", "delayed manual scan must not clobber host edited mid-scan");
  assert.ok(el("gateway-chips").children.some(c => c.textContent === "已识别中兴 192.168.1.123"));
  assert.equal(el("btn-scan-lan").textContent, "扫描局域网");

  // 3d) Delayed manual scan resolving AFTER state.connected became true must NOT overwrite #gateHost.
  ui.state.gateway = null;
  ui.showGate("");
  el("gateHost").value = "192.168.5.1";
  el("gatePassword").value = "";
  const delayedScanConnected = deferred();
  scanHook = () => delayedScanConnected.promise;
  const scanConnectedPromise = ui.scanLANRouters();
  ui.state.connected = true;
  delayedScanConnected.resolve(scanResp);
  await scanConnectedPromise;
  scanHook = null;
  assert.equal(el("gateHost").value, "192.168.5.1", "delayed manual scan must not overwrite #gateHost after connected");
  ui.state.connected = false;

  // 3e) Delayed manual scan resolving WHILE connectRouter() is in flight must NOT overwrite #gateHost.
  connectBodies.length = 0;
  ui.state.gateway = null;
  ui.showGate("");
  el("gateHost").value = "192.168.5.1";
  el("gatePassword").value = "pw-in-flight";
  const delayedScanConn = deferred();
  const delayedConnect = deferred();
  scanHook = () => delayedScanConn.promise;
  connectHook = () => delayedConnect.promise;
  const scanConnPromise = ui.scanLANRouters();
  const connectPromise = ui.connectRouter(false);
  assert.equal(ui.state.connecting, true);
  delayedScanConn.resolve(scanResp);
  await scanConnPromise;
  assert.equal(el("gateHost").value, "192.168.5.1", "delayed scan must not overwrite #gateHost while connect is in flight");
  delayedConnect.resolve({ ok: true, data: { web_ok: true, host: "192.168.5.1", ssh: { open: false, authenticated: false } } });
  await connectPromise;
  scanHook = null;
  connectHook = null;
  assert.equal(ui.state.connecting, false);
  assert.equal(connectBodies[0].host, "192.168.5.1");
  assert.equal(connectBodies[0].web_password, "pw-in-flight");

  // 3f) Explicit chip click clears password even when saved profile matches previous host,
  //     and syncs required placeholder for the newly selected host.
  ui.state.profile = { host: "192.168.5.1", has_saved_profile: true, has_saved_password: true };
  ui.showGate("");
  el("gateHost").value = "192.168.5.1";
  el("gatePassword").value = "manual-typed";
  ui.state.gateway = scanResp.data;
  ui.renderGatewayChips();
  const chip123 = el("gateway-chips").children.find(c => c.textContent === "已识别中兴 192.168.1.123");
  assert.ok(chip123);
  chip123.fire("click");
  assert.equal(el("gateHost").value, "192.168.1.123");
  assert.equal(el("gatePassword").value, "");
  assert.equal(el("gatePassword").required, true);

  // 4) Workbench LAN mismatch banner (reachable vs unreachable) + safe switch-to-gate behavior.
  ui.state.profile = { host: "192.168.1.88", has_saved_profile: true, has_saved_password: true };
  ui.renderStatus({
    web_ok: true, host: "192.168.1.88", lan_ip: "192.168.5.1",
    lan_ip_mismatch: true, lan_ip_reachable: true,
    ssh: { open: false, authenticated: false },
  });
  assert.equal(el("lan-mismatch-banner").hidden, false);
  assert.match(el("btn-switch-lan-ip").textContent, /切换到 192\.168\.5\.1 登录/);
  connectBodies.length = 0;
  el("gatePassword").value = "stale-secret";
  el("gatePassword").focusCount = 0;
  await ui.switchToLANIP();
  assert.equal(connectBodies.length, 0, "must never auto-submit /api/connect with another host's saved password");
  assert.equal(el("connect-gate").hidden, false);
  assert.equal(el("workbench").hidden, true);
  assert.equal(el("gateHost").value, "192.168.5.1");
  assert.equal(el("gatePassword").value, "");
  assert.equal(el("gatePassword").required, true);
  assert.ok(el("gatePassword").focusCount >= 1, "must focus gatePassword for fresh password entry");
  assert.equal(el("gateway-hint").textContent, "已检测到本机可直接访问路由器 LAN 地址 192.168.5.1；为防跨设备误用密码，请重新输入原厂密码后点击「连接路由器」。");

  ui.renderStatus({
    web_ok: true, host: "192.168.1.88", lan_ip: "192.168.5.1",
    lan_ip_mismatch: true, lan_ip_reachable: false,
    ssh: { open: false, authenticated: false },
  });
  assert.equal(el("lan-mismatch-banner").hidden, false);
  assert.match(el("btn-switch-lan-ip").textContent, /切换地址为 192\.168\.5\.1/);
  connectBodies.length = 0;
  el("gatePassword").focusCount = 0;
  await ui.switchToLANIP();
  assert.equal(connectBodies.length, 0);
  assert.equal(el("connect-gate").hidden, false);
  assert.equal(el("workbench").hidden, true);
  assert.equal(el("gateHost").value, "192.168.5.1");
  assert.equal(el("gatePassword").required, true);
  assert.ok(el("gatePassword").focusCount >= 1);
  assert.equal(el("gateway-hint").textContent, "已预填路由器 LAN 地址 192.168.5.1。请先将本机切到中兴自身 Wi-Fi，再输入原厂密码点击「连接路由器」。");

  ui.renderStatus({
    web_ok: true, host: "192.168.5.1", lan_ip: "192.168.5.1",
    lan_ip_mismatch: false, lan_ip_reachable: false,
    ssh: { open: false, authenticated: false },
  });
  assert.equal(el("lan-mismatch-banner").hidden, true);
})().catch(err => { console.error(err); process.exitCode = 1; });
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("gateway/LAN mismatch UI check failed: %v\n%s", err, out)
	}
}

func TestGateHostManualEditClearsPasswordUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping localui gateHost manual edit UI test")
	}

	script := `
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const js = fs.readFileSync("ui/app.js", "utf8");

function makeHarness(profileResp, delayProfile) {
  const byId = new Map();
  const docListeners = {};
  const connectBodies = [];
  let resolveProfile = null;
  const profilePromise = delayProfile
    ? new Promise(res => { resolveProfile = res; })
    : Promise.resolve(profileResp);

  function makeEl(id, tag = "div") {
    const handlers = {};
    return {
      id, tagName: tag.toUpperCase(), value: "", textContent: "", href: "", title: "",
      placeholder: "", required: false, checked: false, disabled: false, hidden: false,
      className: "", children: [], style: {}, dataset: {}, focusCount: 0,
      classList: {
        add(...cs) { for (const c of cs) if (!this._s.has(c)) this._s.add(c); },
        remove(...cs) { for (const c of cs) this._s.delete(c); },
        toggle(c, on) { if (on === undefined) on = !this._s.has(c); on ? this._s.add(c) : this._s.delete(c); },
        contains(c) { return this._s.has(c); },
        _s: new Set(),
      },
      addEventListener(type, fn) { (handlers[type] = handlers[type] || []).push(fn); },
      appendChild(child) { this.children.push(child); return child; },
      setAttribute(k, v) { this[k] = v; },
      removeAttribute(k) { delete this[k]; },
      getAttribute(k) { return this[k] || ""; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      closest() { return null; },
      focus() { this.focusCount++; },
      fire(type) {
        const ev = { target: this, preventDefault() {}, stopPropagation() {} };
        for (const fn of handlers[type] || []) fn(ev);
      },
    };
  }

  function el(id, tag) {
    if (!byId.has(id)) byId.set(id, makeEl(id, tag));
    return byId.get(id);
  }
  el("gateHost", "input").value = "192.168.5.1";
  el("gatePassword", "input");
  el("connect-form", "form");

  const document = {
    body: makeEl("body", "body"),
    getElementById(id) { return el(id); },
    createElement(tag) { return makeEl("", tag); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    addEventListener(type, fn) { (docListeners[type] = docListeners[type] || []).push(fn); },
  };
  const window = {
    location: { search: "", protocol: "http:", pathname: "/" },
    history: { replaceState() {} },
    addEventListener() {},
    matchMedia: () => ({ matches: false, addEventListener() {} }),
  };

  async function fetch(path, opts) {
    if (path === "/api/status") {
      return { ok: true, status: 200, json: async () => ({ ok: true, cookie_auth: true, running: false }) };
    }
    if (path === "/api/capabilities") {
      return { ok: true, status: 200, json: async () => ({ ok: true, data: {} }) };
    }
    if (path === "/api/profile") {
      const data = await profilePromise;
      return { ok: true, status: 200, json: async () => data };
    }
    if (path === "/api/gateway/probe") {
      return { ok: true, status: 200, json: async () => ({ ok: true, data: { probed: false } }) };
    }
    if (path === "/api/connect") {
      const body = JSON.parse(opts.body);
      connectBodies.push(body);
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, data: { web_ok: true, host: body.host, ssh: { open: false, authenticated: false } } }),
      };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, data: {} }) };
  }

  const instrumented = js.replace(
    '  document.addEventListener("DOMContentLoaded", init);',
    '  globalThis.__ui = { state, showGate };\n  document.addEventListener("DOMContentLoaded", init);'
  );
  const ctx = {
    document, window, location: window.location, EventSource: class { addEventListener() {} close() {} }, fetch,
    setTimeout() { return {}; }, clearTimeout() {},
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(instrumented, ctx, { timeout: 1000 });
  assert.ok(docListeners.DOMContentLoaded && docListeners.DOMContentLoaded.length > 0);
  docListeners.DOMContentLoaded.forEach(fn => fn());

  return { el, ui: ctx.__ui, connectBodies, resolveProfile };
}

async function flush() {
  for (let i = 0; i < 40; i++) await Promise.resolve();
}

(async () => {
  // Case 1: No saved password; manual input/change host edits clear typed password while whitespace-only edits keep it.
  const h1 = makeHarness({ ok: true, data: { host: "192.168.5.1", has_saved_profile: false, has_saved_password: false } }, false);
  await flush();
  assert.equal(h1.el("gateHost").value, "192.168.5.1");
  assert.equal(h1.ui.state.lastGateHost, "192.168.5.1");

  h1.el("gatePassword").value = "router-a-secret";
  h1.el("gatePassword").fire("input");
  h1.el("gateHost").value = " 192.168.5.1 ";
  h1.el("gateHost").fire("input");
  h1.el("gateHost").fire("change");
  assert.equal(h1.el("gatePassword").value, "router-a-secret", "whitespace-only host edit must not wipe typed password");
  assert.equal(h1.ui.state.lastGateHost, "192.168.5.1");

  h1.el("gateHost").value = "192.168.1.1";
  h1.el("gateHost").fire("input");
  assert.equal(h1.el("gatePassword").value, "", "manual input edit to different host must clear typed password");
  assert.equal(h1.el("gatePassword").required, true);
  assert.equal(h1.ui.state.lastGateHost, "192.168.1.1");

  h1.el("connect-form").fire("submit");
  await flush();
  assert.equal(h1.connectBodies.length, 0, "form submit must not send cleared password to 192.168.1.1");
  assert.match(h1.el("gate-error").textContent, /请输入路由器原厂管理员密码/);

  // change-only event (e.g., autofill/paste committing on blur without input) also clears password.
  h1.el("gatePassword").value = "router-b-secret";
  h1.el("gateHost").value = "192.168.8.1";
  h1.el("gateHost").fire("change");
  assert.equal(h1.el("gatePassword").value, "", "change-only edit to different host must clear typed password");
  assert.equal(h1.el("gatePassword").required, true);
  h1.el("connect-form").fire("submit");
  await flush();
  assert.equal(h1.connectBodies.length, 0, "form submit after change-only edit must not call /api/connect");

  // Typing new host BEFORE entering password works normally.
  h1.el("gatePassword").value = "router-c-secret";
  h1.el("connect-form").fire("submit");
  await flush();
  assert.equal(h1.connectBodies.length, 1);
  assert.equal(h1.connectBodies[0].host, "192.168.8.1");
  assert.equal(h1.connectBodies[0].web_password, "router-c-secret");
  assert.equal(h1.connectBodies[0].use_saved_password, false);

  // Case 2: Saved password exists for 192.168.5.1; editing host clears typed password, sets required=true,
  //         and blocks submit from sending either the typed or saved password to 192.168.1.1.
  const h2 = makeHarness({ ok: true, data: { host: "192.168.5.1", has_saved_profile: true, has_saved_password: true } }, false);
  await flush();
  assert.equal(h2.connectBodies.length, 1);
  assert.equal(h2.connectBodies[0].host, "192.168.5.1");
  assert.equal(h2.connectBodies[0].use_saved_password, true);
  h2.connectBodies.length = 0;
  h2.ui.showGate("");
  assert.equal(h2.el("gateHost").value, "192.168.5.1");
  assert.equal(h2.el("gatePassword").required, false);

  h2.el("gatePassword").value = "typed-for-5-1";
  h2.el("gateHost").value = " 192.168.5.1 ";
  h2.el("gateHost").fire("input");
  assert.equal(h2.el("gatePassword").value, "typed-for-5-1");
  assert.equal(h2.el("gatePassword").required, false);

  h2.el("gateHost").value = "192.168.1.1";
  h2.el("gateHost").fire("input");
  assert.equal(h2.el("gatePassword").value, "");
  assert.equal(h2.el("gatePassword").required, true);
  assert.equal(h2.el("gatePassword").placeholder, "打开 192.168.5.1 登录后台的密码（改过填新密码，非 Wi-Fi 密码）");

  h2.el("connect-form").fire("submit");
  await flush();
  assert.equal(h2.connectBodies.length, 0, "must not send typed or saved password from 192.168.5.1 to 192.168.1.1");

  // Case 3: Editing host while initial /api/profile is still pending (seeded from DOM default 192.168.5.1).
  const h3 = makeHarness({ ok: true, data: { host: "192.168.5.1", has_saved_profile: false, has_saved_password: false } }, true);
  assert.equal(h3.ui.state.lastGateHost, "192.168.5.1");
  h3.el("gatePassword").value = "early-typed-secret";
  h3.el("gateHost").value = " 192.168.5.1 ";
  h3.el("gateHost").fire("input");
  assert.equal(h3.el("gatePassword").value, "early-typed-secret");
  h3.el("gateHost").value = "192.168.1.1";
  h3.el("gateHost").fire("input");
  assert.equal(h3.el("gatePassword").value, "");
  assert.equal(h3.el("gatePassword").required, true);
  h3.resolveProfile({ ok: true, data: { host: "192.168.5.1", has_saved_profile: false, has_saved_password: false } });
  await flush();
  assert.equal(h3.el("gateHost").value, h3.ui.state.lastGateHost, "lastGateHost must stay synced with gateHost after profile load and showGate");
  assert.equal(h3.el("gatePassword").value, "", "password must remain cleared after profile resolution");
  h3.el("connect-form").fire("submit");
  await flush();
  assert.equal(h3.connectBodies.length, 0);
})().catch(err => { console.error(err); process.exitCode = 1; });
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("gateHost manual edit UI check failed: %v\n%s", err, out)
	}
}
