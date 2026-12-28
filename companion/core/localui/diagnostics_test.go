package localui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
)

func TestBuildDiagnosticReportRedactsSensitiveFields(t *testing.T) {
	ins := &workflow.InspectResult{
		Host: "private-host", ProfileID: "be5100", SupportTier: "full", WebOK: true,
		Model: "private-model", Firmware: "V1.0.0.4B8.8000", Serial: "private-serial", Hardware: "private-hw",
		NetworkHints: []string{"private-address"}, SSH: workflow.SSHSection{Open: true, Authenticated: true, HostKeyFingerprint: "private-pin"},
		ZTEPlus: workflow.PluginFact{Installed: true, Version: "private-payload"},
	}
	rep := buildDiagnosticReport(diagnosticBuildInput{ToolVersion: "1.0.0", Platform: "darwin", LastInspect: ins})
	if rep.Inspect == nil || !rep.Inspect.SSHHostKeyPinned || !strings.Contains(rep.Markdown, "`full`") || !strings.Contains(rep.Markdown, ins.Firmware) {
		t.Fatal("missing approved diagnostic fields")
	}
	for i := 0; i < 2; i++ {
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"private-", "network_hints", "recent_events", "detected_gateway", "work_dir", "backups"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("diagnostic report includes forbidden value %s", forbidden)
			}
		}
		ins.Firmware = "private-firmware"
		ins.ProfileID = "private-profile"
		rep = buildDiagnosticReport(diagnosticBuildInput{LastInspect: ins})
	}
}

func TestSanitizeDiagnosticTextAndErrorClassification(t *testing.T) {
	raw := "telnet login failed on 192.168.5.1:23 (fe80::1a2b:3c4d) mac AA:BB:CC:DD:EE:FF password=SuperSecret123 token=tok_xyz " +
		"fp=SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz012345 key=/Users/alice/Documents/ZTEPlus/keys/zteplus_ed25519 " +
		"win=C:\\Users\\alice\\ZTEPlus\\cfg.bin android=/data/user/0/io.zteplus.companion/files/k fw=V1.0.0.4B8.8000 remote=/Plugin/ssh32"
	clean := sanitizeDiagnosticText(raw)
	for _, leak := range []string{
		"192.168.5.1", "fe80::1a2b:3c4d", "AA:BB:CC:DD:EE:FF",
		"SuperSecret123", "tok_xyz", "AbCdEfGhIjKlMnOpQrStUvWxYz012345",
		"/Users/alice", `C:\Users\alice`, "/data/user/0/io.zteplus.companion",
	} {
		if strings.Contains(clean, leak) {
			t.Fatalf("sanitizeDiagnosticText leaked %q in %q", leak, clean)
		}
	}
	// Router firmware version and router-side system path remain readable for triage.
	if !strings.Contains(clean, "V1.0.0.4B8.8000") || !strings.Contains(clean, "/Plugin/ssh32") {
		t.Fatalf("sanitizeDiagnosticText over-redacted useful context: %q", clean)
	}

	urlAndSpaceRaw := `Get "https://user:pass@example.com/pkg/zteplus.xz?key=SECRETKEY&sig=abc123&jwt=eyJ.abc.def#fragsecret": ` +
		`frag=https://example.com/release#access_token=toksecret ` +
		`win="C:\Users\Alice Smith\Downloads\file.bin" ` +
		`mac='/Users/alice smith/my router/cfg' ` +
		"lin=`/home/bob jones/backup dir/a.bin`"
	urlAndSpaceClean := sanitizeDiagnosticText(urlAndSpaceRaw)
	for _, leak := range []string{
		"user:pass", "SECRETKEY", "abc123", "eyJ.abc.def", "fragsecret",
		"access_token", "toksecret",
		"Alice Smith", "Downloads", "file.bin",
		"alice smith", "my router",
		"bob jones", "backup dir",
	} {
		if strings.Contains(urlAndSpaceClean, leak) {
			t.Fatalf("sanitizeDiagnosticText leaked %q in %q", leak, urlAndSpaceClean)
		}
	}
	for _, want := range []string{
		`https://<cred>@example.com/pkg/zteplus.xz?<redacted>`,
		`https://example.com/release#<redacted>`,
		`win="<path>"`,
		`mac='<path>'`,
		"lin=`<path>`",
	} {
		if !strings.Contains(urlAndSpaceClean, want) {
			t.Fatalf("sanitizeDiagnosticText missing %q in %q", want, urlAndSpaceClean)
		}
	}

	cases := []struct {
		err  error
		want string
	}{
		{sshclient.ErrHostKeyChanged, "host_key_changed"},
		{workflow.ErrBackupRequired, "backup_required"},
		{errors.New("telnet: login incorrect password"), "telnet_auth_failed"},
		{errors.New("workflow: 自动固化 SSH 失败: telnet: write failed: write tcp 192.168.5.2:50308->192.168.5.1:23: write: software caused connection abort"), "telnet_connection_aborted"},
		{errors.New("ssh: read tcp 192.168.5.2:50000->192.168.5.1:22: read: connection reset by peer"), "ssh_connection_aborted"},
		{errors.New("write: broken pipe"), "connection_aborted"},
		{errors.New("dial tcp 192.168.5.1:23: i/o timeout (telnet)"), "telnet_unreachable"},
		{errors.New("原厂管理员密码错误或无法连接路由器原厂后台"), "web_auth_failed"},
		{errors.New("下载官方清单失败：context deadline exceeded"), "cloud_download_failed"},
		{errors.New("剩余空间不足，低于 2.5 MiB 底线"), "flash_or_ram_space_low"},
		{errors.New("workflow: 自动固化 Lite SSH 失败: telnet: cannot create /owdptsplugin/bin/owdpts/bin/.version.b64 (rc=2): No space left on device"), "flash_or_ram_space_low"},
		{errors.New("telnet: cannot create /Plugin/ssh32/dbd/authorized_keys.b64 (rc=1): Permission denied"), "remote_command_failed"},
		{errors.New("telnet: authorized_keys.b64: Permission denied"), "remote_command_failed"},
		{errors.New("workflow: 自启挂钩分区 /owdptsplugin/bin 当前为只读挂载（ro），无法写入"), "remote_command_failed"},
		{errors.New("workflow: 上传 /owdptsplugin/bin/owdpts/bin/.version 失败: workflow: 初始化临时文件失败（rc=2：Read-only file system）"), "remote_command_failed"},
		{errors.New("workflow: 上传 /owdptsplugin/bin/owdpts/bin/.version 失败: telnet: cannot create /owdptsplugin/bin/owdpts/bin/.version.b64 (rc=1): Permission denied"), "remote_command_failed"},
		{errors.New("workflow: 上传 /owdptsplugin/bin/owdpts/bin/.version 失败: telnet: base64 write failed (rc=1): Input/output error"), "remote_command_failed"},
		{errors.New("workflow: SSH 验证失败: dial tcp 192.168.1.50:22: connect: connection refused（当前连接地址不在路由器 LAN(br0) 监听列表中；alive=yes br0=192.168.5.1 listen=192.168.5.1:22,127.0.0.1:22 target_match=no def_dev=nbif0 mode=router）"), "ssh_target_mismatch"},
		{errors.New("workflow: SSH 验证失败: dial tcp 192.168.1.50:22: i/o timeout（target_match=no）"), "ssh_target_mismatch"},
		{errors.New("workflow: SSH 验证失败: 新的 SSH 密钥无法登录，已保留原状: dial tcp 192.168.5.1:22: connect: connection refused（路由器端 Dropbear 未监听 :22）"), "ssh_dropbear_not_listening"},
		{errors.New("workflow: SSH 验证失败: 新的 SSH 密钥无法登录，已保留原状: dial tcp 192.168.5.1:22: connect: connection refused"), "ssh_connection_refused"},
		{errors.New("检测到当前处于 AP/桥接/Slave 模式"), "bridge_or_slave_mode"},
	}
	for _, tc := range cases {
		if got := classifyDiagnosticError(tc.err); got != tc.want {
			t.Fatalf("classifyDiagnosticError(%q) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestDiagnosticReportPreservesLastFailureAcrossInspect(t *testing.T) {
	srv := &server{
		version:     "2.0.3",
		platform:    "android",
		cfg:         serverConfig{Host: "192.168.5.1", MirrorMode: "auto", SSHKeyPath: "/data/user/0/io.zteplus.companion/files/key"},
		profile:     savedProfile{LastBackupDir: "/data/user/0/io.zteplus.companion/files/backups/2026"},
		subscribers: map[chan workflow.Event]struct{}{},
	}

	// 1. Simulate a failed install run with step trail and sensitive strings in the error.
	w1 := httptest.NewRecorder()
	emit, done, ok := srv.startWorkflow(w1, "install", "正在安装 ZTEPlus")
	if !ok {
		t.Fatal("startWorkflow install failed")
	}
	workflow.Emit(emit, 1, 7, "校验原厂冷备", "/data/user/0/io.zteplus.companion/files/backups/a", workflow.LevelInfo, 15)
	workflow.Emit(emit, 3, 7, "连接 Telnet 服务", "192.168.5.1:23 登录重试 password=secretpw", workflow.LevelWarn, 40)
	done(errors.New("telnet: login failed on 192.168.5.1:23 password=secretpw"))

	// 2. Simulate a subsequent successful inspect probe (must NOT erase lastFailure!).
	w2 := httptest.NewRecorder()
	emit2, done2, ok := srv.startWorkflow(w2, "inspect", "正在检测路由器状态")
	if !ok {
		t.Fatal("startWorkflow inspect failed")
	}
	workflow.Emit(emit2, 1, 1, "检测完成", "", workflow.LevelDone, 100)
	done2(nil)
	srv.setLastInspect(&workflow.InspectResult{
		Host:         "192.168.5.1",
		ProfileID:    "be5100",
		SupportTier:  "full",
		Firmware:     "V1.0.0.4B8.8000",
		WebOK:        true,
		Telnet:       workflow.TelnetFact{Enabled: true},
		NetworkHints: []string{"检测到活跃的 VPN/TUN 虚拟网卡（utun4）：可能拦截局域网流量"},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil)
	rec := httptest.NewRecorder()
	srv.handleDiagnostics(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rec.Code)
	}
	var body struct {
		OK   bool             `json:"ok"`
		Data DiagnosticReport `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	rep := body.Data
	if rep.Config == nil || !rep.Config.BackupRecorded || !rep.Config.SSHKeyReady || rep.Config.MirrorMode != "auto" {
		t.Fatalf("unexpected config summary: %+v", rep.Config)
	}
	if rep.LastOperation == nil || rep.LastOperation.Action != "inspect" || rep.LastOperation.Outcome != "ok" {
		t.Fatalf("unexpected last_operation: %+v", rep.LastOperation)
	}
	if rep.LastFailure == nil || rep.LastFailure.Action != "install" || rep.LastFailure.ErrorCode != "telnet_auth_failed" {
		t.Fatalf("expected preserved last_failure for install, got: %+v", rep.LastFailure)
	}
	if len(rep.LastFailure.Trail) < 2 {
		t.Fatalf("expected step trail in last_failure, got: %+v", rep.LastFailure.Trail)
	}
	if rep.Inspect == nil || !containsStr(rep.Inspect.EnvironmentFlags, "vpn_tun_active") || !containsStr(rep.Inspect.EnvironmentFlags, "telnet_open_without_ssh") {
		t.Fatalf("expected environment_flags, got: %+v", rep.Inspect)
	}
	for _, leak := range []string{"192.168.5.1", "secretpw", "utun4", "/data/user/0"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("diagnostic response leaked %q: %s", leak, rec.Body.String())
		}
	}
	if !strings.Contains(rep.Markdown, "最近一次失败任务") || !strings.Contains(rep.Markdown, "`telnet_auth_failed`") {
		t.Fatalf("markdown missing failure details:\n%s", rep.Markdown)
	}

	// 3. Once install itself succeeds, lastFailure is cleared cleanly.
	w3 := httptest.NewRecorder()
	_, done3, ok := srv.startWorkflow(w3, "install", "正在安装 ZTEPlus")
	if !ok {
		t.Fatal("startWorkflow install retry failed")
	}
	done3(nil)
	rec2 := httptest.NewRecorder()
	srv.handleDiagnostics(rec2, httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil))
	var body2 struct {
		OK   bool             `json:"ok"`
		Data DiagnosticReport `json:"data"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &body2); err != nil {
		t.Fatal(err)
	}
	if body2.Data.LastFailure != nil {
		t.Fatalf("expected last_failure to clear after install succeeded, got: %+v", body2.Data.LastFailure)
	}
}

func TestQuietInspectSkipsSSEAndPreservesFailureState(t *testing.T) {
	srv := &server{
		version:     "2.0.3",
		platform:    "android",
		cfg:         serverConfig{Host: "192.168.5.1", MirrorMode: "auto"},
		subscribers: map[chan workflow.Event]struct{}{},
		deps: workflow.Deps{
			Probe: func(context.Context, string, int, time.Duration) bool { return false },
		},
	}
	sub := make(chan workflow.Event, 32)
	srv.subscribers[sub] = struct{}{}
	defer delete(srv.subscribers, sub)

	// Record a failed install operation first.
	w1 := httptest.NewRecorder()
	_, done1, ok := srv.startWorkflow(w1, "install", "正在安装 ZTEPlus")
	if !ok {
		t.Fatal("startWorkflow install failed")
	}
	done1(errors.New("telnet: write failed: write: software caused connection abort"))
	// Drain any prior events.
	for len(sub) > 0 {
		<-sub
	}

	req := httptest.NewRequest(http.MethodPost, "/api/inspect", strings.NewReader(`{"quiet":true}`))
	rec := httptest.NewRecorder()
	srv.handleInspect(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/inspect quiet = %d: %s", rec.Code, rec.Body.String())
	}
	if len(sub) != 0 {
		t.Fatalf("quiet inspect emitted %d SSE events, want 0", len(sub))
	}
	srv.mu.Lock()
	lastOp := srv.lastOp
	lastFailure := srv.lastFailure
	srv.mu.Unlock()
	if lastOp == nil || lastOp.Action != "install" || lastOp.Outcome != "error" {
		t.Fatalf("quiet inspect clobbered lastOp: %+v", lastOp)
	}
	if lastFailure == nil || lastFailure.ErrorCode != "telnet_connection_aborted" {
		t.Fatalf("quiet inspect clobbered lastFailure: %+v", lastFailure)
	}
	if got := classifyDiagnosticError(errors.New("workflow: 检测到 25 个 NAND 坏块（超过安全阈值 20），拒绝安装")); got != "nand_bad_blocks" {
		t.Fatalf("classifyDiagnosticError(bad_blocks) = %q, want nand_bad_blocks", got)
	}
}

func TestSanitizeSafeModelTokenAndRawModelInReport(t *testing.T) {
	for _, good := range []string{"ZXSLC SR1010P", "SR1010P", "ZXSLC SR1010_P", "SR1010_P", "ZXSLC SR6001_T", "ZXHN E2631_T", "ZXHN E2631", "E3630V10a", "BE7200 Pro+"} {
		if got := sanitizeSafeModelToken(good); got != good {
			t.Errorf("sanitizeSafeModelToken(%q) = %q, want %q", good, got, good)
		}
	}
	for _, bad := range []string{
		"SN123456789012",
		"AA:BB:CC:DD:EE:FF",
		"192.168.5.1",
		"abcdef0123456789",
		"foo\nbar",
		"ZXSLC SR1010 <script>",
		"Home-7.lan",
		"E192.0.2.11",
		"E02-00-00-00-00-42",
		"ZXSN7QA98XY1",
	} {
		if got := sanitizeSafeModelToken(bad); got != "" {
			t.Errorf("sanitizeSafeModelToken(%q) = %q, want empty", bad, got)
		}
	}

	// Ensure a model/board matching Serial is always stripped from the report.
	repSerial := buildDiagnosticReport(diagnosticBuildInput{
		ToolVersion: "2.3.6",
		Platform:    "darwin",
		LastInspect: &workflow.InspectResult{
			Model:  "SR1010P",
			Serial: "SR1010P",
			WebOK:  true,
		},
	})
	if repSerial.Inspect == nil || repSerial.Inspect.RawModel != "" || strings.Contains(repSerial.Markdown, "SR1010P") {
		t.Fatalf("RawModel equal to Serial must be stripped: %+v", repSerial.Inspect)
	}

	rep := buildDiagnosticReport(diagnosticBuildInput{
		ToolVersion: "2.3.6",
		Platform:    "windows",
		LastInspect: &workflow.InspectResult{
			ProfileID: "sr1010",
			Model:     "ZXSLC SR1010P",
			Firmware:  "V1.0.0.2B7.8000",
			Facts:     []workflow.SSHFact{{Name: "机型", Value: "SR1010P"}},
		},
	})
	if rep.Inspect == nil || rep.Inspect.RawModel != "ZXSLC SR1010P" || rep.Inspect.BoardType != "SR1010P" {
		t.Fatalf("expected raw model and board type preserved, got %+v", rep.Inspect)
	}
	if !strings.Contains(rep.Markdown, "Model=`ZXSLC SR1010P`") || !strings.Contains(rep.Markdown, "Board=`SR1010P`") {
		t.Fatalf("markdown missing raw model/board line:\n%s", rep.Markdown)
	}
}

func TestDiagnosticRelationalIPsProgressCollapseAndAutoTriage(t *testing.T) {
	srv := &server{
		version:     "2.3.8",
		platform:    "android",
		cfg:         serverConfig{Host: "192.168.1.50", MirrorMode: "auto"},
		subscribers: map[chan workflow.Event]struct{}{},
	}

	w := httptest.NewRecorder()
	emit, done, ok := srv.startWorkflow(w, "install", "正在安装 ZTEPlus")
	if !ok {
		t.Fatal("startWorkflow failed")
	}
	workflow.Emit(emit, 1, 10, "下载路由器配置", "192.168.1.50", workflow.LevelInfo, 10)
	workflow.Emit(emit, 2, 10, "往返校验通过", "SR7410Key 分块 65536 字节", workflow.LevelInfo, 20)
	for i := 1; i <= 50; i++ {
		workflow.Emit(emit, 4, 10, "正在下载并校验更新包（官方加速 dl.zteplus.org）",
			"1.0 MiB / 3.70 MiB · 3.0 MiB/s", workflow.LevelInfo, 30+i/2)
	}
	workflow.Emit(emit, 5, 10, "SSH 仅监听路由器 LAN 口，当前连接地址不匹配",
		"alive=yes pid=15548 br0=192.168.5.1 listen=192.168.5.1:22,127.0.0.1:22 target_match=no ipt_drop=0/384 def_dev=nbif0 mode=router",
		workflow.LevelWarn, 58)
	done(errors.New("workflow: SSH 验证失败: 新的 SSH 密钥无法登录，已保留原状: dial tcp 192.168.1.50:22: connect: connection refused（当前连接地址不在路由器 LAN(br0) 监听列表中；alive=yes pid=15548 br0=192.168.5.1 listen=192.168.5.1:22,127.0.0.1:22 target_match=no ipt_drop=0/384 def_dev=nbif0 mode=router）"))

	req := httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil)
	rec := httptest.NewRecorder()
	srv.handleDiagnostics(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	var body struct {
		OK   bool             `json:"ok"`
		Data DiagnosticReport `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	rep := body.Data
	if rep.LastFailure == nil {
		t.Fatal("missing LastFailure")
	}
	if rep.LastFailure.ErrorCode != "ssh_target_mismatch" {
		t.Fatalf("ErrorCode = %q, want ssh_target_mismatch", rep.LastFailure.ErrorCode)
	}
	if rep.AutoTriage == "" || !strings.Contains(rep.Markdown, "- **自动初判**：") {
		t.Fatalf("missing AutoTriage in report:\n%s", rep.Markdown)
	}
	// Earlier key steps must survive 50 download progress ticks via in-place collapsing.
	joinedTrail := strings.Join(rep.LastFailure.Trail, "\n")
	if !strings.Contains(joinedTrail, "往返校验通过") {
		t.Fatalf("progress ticks evicted earlier trail step:\n%s", joinedTrail)
	}
	if !strings.Contains(joinedTrail, "已折叠 49 条进度") {
		t.Fatalf("expected collapsed progress count in trail:\n%s", joinedTrail)
	}
	// Relational IP placeholders must preserve inequality between target (<ip-1>) and br0 (<ip-2>) plus <loopback>.
	for _, want := range []string{
		"<ip-1>:22",
		"br0=<ip-2>",
		"listen=<ip-2>:22,<loopback>:22",
		"target_match=no",
		"def_dev=nbif0",
		"mode=router",
	} {
		if !strings.Contains(rep.LastFailure.ErrorSummary, want) {
			t.Fatalf("ErrorSummary missing %q:\n%s", want, rep.LastFailure.ErrorSummary)
		}
	}
	for _, leak := range []string{"192.168.1.50", "192.168.5.1", "127.0.0.1"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("response leaked raw IP %q:\n%s", leak, rec.Body.String())
		}
	}

	pubSample := sanitizeDiagnosticText("log=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJhIwQSuK… Fingerprint: sha1!! aa:bb:cc:dd:ee:ff:00:11")
	if strings.Contains(pubSample, "AAAAC3Nza") || strings.Contains(pubSample, "aa:bb:cc:dd") {
		t.Fatalf("expected SSH public key and sha1 fingerprint redacted, got: %q", pubSample)
	}
	if !strings.Contains(pubSample, "<ssh-pubkey>") || !strings.Contains(pubSample, "<fingerprint>") {
		t.Fatalf("expected <ssh-pubkey> and <fingerprint> placeholders, got: %q", pubSample)
	}

	hdrSample := sanitizeDiagnosticText(`Authorization: Bearer tok_secret_12345; Authorization: Basic YTpB; Authorization: Digest username="admin", realm="r", nonce="n123", response="deadbeef" | Cookie: sid=abc987; auth=qq1122 | Set-Cookie: session=xyz321 | listen=192.168.5.1:22,192.168.5.2:22,127.0.0.1:22`)
	for _, leak := range []string{"tok_secret_12345", "YTpB", "admin", "n123", "deadbeef", "abc987", "qq1122", "xyz321", "192.168.5.1", "192.168.5.2", "127.0.0.1"} {
		if strings.Contains(hdrSample, leak) {
			t.Fatalf("sanitizeDiagnosticText leaked %q in %q", leak, hdrSample)
		}
	}
	if !strings.Contains(hdrSample, "listen=<ip-1>:22,<ip-2>:22,<loopback>:22") {
		t.Fatalf("adjacent comma-separated IPs lost distinct aliases: %q", hdrSample)
	}
	// A second sanitization pass (e.g. buildDiagnosticReport over stored summaries)
	// must preserve distinct aliases identically without collapsing <ip-2> into <ip-1>.
	rep2 := buildDiagnosticReport(diagnosticBuildInput{
		ToolVersion: "2.3.8",
		Platform:    "android",
		LastOperation: &DiagnosticOperationSummary{
			Action:       "ssh",
			Outcome:      "error",
			ErrorSummary: "target 192.168.1.50 vs listen=192.168.5.1:22,192.168.5.2:22,127.0.0.1:22",
		},
		LastFailure: &DiagnosticOperationSummary{
			Action:       "ssh",
			Outcome:      "error",
			ErrorSummary: "still 192.168.5.2 vs 192.168.1.50",
		},
	})
	if rep2.LastOperation == nil || !strings.Contains(rep2.LastOperation.ErrorSummary, "<ip-1> vs listen=<ip-2>:22,<ip-3>:22,<loopback>:22") {
		t.Fatalf("unexpected LastOperation summary: %+v", rep2.LastOperation)
	}
	if rep2.LastFailure == nil || !strings.Contains(rep2.LastFailure.ErrorSummary, "still <ip-3> vs <ip-1>") {
		t.Fatalf("expected consistent IP aliases across LastOperation and LastFailure: %+v", rep2.LastFailure)
	}
}

func containsStr(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}
