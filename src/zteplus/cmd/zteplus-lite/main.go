package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	maxLiteLogBytes = 128 << 10 // 128 KiB
	maxLogLineBytes = 2048
)

type boundedLogger struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	file    *os.File
	size    int64
}

var appLogger = &boundedLogger{maxSize: maxLiteLogBytes}

func initLogger(path string, maxSize int64) error {
	if maxSize <= 0 {
		maxSize = maxLiteLogBytes
	}
	appLogger.mu.Lock()
	defer appLogger.mu.Unlock()
	if appLogger.file != nil {
		_ = appLogger.file.Close()
		appLogger.file = nil
	}
	appLogger.path = path
	appLogger.maxSize = maxSize
	appLogger.size = 0
	if path == "" {
		return nil
	}
	if st, err := os.Stat(path); err == nil {
		if st.Size() >= maxSize {
			_ = os.Rename(path, path+".1")
		} else {
			appLogger.size = st.Size()
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	appLogger.file = f
	return nil
}

func closeLogger() {
	appLogger.mu.Lock()
	if appLogger.file != nil {
		_ = appLogger.file.Close()
		appLogger.file = nil
	}
	appLogger.mu.Unlock()
}

func (l *boundedLogger) writeLine(line string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return false
	}
	if l.file == nil {
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return false
		}
		l.file = f
		if st, err := f.Stat(); err == nil {
			l.size = st.Size()
		}
	}
	if l.size+int64(len(line)) > l.maxSize && l.size > 0 {
		_ = l.file.Close()
		l.file = nil
		_ = os.Rename(l.path, l.path+".1")
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return false
		}
		l.file = f
		l.size = 0
	}
	if n, err := l.file.WriteString(line); err == nil {
		l.size += int64(n)
		return true
	}
	return false
}

func main() {
	configPath := DefaultConfigPath
	runDir := DefaultRunDir
	showVersion := false
	checkHealth := false

	args := os.Args[1:]
	if len(args) >= 2 && args[0] == "ctl" && args[1] == "plugins" {
		if controlClient(runDir, args[2:]) != nil {
			fmt.Fprintln(os.Stderr, "Lite 插件状态或操作未确认，请重新检查")
			os.Exit(1)
		}
		return
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--version" || a == "-version" || a == "-v":
			showVersion = true
		case a == "--health" || a == "-health":
			checkHealth = true
		case a == "--config" && i+1 < len(args):
			i++
			configPath = args[i]
		case strings.HasPrefix(a, "--config="):
			configPath = strings.TrimPrefix(a, "--config=")
		case a == "--run-dir" && i+1 < len(args):
			i++
			runDir = args[i]
		case strings.HasPrefix(a, "--run-dir="):
			runDir = strings.TrimPrefix(a, "--run-dir=")
		case a == "--help" || a == "-h":
			fmt.Fprintf(os.Stderr, "usage: zteplus-lite [--config path] [--run-dir path] [--version] [--health]\n")
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", a)
			os.Exit(2)
		}
	}

	if showVersion {
		fmt.Printf("zteplus-lite %s\n", Version)
		return
	}

	cfg, err := loadBootConfig(configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Lite 配置不可用，已停止启动。请用工具箱修复。")
		os.Exit(1)
	}

	if checkHealth {
		port := extractPort(cfg.ListenHTTP, DefaultHTTPPort)
		if err := runHealthCheck(port); err != nil {
			fmt.Fprintf(os.Stderr, "health check failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	dataDir := filepath.Dir(configPath)
	initLocalTimezone()
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "zteplus-lite: mkdir run-dir %s: %v\n", runDir, err)
	}
	if err := initLogger(filepath.Join(runDir, "lite.log"), maxLiteLogBytes); err != nil {
		fmt.Fprintf(os.Stderr, "zteplus-lite: open log %s: %v\n", filepath.Join(runDir, "lite.log"), err)
	}
	defer closeLogger()
	healStockDevAndLegacySSH(runDir)
	recheckCtx, cancelRecheck := context.WithCancel(context.Background())
	recheckDone := startDevHealRecheck(recheckCtx, runDir, devHealRecheckDelay)
	defer func() {
		cancelRecheck()
		<-recheckDone
	}()
	online, maxProcs, unlocked := unlockAllCPUs()
	if unlocked {
		logMsg("cpu affinity unlocked (online=%d gomaxprocs=%d)", online, maxProcs)
	} else {
		logMsg("cpu affinity online=%d gomaxprocs=%d", online, maxProcs)
	}
	cleanupTempFiles(dataDir, ".config.tmp.")
	cleanupTempFiles(runDir, ".feed.raw", ".feed.dec", ".ads-live.tmp.")

	caPool, caLoaded := LoadCAPool(dataDir, runDir)
	adblock := NewAdblock()
	rules, source, err := adblock.Reload(cfg, dataDir, runDir)
	if err != nil {
		logMsg("adblock load warning: %v", err)
	} else {
		logMsg("adblock loaded %d rules (%s)", rules, source)
	}

	// Install the LAN-only listener guard before opening either port.
	// Keep stock DNS while the candidate is awaiting confirmation.
	dp := NewDataplane(OSRunner{})
	guardConfig := startupGuardConfig(cfg)
	gc, done := context.WithTimeout(context.Background(), 10*time.Second)
	guard := dp.Reconcile(gc, guardConfig)
	done()
	if !guard.LiteGuardActive {
		shutdown(nil, nil, dp)
		logMsg("未确认管理与 DNS 端口范围，暂停启动")
		return
	}

	dnsSrv := NewDNSServer(cfg, adblock, caPool, caLoaded)
	adblock.SetRealResolver(dnsSrv.ResolveRealIPv4)
	if err := dnsSrv.Start(cfg.ListenDNS); err != nil {
		shutdown(nil, nil, dp)
		logMsg("fatal: %v", err)
		closeLogger()
		os.Exit(1)
	}
	adblock.SetLocalDNSAddr(cfg.ListenDNS)

	traffic := NewTrafficMonitor("/proc")
	trafficCtx, cancelTraffic := context.WithCancel(context.Background())
	trafficDone := traffic.Start(trafficCtx, trafficSampleInterval)
	defer func() {
		cancelTraffic()
		<-trafficDone
	}()

	app := &App{
		configPath:    configPath,
		dataDir:       dataDir,
		runDir:        runDir,
		cfg:           cfg,
		auth:          NewAuthManager(),
		adblock:       adblock,
		dns:           dnsSrv,
		dataplane:     dp,
		sys:           NewSysInspector(OSRunner{}, dataDir),
		traffic:       traffic,
		stopCh:        make(chan struct{}),
		refreshWakeCh: make(chan struct{}, 1),
	}

	if err := app.StartHTTP(cfg.ListenHTTP); err != nil {
		logMsg("fatal: %v", err)
		shutdown(nil, nil, dp)
		dnsSrv.Close()
		closeLogger()
		os.Exit(1)
	}
	// Until the installer has persisted and confirmed this generation,
	// expose only the health probe. A lost session leaves stock DNS in use.
	deadline := time.Now().Add(90 * time.Second)
	for !bootCommitted(configPath) {
		if time.Now().After(deadline) {
			logMsg("未收到升级确认，保持原厂直连")
			shutdown(app, dnsSrv, dp)
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	dpStatus := dp.Reconcile(rctx, cfg)
	rcancel()
	logMsg("dataplane ipv4_hijack=%v ipv6_guard=%s", dpStatus.IPv4HijackActive, dpStatus.IPv6GuardStatus)

	app.StartAdblockScheduler()
	app.startSlotHost()
	app.startControl()
	logMsg("zteplus-lite %s started (http=%s dns=%s ca=%v)", Version, cfg.ListenHTTP, cfg.ListenDNS, caLoaded)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

loop:
	for {
		select {
		case sig := <-sigCh:
			logMsg("received %s, shutting down cleanly", sig)
			break loop
		case <-ticker.C:
			cur := app.getConfig()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			dp.Reconcile(ctx, cur)
			cancel()
		}
	}

	shutdown(app, dnsSrv, dp)
	logMsg("shutdown complete")
}

func bootCommitted(config string) bool {
	if config == "" {
		return true
	}
	for _, suffix := range []string{".pending", ".direct"} {
		if _, err := os.Lstat(config + suffix); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func startupGuardConfig(cfg Config) Config {
	cfg.DNSHijack = false
	cfg.PausedMACs = nil
	return cfg
}

func shutdown(app *App, dnsSrv *DNSServer, dp *Dataplane) {
	// Stop accepting and drain in-flight HTTP work before removing firewall rules,
	// so an in-flight POST /api/config cannot re-attach chains after removal.
	// Keep dnsSrv alive until firewall rules are gone to avoid a 5s DNS blackhole
	// during shutdown.
	if app != nil {
		app.CloseHTTP()
	}
	if dp != nil {
		remCtx, remCancel := context.WithTimeout(context.Background(), 5*time.Second)
		dp.Remove(remCtx)
		remCancel()
	}
	if dnsSrv != nil {
		dnsSrv.Close()
	}
}

func runHealthCheck(port int) error {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	req := fmt.Sprintf("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n", port)
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	status, _, body, err := readHTTPClientResponse(bufio.NewReaderSize(conn, 2048), 8192)
	if err != nil {
		return err
	}
	if status != 200 || !strings.Contains(string(body), `"ok":true`) {
		return fmt.Errorf("status=%d body=%s", status, strings.TrimSpace(string(body)))
	}
	return nil
}

func logMsg(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if len(msg) > maxLogLineBytes {
		msg = msg[:maxLogLineBytes] + "..."
	}
	ts := time.Now().Format("2006-01-02 15:04:05")
	line := "[" + ts + "] zteplus-lite: " + msg + "\n"
	// Once the bounded 128 KiB tmpfs log is open, avoid mirroring routine log
	// lines to stderr (which supervise.sh redirects to /var/log/zteplus-lite.log
	// and only rotates on restart). Go panics and runtime crashes still go to stderr.
	if !appLogger.writeLine(line) {
		_, _ = io.WriteString(os.Stderr, line)
	}
}

// initLocalTimezone applies BusyBox/uClibc POSIX TZ strings (e.g. "CST-8" in
// /etc/TZ or /var/TZ) when Go's time.Local falls back to UTC on embedded Linux
// routers lacking /etc/localtime and /usr/share/zoneinfo.
func initLocalTimezone() {
	if _, off := time.Now().Zone(); off != 0 {
		return
	}
	if loc, ok := resolveRouterTimezone(os.Getenv("TZ"), []string{"/var/TZ", "/etc/TZ", "/etc/timezone"}); ok {
		time.Local = loc
	}
}

func resolveRouterTimezone(envTZ string, files []string) (*time.Location, bool) {
	if tz := strings.TrimSpace(envTZ); tz != "" {
		return parsePOSIXTZ(tz)
	}
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if loc, ok := parsePOSIXTZ(string(raw)); ok {
			return loc, true
		}
	}
	return nil, false
}

// parsePOSIXTZ parses minimal POSIX TZ specs ("CST-8", "UTC-8:00", "<+08>-8",
// "EST5EDT,...", "IST-5:30") and common IANA aliases without tzdata.
// Note POSIX sign convention: negative hours mean east of UTC (CST-8 = UTC+8).
func parsePOSIXTZ(raw string) (*time.Location, bool) {
	s := strings.TrimSpace(raw)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "" {
		return nil, false
	}
	switch s {
	case "Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin",
		"Asia/Hong_Kong", "Asia/Taipei", "Asia/Macau", "Asia/Singapore":
		return time.FixedZone("CST", 8*3600), true
	case "Asia/Urumqi":
		return time.FixedZone("XJT", 6*3600), true
	case "UTC", "GMT", "Etc/UTC", "Etc/GMT":
		return time.UTC, true
	}
	var name, rest string
	if s[0] == '<' {
		end := strings.IndexByte(s, '>')
		if end <= 1 {
			return nil, false
		}
		name = s[1:end]
		rest = s[end+1:]
	} else {
		i := 0
		for i < len(s) && ((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z')) {
			i++
		}
		if i < 3 {
			return nil, false
		}
		name = s[:i]
		rest = s[i:]
	}
	if rest == "" {
		return nil, false
	}
	// POSIX: '-' = east of UTC (+offset), '+' or omitted = west of UTC (-offset).
	east := false
	switch rest[0] {
	case '-':
		east = true
		rest = rest[1:]
	case '+':
		rest = rest[1:]
	}
	n := 0
	for n < len(rest) && ((rest[n] >= '0' && rest[n] <= '9') || rest[n] == ':') {
		n++
	}
	if n == 0 {
		return nil, false
	}
	tail := rest[n:]
	// Reject arbitrary trailing garbage; allow either empty tail or a valid
	// POSIX DST zone indicator (e.g. "EDT", "CEST,M3.5.0,M10.5.0/3", "<+02>").
	if tail != "" {
		c := tail[0]
		if c != '<' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return nil, false
		}
		if strings.ContainsAny(tail, " \t") {
			return nil, false
		}
	}
	parts := strings.Split(rest[:n], ":")
	if len(parts) > 3 {
		return nil, false
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 14 {
		return nil, false
	}
	m, sec := 0, 0
	if len(parts) >= 2 {
		if m, err = strconv.Atoi(parts[1]); err != nil || m < 0 || m > 59 {
			return nil, false
		}
	}
	if len(parts) == 3 {
		if sec, err = strconv.Atoi(parts[2]); err != nil || sec < 0 || sec > 59 {
			return nil, false
		}
	}
	off := h*3600 + m*60 + sec
	if !east {
		off = -off
	}
	if off < -12*3600 || off > 14*3600 {
		return nil, false
	}
	if off == 0 {
		return time.UTC, true
	}
	return time.FixedZone(name, off), true
}
