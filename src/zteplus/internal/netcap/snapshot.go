package netcap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultConntrackProcPath = "/proc/net/nf_conntrack"
	defaultConntrackMaxPath  = "/proc/sys/net/netfilter/nf_conntrack_max"
	defaultConntrackLimit    = 100
	maxConntrackLimit        = 300

	defaultLogTailLines = 100
	maxLogTailLines     = 300
	defaultLogMaxBytes  = 64 << 10
	maxLogMaxBytes      = 128 << 10
)

var snapshotXtablesMu sync.Mutex

type defaultCmdRunner struct{}

func (defaultCmdRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	snapshotXtablesMu.Lock()
	defer snapshotXtablesMu.Unlock()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

type iptTarget struct {
	family      string
	tool        string
	table       string
	chain       string
	onlyZTEPlus bool
}

var zteplusIPTablesTargets = []iptTarget{
	// IPv4 nat
	{family: "ipv4", tool: "iptables", table: "nat", chain: "PREROUTING", onlyZTEPlus: true},
	{family: "ipv4", tool: "iptables", table: "nat", chain: "ZTEPLUS_DNS_REDIR"},
	{family: "ipv4", tool: "iptables", table: "nat", chain: "ZTEPLUS_TCP_REDIR"},
	// IPv4 mangle
	{family: "ipv4", tool: "iptables", table: "mangle", chain: "PREROUTING", onlyZTEPlus: true},
	{family: "ipv4", tool: "iptables", table: "mangle", chain: "ZTEPLUS_UDP_MARK"},
	// IPv4 filter
	{family: "ipv4", tool: "iptables", table: "filter", chain: "INPUT", onlyZTEPlus: true},
	{family: "ipv4", tool: "iptables", table: "filter", chain: "FORWARD", onlyZTEPlus: true},
	{family: "ipv4", tool: "iptables", table: "filter", chain: "ZTEPLUS_FWD_GUARD"},
	{family: "ipv4", tool: "iptables", table: "filter", chain: "ZTEPLUS_SEC_GUARD"},
	{family: "ipv4", tool: "iptables", table: "filter", chain: "ZTEPLUS_PAUSED"},
	// IPv6 filter (best-effort)
	{family: "ipv6", tool: "ip6tables", table: "filter", chain: "INPUT", onlyZTEPlus: true},
	{family: "ipv6", tool: "ip6tables", table: "filter", chain: "FORWARD", onlyZTEPlus: true},
	{family: "ipv6", tool: "ip6tables", table: "filter", chain: "ZTEPLUS_SEC_GUARD"},
	{family: "ipv6", tool: "ip6tables", table: "filter", chain: "ZTEPLUS_DNS6_GUARD"},
	{family: "ipv6", tool: "ip6tables", table: "filter", chain: "ZTEPLUS_PAUSED"},
	{family: "ipv6", tool: "ip6tables", table: "filter", chain: "ZTEPLUS_IPV6_ALLOW"},
}

// IPTablesSnapshot collects read-only packet/byte counters across ZTEPlus's
// netfilter chains using "iptables -t <table> -v -n -x -L <chain>".
// BE5100 ships iptables v1.4.13: -w / --wait is NEVER passed.
func IPTablesSnapshot(ctx context.Context, runner CmdRunner, opts IPTablesOpts) (IPTablesReport, error) {
	if runner == nil {
		runner = defaultCmdRunner{}
	}
	allowedTables := make(map[string]struct{}, len(opts.Tables))
	for _, t := range opts.Tables {
		if low := strings.ToLower(strings.TrimSpace(t)); low != "" {
			allowedTables[low] = struct{}{}
		}
	}

	rep := IPTablesReport{
		Chains: make([]ChainCounters, 0, len(zteplusIPTablesTargets)),
	}
	for _, tgt := range zteplusIPTablesTargets {
		if tgt.family == "ipv6" && !opts.IncludeIPv6 {
			continue
		}
		if len(allowedTables) > 0 {
			if _, ok := allowedTables[tgt.table]; !ok {
				continue
			}
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		// Strictly no -w / --wait (incompatible with BE5100 iptables v1.4.13).
		stdout, stderr, err := runner.Run(ctx, tgt.tool, "-t", tgt.table, "-v", "-n", "-x", "-L", tgt.chain)
		if err != nil {
			if isMissingChainErr(stderr, err) {
				rep.Chains = append(rep.Chains, ChainCounters{
					Family:  tgt.family,
					Table:   tgt.table,
					Chain:   tgt.chain,
					Present: false,
					Rules:   []RuleCounter{},
				})
				continue
			}
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = err.Error()
			}
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s %s/%s: %s", tgt.tool, tgt.table, tgt.chain, msg))
			continue
		}

		rules := parseIPTablesRules(string(stdout), tgt.family)
		if tgt.onlyZTEPlus {
			filtered := make([]RuleCounter, 0, len(rules))
			for _, r := range rules {
				if isZTEPlusParentRule(r) {
					filtered = append(filtered, r)
				}
			}
			rules = filtered
		}
		rep.Chains = append(rep.Chains, ChainCounters{
			Family:  tgt.family,
			Table:   tgt.table,
			Chain:   tgt.chain,
			Present: true,
			Rules:   rules,
		})
	}
	return rep, nil
}

func isMissingChainErr(stderr []byte, err error) bool {
	s := strings.ToLower(string(stderr))
	if s == "" && err != nil {
		s = strings.ToLower(err.Error())
	}
	return strings.Contains(s, "no chain/target/match") || strings.Contains(s, "does not exist")
}

func isZTEPlusParentRule(r RuleCounter) bool {
	if strings.HasPrefix(r.Target, "ZTEPLUS_") {
		return true
	}
	// SideStore LAN loopback reflector FORWARD rules touch sidestore / 10.7.0.1.
	if r.InIface == "sidestore" || r.OutIface == "sidestore" ||
		strings.Contains(r.Source, "10.7.0.1") || strings.Contains(r.Destination, "10.7.0.1") {
		return true
	}
	return false
}

func isIPTablesOptToken(tok string) bool {
	return tok == "--" || tok == "-f" || tok == "!f"
}

func parseIPTablesRules(out, family string) []RuleCounter {
	hasOptCol := family != "ipv6"
	rules := make([]RuleCounter, 0)
	ruleNum := 0
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Chain ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "pkts" {
			hasOptCol = len(fields) >= 5 && fields[4] == "opt"
			continue
		}
		pkts, err1 := strconv.ParseUint(fields[0], 10, 64)
		if err1 != nil {
			continue
		}
		// Legacy ip6tables (e.g. BE5100 v1.4.13) prints an "opt" header column
		// but leaves it blank in data rows, so strings.Fields collapses it away.
		rowHasOpt := hasOptCol
		if family == "ipv6" {
			rowHasOpt = hasOptCol && len(fields) >= 9 && isIPTablesOptToken(fields[4])
		}
		minCols := 8
		if rowHasOpt {
			minCols = 9
		}
		if len(fields) < minCols {
			continue
		}
		byts, err2 := strconv.ParseUint(fields[1], 10, 64)
		if err2 != nil {
			continue
		}
		ruleNum++
		rc := RuleCounter{
			Num:     ruleNum,
			Packets: pkts,
			Bytes:   byts,
			Target:  fields[2],
			Proto:   fields[3],
		}
		if rowHasOpt {
			rc.InIface = fields[5]
			rc.OutIface = fields[6]
			rc.Source = fields[7]
			rc.Destination = fields[8]
			if len(fields) > 9 {
				rc.Extra = strings.Join(fields[9:], " ")
			}
		} else {
			rc.InIface = fields[4]
			rc.OutIface = fields[5]
			rc.Source = fields[6]
			rc.Destination = fields[7]
			if len(fields) > 8 {
				rc.Extra = strings.Join(fields[8:], " ")
			}
		}
		rules = append(rules, rc)
	}
	return rules
}

// ConntrackSnapshot streams /proc/net/nf_conntrack (or opts.ProcPath) and
// returns filtered, bounded entries without buffering the whole table in RAM.
func ConntrackSnapshot(opts ConntrackOpts) (ConntrackReport, error) {
	procPath := strings.TrimSpace(opts.ProcPath)
	if procPath == "" {
		procPath = defaultConntrackProcPath
	}
	maxPath := strings.TrimSpace(opts.MaxPath)
	if maxPath == "" {
		maxPath = defaultConntrackMaxPath
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultConntrackLimit
	}
	if limit > maxConntrackLimit {
		limit = maxConntrackLimit
	}

	clientRaw := strings.TrimSpace(opts.ClientIP)
	clientAddr, hasClientAddr := parseOptionalAddr(clientRaw)
	protoFilter := strings.ToLower(strings.TrimSpace(opts.Proto))

	f, err := os.Open(procPath)
	if err != nil {
		return ConntrackReport{}, err
	}
	defer f.Close()

	rep := ConntrackReport{
		Entries: make([]ConntrackEntry, 0, min(limit, 64)),
	}
	if b, err := os.ReadFile(maxPath); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			rep.Max = n
		}
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		rep.Total++
		entry, ok := parseConntrackLine(line)
		if !ok {
			continue
		}
		if !matchConntrack(entry, clientRaw, clientAddr, hasClientAddr, opts.Port, protoFilter) {
			continue
		}
		rep.Matched++
		if len(rep.Entries) < limit {
			rep.Entries = append(rep.Entries, entry)
		} else {
			rep.Truncated = true
		}
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}
	return rep, nil
}

func parseConntrackLine(line string) (ConntrackEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 6 {
		return ConntrackEntry{}, false
	}
	// Standard /proc/net/nf_conntrack format:
	// ipv4 2 tcp 6 431999 ESTABLISHED src=... dst=... sport=... dport=... [packets=N bytes=M] src=... dst=... ... [ASSURED] mark=0 use=1
	e := ConntrackEntry{
		Proto: strings.ToLower(fields[2]),
	}
	if t, err := strconv.Atoi(fields[4]); err == nil {
		e.TimeoutS = t
	}
	idx := 5
	if idx < len(fields) && !strings.Contains(fields[idx], "=") && !strings.HasPrefix(fields[idx], "[") {
		e.State = fields[idx]
		idx++
	}
	inReply := false
	for ; idx < len(fields); idx++ {
		tok := fields[idx]
		if tok == "[ASSURED]" {
			e.Assured = true
			continue
		}
		if tok == "[UNREPLIED]" {
			e.Unreplied = true
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		switch k {
		case "src":
			if e.OrigSrc == "" {
				e.OrigSrc = v
			} else if e.ReplySrc == "" {
				inReply = true
				e.ReplySrc = v
			}
		case "dst":
			if !inReply && e.OrigDst == "" {
				e.OrigDst = v
			} else if e.ReplyDst == "" {
				e.ReplyDst = v
			}
		case "sport":
			if !inReply && e.OrigSport == 0 {
				e.OrigSport, _ = strconv.Atoi(v)
			}
		case "dport":
			if !inReply && e.OrigDport == 0 {
				e.OrigDport, _ = strconv.Atoi(v)
			}
		case "packets":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				e.Packets += n
			}
		case "bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				e.Bytes += n
			}
		case "mark":
			e.Mark = v
		}
	}
	if e.OrigSrc == "" && e.OrigDst == "" {
		return ConntrackEntry{}, false
	}
	return e, true
}

func matchConntrack(e ConntrackEntry, clientRaw string, clientAddr netip.Addr, hasClientAddr bool, port int, protoFilter string) bool {
	if clientRaw != "" {
		if !ipMatches(e.OrigSrc, clientRaw, clientAddr, hasClientAddr) &&
			!ipMatches(e.OrigDst, clientRaw, clientAddr, hasClientAddr) {
			return false
		}
	}
	if port > 0 && e.OrigSport != port && e.OrigDport != port {
		return false
	}
	if protoFilter != "" && protoFilter != "all" {
		if protoFilter == "icmp" {
			if e.Proto != "icmp" && e.Proto != "icmpv6" {
				return false
			}
		} else if e.Proto != protoFilter {
			return false
		}
	}
	return true
}

var allowedLogFiles = map[string]string{
	"init":   "init.log",
	"daemon": "daemon.log",
}

const secretFieldPattern = `cookie|set-cookie|password|passwd|pwd|secret|token|ha[_-]?token|ai[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?(?:secret|id|token)|client[_-]?secret|api[_-]?key|x-api-key|x-auth-token|x-ha-token|access[_-]?key|secret[_-]?key|private[_-]?key|passphrase|wpa[_-]?passphrase|wpa[_-]?psk|psk|pre[_-]?shared[_-]?key|sae[_-]?password|pppoe[_-]?(?:pass(?:word|wd)?|pwd|secret|chap|pap)|ppp[_-]?(?:pass(?:word|wd)?|pwd|secret)|wifi[_-]?(?:pass(?:word|wd)?|pwd|key|psk|secret)|wlan[_-]?(?:pass(?:word|wd)?|pwd|key|psk|secret)|chap[_-]?secret|pap[_-]?secret`

var (
	reAuthHeader   = regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(?:(bearer|basic|digest|token)\s+)?([^\s"',;]+)`)
	reCookieHeader = regexp.MustCompile(`(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n"]+)`)
	reBearerSecret = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"',;]+)`)
	reJSONSecret   = regexp.MustCompile(`(?i)("(?:authorization|` + secretFieldPattern + `)"\s*:\s*")((?:\\.|[^"\\])*)(")`)
	reKVSecret     = regexp.MustCompile(`(?i)\b(` + secretFieldPattern + `)(\s*[:=]\s*)(?:"((?:\\.|[^"\\])+)"|'([^']+)'|([^\s"',;&]+))`)
	reQuerySecret  = regexp.MustCompile(`(?i)([?&](?:token|key|secret|password|passwd|auth|sig|signature|access_token|refresh_token|api_key|apikey|cookie|session_id|passphrase|psk)=)([^&\s"',;]+)`)
	reURLUserInfo  = regexp.MustCompile(`(?i)(https?://)([^/\s:@]+:[^/\s@]+@)`)
	reTelegramBot  = regexp.MustCompile(`(/bot)([0-9]+:[A-Za-z0-9_-]{10,})(/)`)
	reSSHPubKey    = regexp.MustCompile(`(?i)\b((?:ssh-(?:ed25519|rsa|ecdsa|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)\s+)([^\s"',;]+)`)
	reDropbearFP   = regexp.MustCompile(`(?i)(sha1!!\s*)([^\s"',;]+)`)
	reSSHSHA256FP  = regexp.MustCompile(`(?i)\b(SHA256:)([A-Za-z0-9+/=_-]{16,})`)

	reWarnErrorLine = regexp.MustCompile(`(?i)(?:^|[^a-z])(warn(?:ing)?|error|fail(?:ed|ure|ing)?|panic|oom|timeout|timed\s+out|refused|denied|err)(?:$|[^a-z])`)
	reISOTimestamp  = regexp.MustCompile(`\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b`)
	reGoTimestamp   = regexp.MustCompile(`\b(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\b`)
)

// ScrubSecrets redacts bearer/auth headers, cookies, HA/AI/API tokens,
// PPPoE/Wi-Fi secrets, JSON-quoted secret fields, URL userinfo, sensitive query
// parameters, Telegram bot paths, SSH public keys, and Dropbear/SHA256 fingerprints.
func ScrubSecrets(line string) string {
	if line == "" {
		return line
	}
	s := line
	low := strings.ToLower(line)
	hasColon := strings.IndexByte(line, ':') >= 0
	hasEq := strings.IndexByte(line, '=') >= 0
	hasKVSecret := (hasColon || hasEq) && containsAnySubstring(low,
		"auth", "cookie", "pass", "pwd", "secret", "token", "key", "psk", "session", "chap", "pap",
	)
	if hasKVSecret && strings.IndexByte(line, '"') >= 0 && hasColon {
		s = reJSONSecret.ReplaceAllString(s, `${1}[REDACTED]${3}`)
	}
	if (hasColon || hasEq) && strings.Contains(low, "auth") {
		s = reAuthHeader.ReplaceAllStringFunc(s, func(m string) string {
			sub := reAuthHeader.FindStringSubmatch(m)
			if len(sub) < 4 {
				return m
			}
			if sub[2] != "" {
				return sub[1] + sub[2] + " [REDACTED]"
			}
			return sub[1] + "[REDACTED]"
		})
	}
	if hasColon && strings.Contains(low, "cookie") {
		s = reCookieHeader.ReplaceAllString(s, "${1}[REDACTED]")
	}
	if strings.Contains(low, "bearer") {
		s = reBearerSecret.ReplaceAllString(s, "${1}[REDACTED]")
	}
	if hasKVSecret {
		s = reKVSecret.ReplaceAllString(s, "${1}${2}[REDACTED]")
	}
	if hasEq && (strings.IndexByte(line, '?') >= 0 || strings.IndexByte(line, '&') >= 0) {
		s = reQuerySecret.ReplaceAllString(s, "${1}[REDACTED]")
	}
	if hasColon && strings.IndexByte(line, '@') >= 0 && strings.Contains(low, "://") {
		s = reURLUserInfo.ReplaceAllString(s, "${1}[REDACTED]@")
	}
	if strings.Contains(low, "/bot") {
		s = reTelegramBot.ReplaceAllString(s, "${1}[REDACTED]${3}")
	}
	if strings.Contains(low, "ssh-") || strings.Contains(low, "ecdsa-") {
		s = reSSHPubKey.ReplaceAllString(s, "${1}[REDACTED]")
	}
	if strings.Contains(low, "sha1!!") {
		s = reDropbearFP.ReplaceAllString(s, "${1}[REDACTED]")
	}
	if hasColon && strings.Contains(low, "sha256:") {
		s = reSSHSHA256FP.ReplaceAllString(s, "${1}[REDACTED]")
	}
	return s
}

func containsAnySubstring(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func scrubSecretLine(line string) string {
	return ScrubSecrets(line)
}

func normalizeLogLevel(level string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "all":
		return "", nil
	case "warn_error":
		return "warn_error", nil
	default:
		return "", fmt.Errorf("netcap: unsupported log level %q", level)
	}
}

func logCutoff(sinceMinutes int, now time.Time) time.Time {
	if sinceMinutes <= 0 {
		return time.Time{}
	}
	if now.IsZero() {
		now = time.Now()
	}
	return now.Add(-time.Duration(sinceMinutes) * time.Minute)
}

// parseLogTimestamp extracts the first ISO/RFC3339 or standard Go log timestamp
// from line. Returns (ts, true) when found; lines without parseable timestamps
// return (_, false) so callers keep them during SinceMinutes filtering.
func parseLogTimestamp(line string, loc *time.Location) (time.Time, bool) {
	if loc == nil {
		loc = time.Local
	}
	if m := reISOTimestamp.FindString(line); m != "" {
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05-0700",
			"2006-01-02 15:04:05-0700",
			"2006-01-02 15:04:05Z07:00",
		} {
			if ts, err := time.Parse(layout, m); err == nil {
				return ts, true
			}
		}
		for _, layout := range []string{
			"2006-01-02T15:04:05.999999999",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05",
		} {
			if ts, err := time.ParseInLocation(layout, m, loc); err == nil {
				return ts, true
			}
		}
	}
	if m := reGoTimestamp.FindString(line); m != "" {
		for _, layout := range []string{
			"2006/01/02 15:04:05.999999999",
			"2006/01/02 15:04:05",
		} {
			if ts, err := time.ParseInLocation(layout, m, loc); err == nil {
				return ts, true
			}
		}
	}
	return time.Time{}, false
}

func matchesLogTime(line string, cutoff time.Time) bool {
	if cutoff.IsZero() {
		return true
	}
	ts, ok := parseLogTimestamp(line, cutoff.Location())
	if !ok {
		return true
	}
	return !ts.Before(cutoff)
}

func matchesWarnError(line string) bool {
	return reWarnErrorLine.MatchString(line)
}

// TailLogs reads the bounded tail of one allowlisted tmpfs log file under
// <opts.RuntimeDir>/logs/. When SinceMinutes > 0, lines with parseable
// ISO/RFC3339 or Go log timestamps older than the cutoff are skipped; lines
// without parseable timestamps are retained if they pass Level and Contains.
func TailLogs(opts LogTailOpts) (LogTailReport, error) {
	source := strings.ToLower(strings.TrimSpace(opts.Source))
	fileName, ok := allowedLogFiles[source]
	if !ok {
		return LogTailReport{}, fmt.Errorf("netcap: unsupported log source %q", opts.Source)
	}
	level, err := normalizeLogLevel(opts.Level)
	if err != nil {
		return LogTailReport{}, err
	}
	runtimeDir := strings.TrimSpace(opts.RuntimeDir)
	if runtimeDir == "" {
		runtimeDir = "/var/run/zteplus"
	}
	maxLines := opts.Lines
	if maxLines <= 0 {
		maxLines = defaultLogTailLines
	}
	if maxLines > maxLogTailLines {
		maxLines = maxLogTailLines
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultLogMaxBytes
	}
	if maxBytes > maxLogMaxBytes {
		maxBytes = maxLogMaxBytes
	}

	fullPath := filepath.Join(runtimeDir, "logs", fileName)
	rep := LogTailReport{
		Source: source,
		File:   fileName,
		Lines:  []string{},
	}

	f, err := os.Open(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return rep, nil
		}
		return LogTailReport{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return LogTailReport{}, err
	}
	if !st.Mode().IsRegular() {
		return LogTailReport{}, fmt.Errorf("netcap: log %q is not a regular file", fileName)
	}
	rep.Exists = true
	rep.SizeBytes = st.Size()

	startOff := int64(0)
	if st.Size() > maxBytes {
		startOff = st.Size() - maxBytes
		rep.Truncated = true
		if _, err := f.Seek(startOff, io.SeekStart); err != nil {
			return LogTailReport{}, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return LogTailReport{}, err
	}
	if startOff > 0 {
		// Drop the partial first line after seeking mid-file.
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			data = data[idx+1:]
		}
	}

	rawLines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if len(data) == 0 {
		rawLines = nil
	}
	cutoff := logCutoff(opts.SinceMinutes, opts.Now)
	needle := strings.ToLower(strings.TrimSpace(opts.Contains))
	matched := make([]string, 0, min(len(rawLines), maxLines))
	for _, l := range rawLines {
		l = strings.TrimRight(l, "\r")
		if opts.ScrubSecrets {
			l = scrubSecretLine(l)
		}
		if !matchesLogTime(l, cutoff) {
			continue
		}
		if level == "warn_error" && !matchesWarnError(l) {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(l), needle) {
			continue
		}
		matched = append(matched, l)
	}
	if len(matched) > maxLines {
		matched = matched[len(matched)-maxLines:]
		rep.Truncated = true
	}
	rep.Lines = matched
	return rep, nil
}
