package netcap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultConntrackTopN       = 10
	maxConntrackTopN           = 20
	maxTrackedConntrackClients = 1024
	maxTrackedConntrackPorts   = 1024
	maxTrackedConntrackStates  = 32

	maxKernelLogBytes   = 512 << 10
	maxKernelHighlights = 15

	defaultProcRoot       = "/proc"
	defaultProcessRSSLim  = 12
	defaultProcessCPULim  = 10
	maxProcessLimit       = 25
	maxProcStatusReadSize = 16 << 10

	maxNetInspectBytes   = 64 << 10
	maxNetInspectLines   = 128
	maxIPv6NeighGroups   = 128
	maxIPv6AddrsPerGroup = 8
)

var defaultBootLogPaths = []string{
	"/var/log/ssh-boot.log",
	"/var/log/zteplus-boot.log",
}

var (
	reKernelWarnError = regexp.MustCompile(`(?i)(?:link is down|link is up|killed process|out of memory|i/o error|read-only|bad block|call trace|deauth|disassoc|disconnect|(?:^|[^a-z])(?:oom|dfs|radar|usb|ecc|ffe|npu|warn(?:ing)?|error|err|fail(?:ed|ure|ing)?|panic|timeout|refused|denied)(?:$|[^a-z]))`)
	reKernelHighlight = regexp.MustCompile(`(?i)(?:link is down|link is up|killed process|out of memory|i/o error|read-only|bad block|call trace|deauth|disassoc|disconnect|(?:^|[^a-z])(?:oom|dfs|radar|usb|ecc|mtd|ffe|npu|panic)(?:$|[^a-z]))`)
)

// ConntrackSummarySnapshot performs a single-pass streaming aggregation over
// /proc/net/nf_conntrack (or opts.ProcPath) with strictly bounded maps.
func ConntrackSummarySnapshot(opts ConntrackSummaryOpts) (ConntrackSummary, error) {
	procPath := strings.TrimSpace(opts.ProcPath)
	if procPath == "" {
		procPath = defaultConntrackProcPath
	}
	maxPath := strings.TrimSpace(opts.MaxPath)
	if maxPath == "" {
		maxPath = defaultConntrackMaxPath
	}
	topN := opts.TopN
	if topN <= 0 {
		topN = defaultConntrackTopN
	}
	if topN > maxConntrackTopN {
		topN = maxConntrackTopN
	}

	f, err := os.Open(procPath)
	if err != nil {
		return ConntrackSummary{}, err
	}
	defer f.Close()

	sum := ConntrackSummary{
		ByProto:     map[string]int{},
		ByState:     map[string]int{},
		TopClients:  []ConntrackClientRank{},
		TopDstPorts: []ConntrackPortRank{},
	}
	if b, err := os.ReadFile(maxPath); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			sum.Max = n
		}
	}

	type portKey struct {
		proto string
		port  int
	}
	type ctTuple4 struct {
		src, dst     netip.Addr
		sport, dport uint16
		proto        string
		hasDst       bool
	}
	type ctTuple6 struct {
		src, dst     netip.Addr
		sport, dport uint16
		proto        string
		hasDst       bool
	}
	type ctSeenEntry struct {
		replied bool
		isWAN   bool
	}
	clients := make(map[string]*ConntrackClientRank, 64)
	dstPorts := make(map[portKey]int, 64)
	seen4 := make(map[ctTuple4]ctSeenEntry, 128)
	var seen6 map[ctTuple6]ctSeenEntry

	upgradeSeen := func(prev ctSeenEntry, e ConntrackEntry, proto string, isWAN bool) ctSeenEntry {
		if !prev.replied && !e.Unreplied {
			prev.replied = true
			if sum.UnrepliedCount > 0 {
				sum.UnrepliedCount--
			}
			if n := sum.ByState["UNREPLIED"]; n <= 1 {
				delete(sum.ByState, "UNREPLIED")
			} else {
				sum.ByState["UNREPLIED"] = n - 1
			}
			if e.OrigSrc != "" {
				if c := clients[e.OrigSrc]; c != nil && c.Unreplied > 0 {
					c.Unreplied--
				}
			}
		}
		if !prev.isWAN && isWAN {
			prev.isWAN = true
			if e.OrigSrc != "" {
				if c := clients[e.OrigSrc]; c != nil {
					c.WAN++
				}
			}
			if e.OrigDport > 0 && (proto == "tcp" || proto == "udp") {
				pk := portKey{proto: proto, port: e.OrigDport}
				if _, exists := dstPorts[pk]; exists || len(dstPorts) < maxTrackedConntrackPorts {
					dstPorts[pk]++
				}
			}
		}
		return prev
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		e, ok := parseConntrackLine(line)
		if !ok {
			sum.Total++
			sum.ByProto["other"]++
			continue
		}

		// Skip expiring (timeout=0) and closed/TIME_WAIT teardown states matching netmon.go.
		stateUpper := strings.ToUpper(e.State)
		if e.TimeoutS == 0 || stateUpper == "CLOSE" || stateUpper == "TIME_WAIT" {
			continue
		}
		proto := normalizeConntrackProto(e.Proto)
		srcAddr, srcErr := netip.ParseAddr(e.OrigSrc)
		srcOK := srcErr == nil
		dstAddr, dstErr := netip.ParseAddr(e.OrigDst)
		dstOK := dstErr == nil
		replySrcAddr, replySrcErr := netip.ParseAddr(e.ReplySrc)
		replySrcOK := replySrcErr == nil
		isWAN := !e.Unreplied && dstOK && isExternalWANIPAddr(dstAddr) && (!replySrcOK || isExternalWANIPAddr(replySrcAddr))
		if srcOK {
			srcAddr = srcAddr.Unmap()
			if dstOK {
				dstAddr = dstAddr.Unmap()
			}
			sp, dp := uint16(e.OrigSport), uint16(e.OrigDport)
			if (e.Proto == "icmp" || e.Proto == "icmpv6") && sp == 0 && dp == 0 {
				sp, dp = parseICMPDedupKey(line)
			}
			if srcAddr.Is4() && (!dstOK || dstAddr.Is4()) {
				k := ctTuple4{src: srcAddr, dst: dstAddr, sport: sp, dport: dp, proto: e.Proto, hasDst: dstOK}
				if prev, dup := seen4[k]; dup {
					seen4[k] = upgradeSeen(prev, e, proto, isWAN)
					continue
				}
				seen4[k] = ctSeenEntry{replied: !e.Unreplied, isWAN: isWAN}
			} else {
				if seen6 == nil {
					seen6 = make(map[ctTuple6]ctSeenEntry, 32)
				}
				k := ctTuple6{src: srcAddr, dst: dstAddr, sport: sp, dport: dp, proto: e.Proto, hasDst: dstOK}
				if prev, dup := seen6[k]; dup {
					seen6[k] = upgradeSeen(prev, e, proto, isWAN)
					continue
				}
				seen6[k] = ctSeenEntry{replied: !e.Unreplied, isWAN: isWAN}
			}
		}

		sum.Total++
		sum.ByProto[proto]++

		if stateUpper != "" {
			addBoundedCount(sum.ByState, stateUpper, maxTrackedConntrackStates)
		}
		if e.Assured {
			addBoundedCount(sum.ByState, "ASSURED", maxTrackedConntrackStates)
		}
		if e.Unreplied {
			sum.UnrepliedCount++
			addBoundedCount(sum.ByState, "UNREPLIED", maxTrackedConntrackStates)
		}
		if e.OrigSrc != "" {
			c, exists := clients[e.OrigSrc]
			if !exists && len(clients) < maxTrackedConntrackClients {
				c = &ConntrackClientRank{IP: e.OrigSrc}
				clients[e.OrigSrc] = c
			}
			if c != nil {
				c.Total++
				switch proto {
				case "tcp":
					c.TCP++
				case "udp":
					c.UDP++
				}
				if isWAN {
					c.WAN++
				}
				if e.Unreplied {
					c.Unreplied++
				}
			}
		}

		if isWAN && e.OrigDport > 0 && (proto == "tcp" || proto == "udp") {
			pk := portKey{proto: proto, port: e.OrigDport}
			if _, exists := dstPorts[pk]; exists || len(dstPorts) < maxTrackedConntrackPorts {
				dstPorts[pk]++
			}
		}
	}
	if err := sc.Err(); err != nil {
		return sum, err
	}

	pctTotal := sum.Total
	countPath := filepath.Join(filepath.Dir(maxPath), "nf_conntrack_count")
	if b, err := os.ReadFile(countPath); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n >= 0 {
			pctTotal = n
		}
	}
	if sum.Max > 0 && pctTotal > 0 {
		sum.Percent = math.Round(float64(pctTotal)*10000/float64(sum.Max)) / 100
	}

	if len(clients) > 0 {
		ranked := make([]ConntrackClientRank, 0, len(clients))
		for _, c := range clients {
			ranked = append(ranked, *c)
		}
		sort.Slice(ranked, func(i, j int) bool {
			if ranked[i].Total != ranked[j].Total {
				return ranked[i].Total > ranked[j].Total
			}
			if ranked[i].WAN != ranked[j].WAN {
				return ranked[i].WAN > ranked[j].WAN
			}
			return ranked[i].IP < ranked[j].IP
		})
		if len(ranked) > topN {
			ranked = ranked[:topN]
		}
		sum.TopClients = ranked
	}

	if len(dstPorts) > 0 {
		ranked := make([]ConntrackPortRank, 0, len(dstPorts))
		for k, cnt := range dstPorts {
			ranked = append(ranked, ConntrackPortRank{
				Proto: k.proto,
				Port:  k.port,
				Count: cnt,
			})
		}
		sort.Slice(ranked, func(i, j int) bool {
			if ranked[i].Count != ranked[j].Count {
				return ranked[i].Count > ranked[j].Count
			}
			if ranked[i].Proto != ranked[j].Proto {
				return ranked[i].Proto < ranked[j].Proto
			}
			return ranked[i].Port < ranked[j].Port
		})
		if len(ranked) > topN {
			ranked = ranked[:topN]
		}
		sum.TopDstPorts = ranked
	}

	return sum, nil
}

func normalizeConntrackProto(proto string) string {
	switch proto {
	case "tcp":
		return "tcp"
	case "udp":
		return "udp"
	case "icmp", "icmpv6":
		return "icmp"
	default:
		return "other"
	}
}

func addBoundedCount(m map[string]int, key string, limit int) {
	if _, exists := m[key]; exists || len(m) < limit {
		m[key]++
		return
	}
	m["OTHER"]++
}

func parseICMPDedupKey(line string) (id, typeCode uint16) {
	var icmpType, icmpCode uint8
	seenSrc := false
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "src=") {
			if seenSrc {
				break
			}
			seenSrc = true
			continue
		}
		if !seenSrc {
			continue
		}
		if v, ok := strings.CutPrefix(f, "type="); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 255 {
				icmpType = uint8(n)
			}
		} else if v, ok := strings.CutPrefix(f, "code="); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 255 {
				icmpCode = uint8(n)
			}
		} else if v, ok := strings.CutPrefix(f, "id="); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 65535 {
				id = uint16(n)
			}
		}
	}
	return id, uint16(icmpType)<<8 | uint16(icmpCode)
}

func isExternalWANIPAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	if a.Is4() && a.As4()[0] == 0 {
		return false
	}
	return true
}

func isExternalWANIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return isExternalWANIPAddr(addr)
}

// ReadKernelLogs runs "dmesg" via runner with a hard 512 KiB tail cap,
// unconditionally scrubs secrets (including SSH pubkeys and fingerprints),
// applies optional Contains/Level/SinceMinutes filters, and emits up to 15
// critical hardware/OOM/link/Wi-Fi/FFE highlights.
func ReadKernelLogs(ctx context.Context, runner CmdRunner, opts LogTailOpts) (LogTailReport, error) {
	level, err := normalizeLogLevel(opts.Level)
	if err != nil {
		return LogTailReport{}, err
	}
	if runner == nil {
		runner = defaultCmdRunner{}
	}
	maxLines := opts.Lines
	if maxLines <= 0 {
		maxLines = defaultLogTailLines
	}
	if maxLines > maxLogTailLines {
		maxLines = maxLogTailLines
	}
	byteCap := int64(maxKernelLogBytes)
	if opts.MaxBytes > 0 && opts.MaxBytes < byteCap {
		byteCap = opts.MaxBytes
	}

	rep := LogTailReport{
		Source: "kernel",
		File:   "dmesg",
		Lines:  []string{},
	}

	stdout, stderr, err := runner.Run(ctx, "dmesg")
	if err != nil && len(stdout) == 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			return rep, err
		}
		return rep, fmt.Errorf("netcap: dmesg failed: %s: %w", ScrubSecrets(msg), err)
	}

	rep.Exists = true
	rep.SizeBytes = int64(len(stdout))
	data := stdout
	if int64(len(data)) > byteCap {
		data = data[int64(len(data))-byteCap:]
		rep.Truncated = true
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			data = data[idx+1:]
		}
	}

	rawLines := splitLogLines(data)
	cutoff := logCutoff(opts.SinceMinutes, opts.Now)
	needle := strings.ToLower(strings.TrimSpace(opts.Contains))

	matched := make([]string, 0, min(len(rawLines), maxLines))
	highlights := make([]string, 0, maxKernelHighlights)
	for _, l := range rawLines {
		l = ScrubSecrets(strings.TrimRight(l, "\r"))
		if reKernelHighlight.MatchString(l) {
			highlights = append(highlights, l)
		}
		if !matchesLogTime(l, cutoff) {
			continue
		}
		if level == "warn_error" && !reKernelWarnError.MatchString(l) {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(l), needle) {
			continue
		}
		matched = append(matched, l)
	}
	if len(highlights) > maxKernelHighlights {
		highlights = highlights[len(highlights)-maxKernelHighlights:]
	}
	if len(matched) > maxLines {
		matched = matched[len(matched)-maxLines:]
		rep.Truncated = true
	}
	rep.Lines = matched
	if len(highlights) > 0 {
		rep.Highlights = highlights
	}
	return rep, nil
}

// ReadBootLogs reads and combines bounded tails of /var/log/ssh-boot.log and
// /var/log/zteplus-boot.log (or opts.Paths), tagging each line with its source
// basename and unconditionally scrubbing secrets.
func ReadBootLogs(opts BootLogOpts) (LogTailReport, error) {
	level, err := normalizeLogLevel(opts.Level)
	if err != nil {
		return LogTailReport{}, err
	}
	paths := opts.Paths
	if len(paths) == 0 {
		paths = defaultBootLogPaths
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

	cutoff := logCutoff(opts.SinceMinutes, opts.Now)
	needle := strings.ToLower(strings.TrimSpace(opts.Contains))

	type bootChunk struct {
		lines []string
	}
	rep := LogTailReport{
		Source: "boot",
		Lines:  []string{},
	}
	existingNames := make([]string, 0, len(paths))
	allNames := make([]string, 0, len(paths))
	chunks := make([]bootChunk, 0, len(paths))
	totalLines := 0

	for _, p := range paths {
		cleanPath := strings.TrimSpace(p)
		if cleanPath == "" {
			continue
		}
		base := filepath.Base(cleanPath)
		allNames = append(allNames, base)

		data, size, trunc, exists, err := readBoundedTailFile(cleanPath, maxBytes)
		if err != nil {
			return LogTailReport{}, fmt.Errorf("netcap: boot log %q: %w", base, err)
		}
		if !exists {
			continue
		}
		rep.Exists = true
		rep.SizeBytes += size
		if trunc {
			rep.Truncated = true
		}
		existingNames = append(existingNames, base)

		rawLines := splitLogLines(data)
		filtered := make([]string, 0, len(rawLines))
		for _, l := range rawLines {
			l = ScrubSecrets(strings.TrimRight(l, "\r"))
			if !matchesLogTime(l, cutoff) {
				continue
			}
			if level == "warn_error" && !matchesWarnError(l) {
				continue
			}
			if needle != "" && !strings.Contains(strings.ToLower(l), needle) {
				continue
			}
			filtered = append(filtered, "["+base+"] "+l)
		}
		if len(filtered) > 0 {
			chunks = append(chunks, bootChunk{lines: filtered})
			totalLines += len(filtered)
		}
	}

	if len(existingNames) > 0 {
		rep.File = strings.Join(existingNames, ",")
	} else {
		rep.File = strings.Join(allNames, ",")
	}

	if totalLines == 0 {
		return rep, nil
	}
	if totalLines <= maxLines {
		combined := make([]string, 0, totalLines)
		for _, ch := range chunks {
			combined = append(combined, ch.lines...)
		}
		rep.Lines = combined
		return rep, nil
	}

	// Fair tail allocation prevents one verbose boot log from evicting another.
	rep.Truncated = true
	alloc := make([]int, len(chunks))
	remaining := maxLines
	for {
		active := 0
		for i, ch := range chunks {
			if alloc[i] < len(ch.lines) {
				active++
			}
		}
		if active == 0 || remaining == 0 {
			break
		}
		share := remaining / active
		if share == 0 {
			share = 1
		}
		progressed := false
		for i, ch := range chunks {
			if remaining == 0 {
				break
			}
			left := len(ch.lines) - alloc[i]
			if left <= 0 {
				continue
			}
			take := min(share, left, remaining)
			alloc[i] += take
			remaining -= take
			progressed = true
		}
		if !progressed {
			break
		}
	}

	combined := make([]string, 0, maxLines)
	for i, ch := range chunks {
		if alloc[i] == 0 {
			continue
		}
		start := len(ch.lines) - alloc[i]
		combined = append(combined, ch.lines[start:]...)
	}
	rep.Lines = combined
	return rep, nil
}

func readBoundedTailFile(path string, maxBytes int64) (data []byte, size int64, truncated, exists bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, false, false, nil
		}
		return nil, 0, false, false, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, 0, false, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, 0, false, false, errors.New("not a regular file")
	}
	size = st.Size()
	startOff := int64(0)
	if size > maxBytes {
		startOff = size - maxBytes
		truncated = true
		if _, err := f.Seek(startOff, io.SeekStart); err != nil {
			return nil, 0, false, false, err
		}
	}
	data, err = io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, 0, false, false, err
	}
	if startOff > 0 {
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			data = data[idx+1:]
		}
	}
	return data, size, truncated, true, nil
}

func splitLogLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	trimmed := strings.TrimRight(string(data), "\r\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

// ProcessTopSnapshot scans /proc (or opts.ProcRoot) reading ONLY
// /proc/<pid>/stat and /proc/<pid>/status. It never reads cmdline or environ.
func ProcessTopSnapshot(opts ProcessTopOpts) (ProcessTopReport, error) {
	procRoot := strings.TrimSpace(opts.ProcRoot)
	if procRoot == "" {
		procRoot = defaultProcRoot
	}
	rssLim := opts.RSSLimit
	if rssLim <= 0 {
		rssLim = defaultProcessRSSLim
	}
	if rssLim > maxProcessLimit {
		rssLim = maxProcessLimit
	}
	cpuLim := opts.CPULimit
	if cpuLim <= 0 {
		cpuLim = defaultProcessCPULim
	}
	if cpuLim > maxProcessLimit {
		cpuLim = maxProcessLimit
	}

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return ProcessTopReport{}, err
	}

	rep := ProcessTopReport{
		TopByRSS: make([]ProcessEntry, 0, rssLim),
		TopByCPU: make([]ProcessEntry, 0, cpuLim),
	}

	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		name := de.Name()
		if !isASCIIUnsigned(name) {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		procDir := filepath.Join(procRoot, name)
		pe, ok := readProcessEntry(pid, procDir)
		if !ok {
			continue
		}
		rep.TotalProcesses++
		rep.TopByRSS = insertTopProcess(rep.TopByRSS, pe, rssLim, func(a, b ProcessEntry) bool {
			if a.RSSBytes != b.RSSBytes {
				return a.RSSBytes > b.RSSBytes
			}
			if a.CPUTicks != b.CPUTicks {
				return a.CPUTicks > b.CPUTicks
			}
			return a.PID < b.PID
		})
		rep.TopByCPU = insertTopProcess(rep.TopByCPU, pe, cpuLim, func(a, b ProcessEntry) bool {
			if a.CPUTicks != b.CPUTicks {
				return a.CPUTicks > b.CPUTicks
			}
			if a.RSSBytes != b.RSSBytes {
				return a.RSSBytes > b.RSSBytes
			}
			return a.PID < b.PID
		})
	}
	return rep, nil
}

func isASCIIUnsigned(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// readProcessEntry reads strictly /proc/<pid>/stat and /proc/<pid>/status only.
func readProcessEntry(pid int, procDir string) (ProcessEntry, bool) {
	pe := ProcessEntry{PID: pid}
	hasData := false

	if b, err := readBoundedSmallFile(filepath.Join(procDir, "stat"), maxProcStatusReadSize); err == nil {
		if parseProcStat(string(b), &pe) {
			hasData = true
		}
	}
	if b, err := readBoundedSmallFile(filepath.Join(procDir, "status"), maxProcStatusReadSize); err == nil {
		if parseProcStatus(string(b), &pe) {
			hasData = true
		}
	}
	if !hasData {
		return ProcessEntry{}, false
	}
	return pe, true
}

func readBoundedSmallFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func parseProcStat(raw string, pe *ProcessEntry) bool {
	open := strings.IndexByte(raw, '(')
	closeIdx := strings.LastIndexByte(raw, ')')
	if open < 0 || closeIdx <= open || closeIdx+2 >= len(raw) {
		return false
	}
	pe.Comm = strings.TrimSpace(raw[open+1 : closeIdx])
	rest := strings.Fields(raw[closeIdx+2:])
	if len(rest) == 0 {
		return false
	}
	pe.State = rest[0]
	// Linux /proc/<pid>/stat field N maps to rest[N-3]: utime=14 (11), stime=15 (12), num_threads=20 (17).
	if len(rest) > 12 {
		utime, _ := strconv.ParseUint(rest[11], 10, 64)
		stime, _ := strconv.ParseUint(rest[12], 10, 64)
		pe.CPUTicks = utime + stime
	}
	if len(rest) > 17 {
		if thr, err := strconv.Atoi(rest[17]); err == nil && thr > 0 {
			pe.Threads = thr
		}
	}
	return true
}

func parseProcStatus(raw string, pe *ProcessEntry) bool {
	found := false
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Name":
			found = true
			if pe.Comm == "" {
				pe.Comm = v
			}
		case "State":
			found = true
			if pe.State == "" && v != "" {
				if tok, _, _ := strings.Cut(v, " "); tok != "" {
					pe.State = tok
				}
			}
		case "VmRSS":
			found = true
			if n, ok := parseProcMemBytes(v); ok {
				pe.RSSBytes = n
			}
		case "Threads":
			found = true
			if thr, err := strconv.Atoi(v); err == nil && thr > 0 {
				pe.Threads = thr
			}
		}
	}
	return found
}

func parseProcMemBytes(val string) (uint64, bool) {
	fields := strings.Fields(val)
	if len(fields) == 0 {
		return 0, false
	}
	n, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}
	unit := "kb"
	if len(fields) >= 2 {
		unit = strings.ToLower(fields[1])
	}
	switch unit {
	case "b":
		return n, true
	case "kb", "kib":
		return n * 1024, true
	case "mb", "mib":
		return n * 1024 * 1024, true
	default:
		return n * 1024, true
	}
}

func insertTopProcess(top []ProcessEntry, candidate ProcessEntry, limit int, better func(a, b ProcessEntry) bool) []ProcessEntry {
	if limit <= 0 {
		return top
	}
	if len(top) == limit && !better(candidate, top[limit-1]) {
		return top
	}
	pos := len(top)
	for i := range top {
		if better(candidate, top[i]) {
			pos = i
			break
		}
	}
	if len(top) < limit {
		top = append(top, ProcessEntry{})
	}
	copy(top[pos+1:], top[pos:len(top)-1])
	top[pos] = candidate
	return top
}

// NetworkInspectSnapshot collects bounded read-only iproute2 routing, policy-rule,
// optional table 90, and grouped global/ULA IPv6 neighbor snapshots.
func NetworkInspectSnapshot(ctx context.Context, runner CmdRunner) (NetworkInspectReport, error) {
	if runner == nil {
		runner = defaultCmdRunner{}
	}
	rep := NetworkInspectReport{
		IPv4Routes:    []string{},
		IPv6Routes:    []string{},
		IPv4Rules:     []string{},
		IPv6Neighbors: []IPv6NeighborGroup{},
	}

	runSection := func(label string, args ...string) ([]string, bool, error) {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		stdout, stderr, err := runner.Run(ctx, "ip", args...)
		if err != nil {
			msg := strings.TrimSpace(string(stderr))
			if msg == "" {
				msg = err.Error()
			}
			return nil, false, fmt.Errorf("%s: %s", label, msg)
		}
		lines, trunc := boundedLines(stdout, maxNetInspectBytes, maxNetInspectLines)
		return lines, trunc, nil
	}

	if lines, trunc, err := runSection("ip -4 route", "-4", "route"); err != nil {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		rep.Errors = append(rep.Errors, err.Error())
	} else {
		rep.IPv4Routes = lines
		if trunc {
			rep.Truncated = true
		}
	}

	if lines, trunc, err := runSection("ip -6 route", "-6", "route"); err != nil {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		rep.Errors = append(rep.Errors, err.Error())
	} else {
		rep.IPv6Routes = lines
		if trunc {
			rep.Truncated = true
		}
	}

	if lines, trunc, err := runSection("ip -4 rule", "-4", "rule"); err != nil {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		rep.Errors = append(rep.Errors, err.Error())
	} else {
		rep.IPv4Rules = lines
		if trunc {
			rep.Truncated = true
		}
	}

	if err := ctx.Err(); err != nil {
		return rep, err
	}
	t90Out, t90ErrOut, t90Err := runner.Run(ctx, "ip", "-4", "route", "show", "table", "90")
	if t90Err != nil {
		if !isMissingRouteTableErr(t90ErrOut, t90Err) {
			msg := strings.TrimSpace(string(t90ErrOut))
			if msg == "" {
				msg = t90Err.Error()
			}
			rep.Errors = append(rep.Errors, "ip -4 route show table 90: "+msg)
		}
	} else if lines, trunc := boundedLines(t90Out, maxNetInspectBytes, maxNetInspectLines); len(lines) > 0 {
		rep.Table90Present = true
		rep.Table90Routes = lines
		if trunc {
			rep.Truncated = true
		}
	}

	if err := ctx.Err(); err != nil {
		return rep, err
	}
	nOut, nErrOut, nErr := runner.Run(ctx, "ip", "-6", "neigh")
	if nErr != nil {
		msg := strings.TrimSpace(string(nErrOut))
		if msg == "" {
			msg = nErr.Error()
		}
		rep.Errors = append(rep.Errors, "ip -6 neigh: "+msg)
	} else {
		if len(nOut) > maxNetInspectBytes {
			nOut = nOut[:maxNetInspectBytes]
			rep.Truncated = true
		}
		groups, trunc := parseIPv6NeighGroups(nOut)
		rep.IPv6Neighbors = groups
		if trunc {
			rep.Truncated = true
		}
	}

	return rep, nil
}

func isMissingRouteTableErr(stderr []byte, err error) bool {
	s := strings.ToLower(string(stderr))
	if s == "" && err != nil {
		s = strings.ToLower(err.Error())
	}
	return strings.Contains(s, "does not exist") ||
		strings.Contains(s, "no such file") ||
		strings.Contains(s, "not found") ||
		strings.Contains(s, "dump terminated") ||
		strings.Contains(s, "invalid argument") ||
		strings.Contains(s, "empty")
}

func boundedLines(raw []byte, maxBytes, maxLines int) ([]string, bool) {
	trunc := false
	if len(raw) > maxBytes {
		raw = raw[:maxBytes]
		trunc = true
	}
	out := make([]string, 0, min(maxLines, 32))
	for _, line := range splitLogLines(raw) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(out) >= maxLines {
			trunc = true
			break
		}
		out = append(out, line)
	}
	return out, trunc
}

func parseIPv6NeighGroups(raw []byte) ([]IPv6NeighborGroup, bool) {
	byMAC := make(map[string][]string, 16)
	trunc := false
	for _, line := range splitLogLines(raw) {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		last := strings.ToUpper(fields[len(fields)-1])
		if last == "FAILED" || last == "INCOMPLETE" {
			continue
		}
		ipRaw := strings.TrimSpace(fields[0])
		if strings.HasPrefix(strings.ToLower(ipRaw), "fe80:") {
			continue
		}
		addr, err := netip.ParseAddr(ipRaw)
		if err != nil || !addr.Is6() ||
			addr.Is4In6() ||
			addr.Zone() != "" ||
			addr.IsLinkLocalUnicast() ||
			addr.IsLinkLocalMulticast() ||
			addr.IsMulticast() ||
			addr.IsLoopback() ||
			addr.IsUnspecified() {
			continue
		}
		mac := ""
		for i := 1; i+1 < len(fields); i++ {
			if strings.EqualFold(fields[i], "lladdr") {
				if hw, err := net.ParseMAC(fields[i+1]); err == nil {
					mac = strings.ToLower(hw.String())
				}
				break
			}
		}
		if mac == "" {
			continue
		}
		addrs, exists := byMAC[mac]
		if !exists && len(byMAC) >= maxIPv6NeighGroups {
			trunc = true
			continue
		}
		canonical := addr.String()
		if slices.Contains(addrs, canonical) {
			continue
		}
		if len(addrs) >= maxIPv6AddrsPerGroup {
			trunc = true
			continue
		}
		byMAC[mac] = append(addrs, canonical)
	}

	groups := make([]IPv6NeighborGroup, 0, len(byMAC))
	for mac, addrs := range byMAC {
		sort.Strings(addrs)
		groups = append(groups, IPv6NeighborGroup{
			MAC:   mac,
			Addrs: addrs,
		})
	}
	sort.Slice(groups, func(i, j int) bool {
		return groups[i].MAC < groups[j].MAC
	})
	return groups, trunc
}
