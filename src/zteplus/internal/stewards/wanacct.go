package stewards

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultConntrackProcPath = "/proc/net/nf_conntrack"
	defaultConntrackAcctPath = "/proc/sys/net/netfilter/nf_conntrack_acct"
	defaultWANFlowLimit      = 16384
)

// ErrWANAccountingUnsupported reports that the kernel has no writable
// nf_conntrack_acct switch, so per-connection WAN accounting cannot start.
var ErrWANAccountingUnsupported = errors.New("nf_conntrack_acct is not available")

// WANAccountingOptions overrides kernel proc paths (tests).
type WANAccountingOptions struct {
	ProcPath string // default /proc/net/nf_conntrack
	AcctPath string // default /proc/sys/net/netfilter/nf_conntrack_acct
	MaxFlows int    // default 16384
}

// WANFlowDelta is one source IP's newly accounted WAN bytes since the last
// scan. TxBytes is the original direction (LAN client upload), RxBytes is the
// reply direction (download to the client).
type WANFlowDelta struct {
	IP      string
	RxBytes uint64
	TxBytes uint64
}

// WANBreakdownStatus is the public state of the optional WAN/LAN split.
type WANBreakdownStatus struct {
	Enabled     bool   `json:"enabled"`
	Supported   bool   `json:"supported"`
	Source      string `json:"source,omitempty"`
	ActiveFlows int    `json:"active_flows,omitempty"`
}

type wanFlowState struct {
	rx   uint64
	tx   uint64
	seen uint32
}

// WANAccounting tracks per-connection byte counters from /proc/net/nf_conntrack
// while nf_conntrack_acct is enabled, accumulating WAN-only deltas per source
// IP. The flow map uses pointer-free keys/values to keep GC scanning low on
// 256 MB routers; entries not seen in a scan are dropped without subtracting
// already-credited bytes.
type WANAccounting struct {
	mu         sync.Mutex
	procPath   string
	acctPath   string
	maxFlows   int
	flows4     map[ctTuple4Key]wanFlowState
	flows6     map[ctTuple6Key]wanFlowState
	gen        uint32
	overflowed bool
	enabled    bool
	supported  bool
	origValue  string
	wroteAcct  bool
	active     int
	lastErr    string
	lastScanAt time.Time
}

// NewWANAccounting creates an idle accountant. Call Probe or Enable before use.
func NewWANAccounting(opts WANAccountingOptions) *WANAccounting {
	w := &WANAccounting{
		procPath: strings.TrimSpace(opts.ProcPath),
		acctPath: strings.TrimSpace(opts.AcctPath),
		maxFlows: opts.MaxFlows,
	}
	if w.procPath == "" {
		w.procPath = defaultConntrackProcPath
	}
	if w.acctPath == "" {
		w.acctPath = defaultConntrackAcctPath
	}
	if w.maxFlows <= 0 {
		w.maxFlows = defaultWANFlowLimit
	}
	return w
}

// Probe checks whether the kernel exposes nf_conntrack_acct.
func (w *WANAccounting) Probe() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.probeLocked()
	return w.supported
}

func (w *WANAccounting) probeLocked() {
	if _, err := os.ReadFile(w.acctPath); err != nil {
		if !w.enabled {
			w.supported = false
		}
		return
	}
	f, err := os.Open(w.procPath)
	if err != nil {
		if !w.enabled {
			w.supported = false
		}
		return
	}
	_ = f.Close()
	w.supported = true
}

// Enabled reports whether accounting is currently active.
func (w *WANAccounting) Enabled() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enabled
}

// Status returns the current toggle state for the console.
func (w *WANAccounting) Status() WANBreakdownStatus {
	if w == nil {
		return WANBreakdownStatus{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled {
		w.probeLocked()
	}
	st := WANBreakdownStatus{
		Enabled:     w.enabled,
		Supported:   w.supported,
		ActiveFlows: w.active,
	}
	if w.enabled {
		st.Source = "conntrack-acct"
	}
	return st
}

// Enable turns on nf_conntrack_acct (memory-only sysctl, restored by Disable
// or reboot) and seeds the flow map from currently active connections so
// pre-existing long-lived flows are never double-counted across toggles or
// daemon restarts.
func (w *WANAccounting) Enable() error {
	if w == nil {
		return ErrWANAccountingUnsupported
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.enabled {
		return nil
	}
	raw, err := os.ReadFile(w.acctPath)
	if err != nil {
		w.supported = false
		w.lastErr = err.Error()
		return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
	}
	pf, err := os.Open(w.procPath)
	if err != nil {
		w.supported = false
		w.lastErr = err.Error()
		return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
	}
	_ = pf.Close()
	w.supported = true
	orig := strings.TrimSpace(string(raw))
	if orig != "1" {
		if err := os.WriteFile(w.acctPath, []byte("1\n"), 0); err != nil {
			w.lastErr = err.Error()
			return fmt.Errorf("enable nf_conntrack_acct: %w", err)
		}
		// Verify the kernel actually accepted the value (sysctl writes can be
		// silently clamped or rejected by modules that do not expose acct).
		check, err := os.ReadFile(w.acctPath)
		if err != nil || strings.TrimSpace(string(check)) != "1" {
			_ = os.WriteFile(w.acctPath, []byte(orig+"\n"), 0)
			if err == nil {
				err = fmt.Errorf("nf_conntrack_acct stayed at %q", strings.TrimSpace(string(check)))
			}
			w.lastErr = err.Error()
			return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
		}
	}
	w.resetLocked()
	if err := w.seedBaselineLocked(); err != nil {
		if orig != "1" {
			_ = os.WriteFile(w.acctPath, []byte(orig+"\n"), 0)
		}
		w.resetLocked()
		w.lastErr = err.Error()
		return fmt.Errorf("%w: %v", ErrWANAccountingUnsupported, err)
	}
	// Disable always restores "0": the kernel default is 0, and if acct was
	// already 1 it is almost certainly a leftover from a previous daemon run
	// (the sysctl is memory-only and survives process restarts, not reboots).
	w.origValue = "0"
	w.wroteAcct = true
	w.enabled = true
	return nil
}

// Disable stops accounting and restores the sysctl value observed before
// Enable. If restoring the sysctl fails, runtime state and flow baselines stay
// intact so a subsequent Disable or Close call retries the restore cleanly.
// Already accumulated ledger bytes are intentionally left untouched.
func (w *WANAccounting) Disable() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled && !w.wroteAcct {
		return nil
	}
	if w.wroteAcct {
		val := w.origValue
		if val == "" {
			val = "0"
		}
		if err := os.WriteFile(w.acctPath, []byte(val+"\n"), 0); err != nil {
			w.lastErr = err.Error()
			return fmt.Errorf("restore nf_conntrack_acct: %w", err)
		}
		w.wroteAcct = false
	}
	w.enabled = false
	w.resetLocked()
	return nil
}

func (w *WANAccounting) seedBaselineLocked() error {
	f, err := os.Open(w.procPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w.gen = 1
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 8192), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		parsed, ok := parseWANConntrackLine(line)
		if !ok || !parsed.isWAN {
			continue
		}
		if parsed.txBytes == 0 && parsed.rxBytes == 0 {
			continue
		}
		_, _, overflow := w.accountFlowLocked(parsed, w.gen, true)
		if overflow {
			w.overflowed = true
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	w.active = len(w.flows4) + len(w.flows6)
	return nil
}

func (w *WANAccounting) resetLocked() {
	w.flows4 = nil
	w.flows6 = nil
	w.gen = 0
	w.overflowed = false
	w.active = 0
}

type wanParsedFlow struct {
	src     netip.Addr
	key4    ctTuple4Key
	key6    ctTuple6Key
	is4     bool
	txBytes uint64 // original direction (client upload)
	rxBytes uint64 // reply direction (client download)
	isWAN   bool
}

// Scan reads the conntrack table once, updates per-flow byte deltas and
// returns the WAN-only bytes newly accounted for each source IP since the
// previous scan. Stale flows are pruned after every scan.
func (w *WANAccounting) Scan() ([]WANFlowDelta, error) {
	if w == nil {
		return nil, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled {
		return nil, nil
	}
	f, err := os.Open(w.procPath)
	if err != nil {
		w.lastErr = err.Error()
		return nil, err
	}
	defer f.Close()

	w.gen++
	if w.gen == 0 {
		// Generation wrap: clear seen markers without dropping flow baselines.
		for k, st := range w.flows4 {
			st.seen = 0
			w.flows4[k] = st
		}
		for k, st := range w.flows6 {
			st.seen = 0
			w.flows6[k] = st
		}
		w.gen = 1
	}
	gen := w.gen
	baselineOnly := w.overflowed
	scanOverflow := false
	deltas := make(map[netip.Addr]wanIPBytes, 32)

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 8192), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		parsed, ok := parseWANConntrackLine(line)
		if !ok || !parsed.isWAN {
			continue
		}
		if parsed.txBytes == 0 && parsed.rxBytes == 0 {
			continue
		}
		dtx, drx, overflow := w.accountFlowLocked(parsed, gen, baselineOnly)
		if overflow {
			scanOverflow = true
		}
		if dtx == 0 && drx == 0 {
			continue
		}
		agg := deltas[parsed.src]
		agg.Rx += drx
		agg.Tx += dtx
		deltas[parsed.src] = agg
	}
	if err := sc.Err(); err != nil {
		w.lastErr = err.Error()
		return nil, err
	}

	for k, st := range w.flows4 {
		if st.seen != gen {
			delete(w.flows4, k)
		}
	}
	for k, st := range w.flows6 {
		if st.seen != gen {
			delete(w.flows6, k)
		}
	}
	w.overflowed = scanOverflow
	w.active = len(w.flows4) + len(w.flows6)
	w.lastScanAt = time.Now()
	w.lastErr = ""

	out := make([]WANFlowDelta, 0, len(deltas))
	for addr, b := range deltas {
		out = append(out, WANFlowDelta{IP: addr.Unmap().String(), RxBytes: b.Rx, TxBytes: b.Tx})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}

type wanIPBytes struct {
	Rx uint64
	Tx uint64
}

func (w *WANAccounting) accountFlowLocked(parsed wanParsedFlow, gen uint32, baselineOnly bool) (dtx, drx uint64, overflow bool) {
	if parsed.is4 {
		if w.flows4 == nil {
			w.flows4 = make(map[ctTuple4Key]wanFlowState, 256)
		}
		st, ok := w.flows4[parsed.key4]
		if !ok {
			if len(w.flows4)+len(w.flows6) >= w.maxFlows {
				return 0, 0, true
			}
			w.flows4[parsed.key4] = wanFlowState{rx: parsed.rxBytes, tx: parsed.txBytes, seen: gen}
			if baselineOnly {
				return 0, 0, false
			}
			return parsed.txBytes, parsed.rxBytes, false
		}
		dtx, drx = byteGrowth(st.tx, parsed.txBytes), byteGrowth(st.rx, parsed.rxBytes)
		st.tx = parsed.txBytes
		st.rx = parsed.rxBytes
		st.seen = gen
		w.flows4[parsed.key4] = st
		return dtx, drx, false
	}
	if w.flows6 == nil {
		w.flows6 = make(map[ctTuple6Key]wanFlowState, 64)
	}
	st, ok := w.flows6[parsed.key6]
	if !ok {
		if len(w.flows4)+len(w.flows6) >= w.maxFlows {
			return 0, 0, true
		}
		w.flows6[parsed.key6] = wanFlowState{rx: parsed.rxBytes, tx: parsed.txBytes, seen: gen}
		if baselineOnly {
			return 0, 0, false
		}
		return parsed.txBytes, parsed.rxBytes, false
	}
	dtx, drx = byteGrowth(st.tx, parsed.txBytes), byteGrowth(st.rx, parsed.rxBytes)
	st.tx = parsed.txBytes
	st.rx = parsed.rxBytes
	st.seen = gen
	w.flows6[parsed.key6] = st
	return dtx, drx, false
}

func byteGrowth(prev, cur uint64) uint64 {
	if cur > prev {
		return cur - prev
	}
	return 0
}

// parseWANConntrackLine parses one /proc/net/nf_conntrack row with acct
// enabled. It mirrors the existing scanner's header/WAN rules and additionally
// extracts the per-direction bytes= counters (original = upload, reply =
// download).
func parseWANConntrackLine(line []byte) (wanParsedFlow, bool) {
	var hdr [6][]byte
	hdrLen := 0
	var srcRaw, dstRaw, replySrcRaw []byte
	var sport, dport uint16
	var icmpType, icmpCode uint8
	var icmpID uint16
	hasICMP := false
	var origBytes, replyBytes uint64
	unreplied := false

	const (
		phaseHeader = iota
		phaseOrig
		phaseReply
	)
	phase := phaseHeader
	for f, rest := nextASCIIField(line); len(f) > 0; f, rest = nextASCIIField(rest) {
		switch phase {
		case phaseHeader:
			if v, ok := bytes.CutPrefix(f, []byte("src=")); ok {
				srcRaw = v
				phase = phaseOrig
				continue
			}
			if hdrLen < len(hdr) {
				hdr[hdrLen] = f
				hdrLen++
			}
		case phaseOrig:
			if bytes.Equal(f, []byte("[UNREPLIED]")) {
				unreplied = true
				continue
			}
			if v, ok := bytes.CutPrefix(f, []byte("src=")); ok {
				replySrcRaw = v
				phase = phaseReply
				continue
			}
			switch {
			case bytes.HasPrefix(f, []byte("dst=")) && len(dstRaw) == 0:
				dstRaw = f[len("dst="):]
			case bytes.HasPrefix(f, []byte("sport=")):
				sport, _ = parseUint16Bytes(f[len("sport="):])
			case bytes.HasPrefix(f, []byte("dport=")):
				dport, _ = parseUint16Bytes(f[len("dport="):])
			case bytes.HasPrefix(f, []byte("type=")):
				if n, ok := parseUint16Bytes(f[len("type="):]); ok && n <= 255 {
					icmpType = uint8(n)
					hasICMP = true
				}
			case bytes.HasPrefix(f, []byte("code=")):
				if n, ok := parseUint16Bytes(f[len("code="):]); ok && n <= 255 {
					icmpCode = uint8(n)
					hasICMP = true
				}
			case bytes.HasPrefix(f, []byte("id=")):
				icmpID, _ = parseUint16Bytes(f[len("id="):])
				hasICMP = true
			case bytes.HasPrefix(f, []byte("bytes=")):
				if n, ok := parseUint64Bytes(f[len("bytes="):]); ok {
					origBytes = n
				}
			}
		case phaseReply:
			if bytes.HasPrefix(f, []byte("bytes=")) {
				if n, ok := parseUint64Bytes(f[len("bytes="):]); ok {
					replyBytes = n
				}
			}
		}
	}

	if len(srcRaw) == 0 {
		return wanParsedFlow{}, false
	}

	var proto uint8
	var timeoutRaw, stateRaw []byte
	if hdrLen >= 5 && (bytes.Equal(hdr[0], []byte("ipv4")) || bytes.Equal(hdr[0], []byte("ipv6"))) && isAllDigits(hdr[1]) && isAllDigits(hdr[4]) {
		proto = parseConntrackProto(hdr[3])
		if proto == 0 {
			proto = parseConntrackProto(hdr[2])
		}
		timeoutRaw = hdr[4]
		if hdrLen >= 6 {
			stateRaw = hdr[5]
		}
	} else if hdrLen >= 3 && isAllDigits(hdr[1]) && isAllDigits(hdr[2]) {
		proto = parseConntrackProto(hdr[1])
		if proto == 0 {
			proto = parseConntrackProto(hdr[0])
		}
		timeoutRaw = hdr[2]
		if hdrLen >= 4 {
			stateRaw = hdr[3]
		}
	} else if hdrLen > 0 {
		proto = parseConntrackProto(hdr[hdrLen-1])
	}

	// Same exclusions as scanConntrackStats: expiring/teardown rows repeat in
	// seq_file traversal and must not be counted.
	if bytes.Equal(timeoutRaw, []byte("0")) ||
		bytes.Equal(stateRaw, []byte("CLOSE")) ||
		bytes.Equal(stateRaw, []byte("TIME_WAIT")) {
		return wanParsedFlow{}, false
	}

	srcAddr, srcOK := parseAddrBytes(srcRaw)
	dstAddr, dstOK := parseAddrBytes(dstRaw)
	replySrcAddr, replySrcOK := parseAddrBytes(replySrcRaw)
	// Same WAN classification as EstimateDevices: replied flow whose original
	// destination (and reply source when present) is a global unicast address.
	isWAN := srcOK && !unreplied && dstOK && isWANConntrackDst(dstAddr) && (!replySrcOK || isWANConntrackDst(replySrcAddr))
	if !srcOK {
		return wanParsedFlow{}, false
	}

	sp, dp := sport, dport
	if hasICMP && sport == 0 && dport == 0 {
		sp = icmpID
		dp = uint16(icmpType)<<8 | uint16(icmpCode)
	}
	out := wanParsedFlow{
		src:     srcAddr,
		txBytes: origBytes,
		rxBytes: replyBytes,
		isWAN:   isWAN,
	}
	if srcAddr.Is4() && (!dstOK || dstAddr.Is4()) {
		out.is4 = true
		out.key4 = ctTuple4Key{src: srcAddr.As4(), sport: sp, dport: dp, proto: proto, hasD: dstOK}
		if dstOK {
			out.key4.dst = dstAddr.As4()
		}
	} else {
		out.key6 = ctTuple6Key{src: srcAddr.As16(), sport: sp, dport: dp, proto: proto, hasD: dstOK}
		if dstOK {
			out.key6.dst = dstAddr.As16()
		}
	}
	return out, true
}

func parseUint64Bytes(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 20 {
		return 0, false
	}
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if n > (^uint64(0)-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}
