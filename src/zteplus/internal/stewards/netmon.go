package stewards

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// ProcReader abstracts /proc reads for tests.
type ProcReader interface {
	ReadFile(path string) ([]byte, error)
}

// OSProcReader reads the real procfs.
type OSProcReader struct{}

// ReadFile implements ProcReader.
func (OSProcReader) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Open permits streaming the potentially multi-MiB conntrack table.
func (OSProcReader) Open(path string) (io.ReadCloser, error) { return os.Open(path) }

// PCDNConfig tunes the upload-ratio anomaly detector.
type PCDNConfig struct {
	Enabled        bool
	RatioThreshold float64
	MinUploadMiB   uint64
	WindowMinutes  int
}

// DefaultPCDNConfig mirrors config.Default(): opt-in, so normal uploads never
// raise a false alarm.
func DefaultPCDNConfig() PCDNConfig {
	return PCDNConfig{Enabled: false, RatioThreshold: 0.80, MinUploadMiB: 512, WindowMinutes: 60}
}

type netCounters struct{ Rx, Tx uint64 }

type cpuTimes struct{ total, idle uint64 }

// Monitor maintains the 24 h 1-minute history plus 120 live 2 s samples.
type Monitor struct {
	Switch      *SwitchStats // optional, configured before the first Tick
	mu          sync.Mutex
	r           ProcReader
	pinnedIface string
	wanIface    string
	now         func() time.Time
	alert       func(model.Event)

	lastNet      map[string]netCounters
	lastAt       time.Time
	haveLast     bool
	lastHardware bool // Switch and netdev counters have independent baselines.
	cache        wanCache

	samples *util.Ring[model.TrafficSample]
	buckets *util.Ring[model.TrafficBucket]

	curMinute  time.Time
	curSeconds float64
	curRx      uint64
	curTx      uint64
	day        time.Time
	dailyRx    uint64
	dailyTx    uint64

	memTotal, memAvail uint64
	lastCPU            cpuTimes
	cpuPct             float64
	conntrack          int
	fallbackPerIP      map[string]int

	pcdn       PCDNConfig
	pcdnActive bool
	lastStatus model.WANStatus

	dualWANProvider  DualWANMetaProvider
	ifaceIPCheck     IfaceIPChecker
	dualWANMeta      DualWANMeta
	dualWANCheckedAt time.Time
	curWANBytes      map[string]model.WANBucketBytes
	dailyWANBytes    map[string]model.WANBucketBytes
}

// NewMonitor creates a monitor.  wanIface may be empty for auto-detection.
func NewMonitor(r ProcReader, wanIface string, now func() time.Time, alert func(model.Event)) *Monitor {
	if r == nil {
		r = OSProcReader{}
	}
	if now == nil {
		now = time.Now
	}
	return &Monitor{
		r: r, pinnedIface: wanIface, wanIface: wanIface, now: now, alert: alert,
		lastNet: map[string]netCounters{},
		samples: util.NewRing[model.TrafficSample](120),
		buckets: util.NewRing[model.TrafficBucket](1440),
		pcdn:    DefaultPCDNConfig(),
		day:     util.DayFloor(now()),
	}
}

// SetPCDN updates the anomaly policy.
func (m *Monitor) SetPCDN(c PCDNConfig) {
	m.mu.Lock()
	m.pcdn = c
	m.pcdnActive = false
	m.mu.Unlock()
}

// SetDualWANProvider configures the optional low-frequency dual-WAN metadata
// provider (e.g. ZTE stock CSP dualWan/loadbalance/WANC tables).
func (m *Monitor) SetDualWANProvider(p DualWANMetaProvider) {
	m.mu.Lock()
	m.dualWANProvider = p
	m.dualWANCheckedAt = time.Time{}
	m.mu.Unlock()
}

// SetIfaceIPChecker overrides the live interface IP presence probe (used by
// tests and wired to DefaultIfaceHasIP on Linux hosts).
func (m *Monitor) SetIfaceIPChecker(fn IfaceIPChecker) {
	m.mu.Lock()
	m.ifaceIPCheck = fn
	m.mu.Unlock()
}

// Tick reads all counters and appends one live sample.
func (m *Monitor) Tick() model.TrafficSample {
	m.mu.Lock()
	meta := m.refreshDualWANMetaLocked(m.now())
	nets := m.readNetDevLocked()
	slots := m.resolveWANSlotsLocked(nets, meta)
	multi := len(slots) > 1
	var (
		sample       model.TrafficSample
		links        []model.WANInterfaceStatus
		deltas       map[string]model.WANBucketBytes
		total, delta netCounters
		hardware     bool
		cache        wanCache
	)
	// Only active interfaces share a baseline. The single-WAN path reuses
	// its one-entry map and emits no per-link fields.
	next := m.lastNet
	var now time.Time
	if multi {
		next = make(map[string]netCounters, len(slots))
		sample.WANs = make([]model.WANLinkSample, 0, len(slots))
		links = make([]model.WANInterfaceStatus, 0, len(slots))
		deltas = make(map[string]model.WANBucketBytes, len(slots))
		now = m.now()
	} else {
		iface := m.pinnedIface
		if _, present := nets[iface]; iface == "" || !present {
			iface = m.detectWANLocked(nets)
		}
		slots = []wanSlot{{Iface: iface}}
		// Keep the logical interface for status. A physical port can only
		// stand in for an automatically selected single WAN.
		now = m.now()
		s := m.Switch
		if _, present := nets[iface]; s != nil && present && m.pinnedIface == "" && !meta.Enabled &&
			(iface == "ppp0" || iface == "nbif0" || iface == s.wan) {
			if port, w, sampleNow, ok := m.sampleSwitchLocked(iface, now); ok {
				nets[iface], hardware, cache, now = port, true, w, sampleNow
			}
		}
	}
	samePort := hardware && m.lastHardware && m.wanIface == slots[0].Iface
	if !samePort && m.cache.pending != (netCounters{}) {
		// The old port is no longer measurable. Preserve its last estimate.
		m.addBytesLocked(m.cache.pending.Rx, m.cache.pending.Tx, nil, m.lastAt)
	}
	if multi {
		m.rollDayLocked(now)
	}
	if multi && m.dailyWANBytes == nil {
		m.dailyWANBytes = map[string]model.WANBucketBytes{}
	}
	dt := 0.0
	if m.haveLast && m.lastHardware == hardware && (multi || m.wanIface == slots[0].Iface) {
		dt = max(0, now.Sub(m.lastAt).Seconds())
	}
	primary := slots[0].Iface
	foundUp := false
	for _, sl := range slots {
		nc := nets[sl.Iface]
		var rxD, txD uint64
		var rxB, txB int64
		if prev, ok := m.lastNet[sl.Iface]; ok && dt > 0 {
			if nc.Rx >= prev.Rx {
				rxD = nc.Rx - prev.Rx
			}
			if nc.Tx >= prev.Tx {
				txD = nc.Tx - prev.Tx
			}
			rx, tx, seconds := rxD, txD, dt
			if samePort && cache.continuous(&m.cache) {
				rx = cache.live.sum.Rx - m.cache.live.sum.Rx
				tx = cache.live.sum.Tx - m.cache.live.sum.Tx
			} else if samePort && !m.cache.checked.IsZero() {
				// A missed cache report can force an early hardware read.
				seconds = now.Sub(m.cache.checked).Seconds()
			}
			if seconds > 0 {
				rxB = int64(float64(rx) * 8 / seconds)
				txB = int64(float64(tx) * 8 / seconds)
			}
			// A hardware reset prevents reconciliation for that direction.
			// Keep observed bytes without turning the reset into a live spike.
			if samePort && nc.Rx < prev.Rx {
				rxD = max(m.cache.pending.Rx, cache.live.sum.Rx-cache.live.base.Rx)
			}
			if samePort && nc.Tx < prev.Tx {
				txD = max(m.cache.pending.Tx, cache.live.sum.Tx-cache.live.base.Tx)
			}
		}
		delta.Rx += rxD
		delta.Tx += txD
		sample.RxBps += rxB
		sample.TxBps += txB
		total.Rx += nc.Rx
		total.Tx += nc.Tx
		if !multi {
			clear(next)
			next[sl.Iface] = nc
			break
		}
		next[sl.Iface] = nc
		if sl.Up && !foundUp {
			primary, foundUp = sl.Iface, true
		}
		deltas[sl.ID] = model.WANBucketBytes{RxBytes: rxD, TxBytes: txD}
		daily := m.dailyWANBytes[sl.ID]
		daily.RxBytes += rxD
		daily.TxBytes += txD
		m.dailyWANBytes[sl.ID] = daily
		sample.WANs = append(sample.WANs, model.WANLinkSample{
			ID: sl.ID, Iface: sl.Iface, Up: sl.Up, RxBps: rxB, TxBps: txB,
		})
		links = append(links, model.WANInterfaceStatus{
			ID: sl.ID, Label: sl.Label, Iface: sl.Iface, Proto: sl.Proto,
			Role: sl.Role, Up: sl.Up, RxBps: rxB, TxBps: txB,
			RxBytesTotal: nc.Rx, TxBytesTotal: nc.Tx,
			DailyRxBytes: daily.RxBytes, DailyTxBytes: daily.TxBytes,
		})
	}
	if samePort && m.cache.live.epoch != 0 && !util.MinuteFloor(now).Equal(m.curMinute) {
		// Settle the interval in the minute it belongs to, before the day
		// or bucket rolls over. Do not put 30 s of traffic in the new minute.
		m.addBytesLocked(delta.Rx, delta.Tx, nil, m.lastAt)
		m.curSeconds += dt
		delta, dt = netCounters{}, 0
	}
	if !multi {
		m.rollDayLocked(now)
	}
	m.cache = cache
	total.Rx += cache.pending.Rx
	total.Tx += cache.pending.Tx
	m.lastNet, m.wanIface = next, primary
	m.lastAt, m.haveLast, m.lastHardware = now, true, hardware
	m.addBytesLocked(delta.Rx, delta.Tx, deltas, now)
	m.curSeconds += dt
	m.readMemoryLocked()
	m.readCPULocked()
	m.readConntrackLocked()

	sample.Time, sample.RxTotal, sample.TxTotal = now, total.Rx, total.Tx
	sample.MemTotal, sample.MemAvailable = m.memTotal, m.memAvail
	sample.CPUPercent, sample.Conntrack = m.cpuPct, m.conntrack
	m.samples.Add(sample)
	status, alertEvt := m.wanStatusLocked(now, sample.RxBps, sample.TxBps, total)
	if multi {
		status.Interfaces = links
		status.DualWAN = buildDualWANInfo(meta, slots)
	}
	m.lastStatus = status
	alertFn := m.alert
	m.mu.Unlock()
	if alertEvt != nil && alertFn != nil {
		alertFn(*alertEvt)
	}
	return sample
}

func (m *Monitor) rollDayLocked(now time.Time) {
	day := util.DayFloor(now)
	if !day.Equal(m.day) {
		m.day = day
		m.dailyRx, m.dailyTx = 0, 0
		m.dailyWANBytes = nil
	}
}

func (m *Monitor) addBytesLocked(rx, tx uint64, wanDelta map[string]model.WANBucketBytes, now time.Time) {
	minute := util.MinuteFloor(now)
	if m.curMinute.IsZero() {
		m.curMinute = minute
	}
	if !minute.Equal(m.curMinute) {
		if m.curSeconds > 0 {
			m.buckets.Add(m.currentBucket())
		}
		m.curSeconds = 0
		m.curMinute = minute
		m.curRx, m.curTx = 0, 0
		m.curWANBytes = nil
	}
	m.curRx += rx
	m.curTx += tx
	m.dailyRx += rx
	m.dailyTx += tx
	if len(wanDelta) > 0 {
		if m.curWANBytes == nil {
			m.curWANBytes = make(map[string]model.WANBucketBytes, len(wanDelta))
		}
		for id, wb := range wanDelta {
			cur := m.curWANBytes[id]
			cur.RxBytes += wb.RxBytes
			cur.TxBytes += wb.TxBytes
			m.curWANBytes[id] = cur
		}
	}
}

func (m *Monitor) currentBucket() model.TrafficBucket {
	b := model.TrafficBucket{Time: m.curMinute, RxBytes: m.curRx + m.cache.pending.Rx, TxBytes: m.curTx + m.cache.pending.Tx, SampledSeconds: m.curSeconds}
	if len(m.curWANBytes) > 0 {
		b.WANs = make(map[string]model.WANBucketBytes, len(m.curWANBytes))
		for id, wb := range m.curWANBytes {
			b.WANs[id] = wb
		}
	}
	return b
}

// Flush persists the current partial minute into the ring.
func (m *Monitor) Flush() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.curMinute.IsZero() && (m.curRx > 0 || m.curTx > 0 || m.cache.pending != (netCounters{})) {
		m.buckets.Add(m.currentBucket())
		if m.cache.pending != (netCounters{}) {
			m.dailyRx += m.cache.pending.Rx
			m.dailyTx += m.cache.pending.Tx
			m.cache = wanCache{}
			m.haveLast = false
		}
		m.curSeconds = 0
		m.curRx, m.curTx = 0, 0
		m.curWANBytes = nil
	}
}

func (m *Monitor) readNetDevLocked() map[string]netCounters {
	b, err := m.r.ReadFile("/proc/net/dev")
	if err != nil {
		return map[string]netCounters{}
	}
	return ParseNetDev(b)
}

func isExcludedWAN(iface string) bool {
	return iface == "" || iface == "lo" || iface == "br0" || strings.HasPrefix(iface, "tun") || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "vcli")
}

func (m *Monitor) hasCarrierLocked(iface string) bool {
	b, err := m.r.ReadFile("/sys/class/net/" + iface + "/carrier")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}

func (m *Monitor) detectWANLocked(nets map[string]netCounters) string {
	if name := m.defaultRouteLocked(nets, nil); name != "" {
		return name
	}

	// Active PPPoE or linked physical WAN ports (ZTE table-90 policy routing).
	names := make([]string, 0, len(nets))
	for k := range nets {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if strings.HasPrefix(k, "ppp") {
			return k
		}
	}
	// Check active logical WAN interfaces (e.g. nbif0 under ZTE table-90 IPoE
	// policy routing) before the physical WAN port.
	for _, k := range names {
		if strings.HasPrefix(k, "nbif") {
			nc := nets[k]
			if m.hasCarrierLocked(k) || nc.Rx+nc.Tx > 0 {
				return k
			}
		}
	}
	wan := "eth0"
	if m.Switch != nil {
		wan = m.Switch.wan
	}
	if nc, ok := nets[wan]; ok && (m.hasCarrierLocked(wan) || nc.Rx+nc.Tx > 0) {
		return wan
	}
	for _, k := range names {
		if strings.HasPrefix(k, "nas") || strings.HasPrefix(k, "wwan") || strings.HasPrefix(k, "rmnet") {
			nc := nets[k]
			if m.hasCarrierLocked(k) || nc.Rx+nc.Tx > 0 {
				return k
			}
		}
	}

	// Bridge fallback when WAN is unplugged or router acts as an AP / secondary gateway.
	if _, ok := nets["br0"]; ok {
		return "br0"
	}
	return "ppp0"
}

func (m *Monitor) readMemoryLocked() {
	b, err := m.r.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	total, avail := ParseMeminfo(b)
	m.memTotal, m.memAvail = total, avail
}

func (m *Monitor) readCPULocked() {
	b, err := m.r.ReadFile("/proc/stat")
	if err != nil {
		return
	}
	cur, ok := ParseCPUStat(b)
	if !ok {
		return
	}
	if m.lastCPU.total > 0 && cur.total > m.lastCPU.total {
		dt := cur.total - m.lastCPU.total
		var di uint64
		if cur.idle > m.lastCPU.idle {
			di = cur.idle - m.lastCPU.idle
		}
		if di >= dt {
			m.cpuPct = 0
		} else {
			pct := float64(dt-di) * 100 / float64(dt)
			if pct < 0 {
				pct = 0
			} else if pct > 100 {
				pct = 100
			}
			m.cpuPct = pct
		}
	}
	m.lastCPU = cur
}

func (m *Monitor) readConntrackLocked() {
	// The live chart needs only the kernel's total. Device estimates consume
	// the source distribution on demand, outside the sampling lock.
	b, err := m.r.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	if err == nil {
		if count, err := strconv.Atoi(string(bytes.TrimSpace(b))); err == nil && count >= 0 {
			m.conntrack = count
			m.fallbackPerIP = nil
			return
		}
	}
	// Older firmware may expose only the table. Retain this scan for the
	// device update on the same tick.
	m.conntrack, m.fallbackPerIP = m.readConntrackTable()
}

func (m *Monitor) readConntrackTable() (int, map[string]int) {
	const path = "/proc/net/nf_conntrack"
	if r, ok := m.r.(interface {
		Open(string) (io.ReadCloser, error)
	}); ok {
		f, err := r.Open(path)
		if err != nil {
			return 0, nil
		}
		defer f.Close()
		return scanConntrack(f)
	}
	b, err := m.r.ReadFile(path)
	if err != nil {
		return 0, nil
	}
	return ParseConntrack(b)
}

func (m *Monitor) wanStatusLocked(now time.Time, rxBps, txBps int64, nc netCounters) (model.WANStatus, *model.Event) {
	up, down := m.windowTotalsLocked(now)
	ratio := util.ClampRatio(up, down)
	minBytes := m.pcdn.MinUploadMiB * 1024 * 1024
	// A window with uploads but zero downloads is pure PCDN seeding; the ratio
	// is mathematically infinite and must still alert.
	active := m.pcdn.Enabled && up >= minBytes && (ratio >= m.pcdn.RatioThreshold || down == 0)
	var alertEvt *model.Event
	if active && !m.pcdnActive {
		m.pcdnActive = true
		if m.alert != nil {
			alertEvt = &model.Event{
				Type: model.EventPCDN, Title: "异常上传预警",
				Message: fmt.Sprintf("最近 %d 分钟上传 %.1f MiB，上下行比 %.2f", m.pcdn.WindowMinutes, float64(up)/(1024*1024), ratio),
				Data:    map[string]string{"ratio": fmt.Sprintf("%.2f", ratio), "upload_mib": fmt.Sprintf("%.0f", float64(up)/(1024*1024))},
				Time:    now,
			}
		}
	} else if m.pcdnActive && ratio < m.pcdn.RatioThreshold*0.6 {
		m.pcdnActive = false
	}
	return model.WANStatus{
		Iface: m.wanIface, RxBps: rxBps, TxBps: txBps,
		RxBytesTotal: nc.Rx, TxBytesTotal: nc.Tx,
		DailyRxBytes: m.dailyRx + m.cache.pending.Rx, DailyTxBytes: m.dailyTx + m.cache.pending.Tx,
		Ratio: ratio, PCDNAlert: m.pcdnActive,
		PCDNWindowMin: m.pcdn.WindowMinutes, PCDNThreshold: m.pcdn.RatioThreshold,
		PCDNMinUploadM: m.pcdn.MinUploadMiB, Conntrack: m.conntrack, UpdatedAt: now,
	}, alertEvt
}

func (m *Monitor) windowTotalsLocked(now time.Time) (up, down uint64) {
	cutoff := now.Add(-time.Duration(m.pcdn.WindowMinutes) * time.Minute)
	m.buckets.ForEach(func(b model.TrafficBucket) {
		if !b.Time.Before(cutoff) {
			up += b.TxBytes
			down += b.RxBytes
		}
	})
	up += m.curTx
	down += m.curRx
	return
}

// WAN returns the latest derived WAN status.
func (m *Monitor) WAN() model.WANStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastStatus
}

// Snapshot returns WAN + the latest live sample.
func (m *Monitor) Snapshot() (model.WANStatus, model.TrafficSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ss := m.samples.Tail(1)
	var s model.TrafficSample
	if len(ss) == 1 {
		s = ss[0]
	}
	return m.lastStatus, s
}

// Live returns up to n live 2 s samples.
func (m *Monitor) Live(n int) []model.TrafficSample {
	return m.samples.Tail(n)
}

// History returns the 24 h 1-minute buckets.
func (m *Monitor) History() []model.TrafficBucket {
	m.mu.Lock()
	out := m.buckets.Snapshot()
	if m.curSeconds > 0 {
		out = append(out, m.currentBucket())
	}
	m.mu.Unlock()
	if len(out) > 1440 {
		out = out[len(out)-1440:]
	}
	return out
}

// Memory returns the latest MemTotal/MemAvailable.
func (m *Monitor) Memory() (total, avail uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.memTotal, m.memAvail
}

// FFE reads diagnostic counters on demand, outside the WAN sampling path.
func (m *Monitor) FFE() map[string]string {
	out := make(map[string]string)
	b, err := m.r.ReadFile("/proc/zte/sys/ffe/ffeinfo")
	if err != nil {
		return out
	}
	for line := range strings.Lines(string(b)) {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && k != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}

// EstimateDevices apportions WAN throughput by conntrack connection share.
// This is explicitly an estimate (the kernel exposes no per-MAC byte counter
// without a forbidden -m comment / per-device accounting chain).
func (m *Monitor) EstimateDevices(devices []model.Device) []model.Device {
	m.mu.Lock()
	perIP := m.fallbackPerIP
	up := m.lastStatus.TxBps
	down := m.lastStatus.RxBps
	dailyRx := m.lastStatus.DailyRxBytes
	dailyTx := m.lastStatus.DailyTxBytes
	m.mu.Unlock()
	if perIP == nil && len(devices) > 0 {
		_, perIP = m.readConntrackTable()
	}
	total := 0
	for _, n := range perIP {
		total += n
	}
	out := make([]model.Device, 0, len(devices))
	for _, d := range devices {
		d.ConnCount = perIP[d.IP]
		d.RxBpsEst, d.TxBpsEst = 0, 0
		d.RxBytesEst, d.TxBytesEst = 0, 0
		if total > 0 && d.ConnCount > 0 {
			share := float64(d.ConnCount) / float64(total)
			d.RxBpsEst = int64(float64(down) * share)
			d.TxBpsEst = int64(float64(up) * share)
			d.RxBytesEst = uint64(float64(dailyRx) * share)
			d.TxBytesEst = uint64(float64(dailyTx) * share)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

// ParseNetDev parses /proc/net/dev.
func ParseNetDev(b []byte) map[string]netCounters {
	out := map[string]netCounters{}
	for line := range bytes.Lines(b) {
		iface, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		var nc netCounters
		index := 0
		for field := range bytes.FieldsSeq(rest) {
			if index == 0 {
				nc.Rx, _ = strconv.ParseUint(string(field), 10, 64)
			} else if index == 8 {
				nc.Tx, _ = strconv.ParseUint(string(field), 10, 64)
				out[string(bytes.TrimSpace(iface))] = nc
				break
			}
			index++
		}
	}
	return out
}

// ParseMeminfo returns MemTotal and MemAvailable in bytes.
func ParseMeminfo(b []byte) (total, avail uint64) {
	for line := range bytes.Lines(b) {
		name, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok || (string(name) != "MemTotal" && string(name) != "MemAvailable") {
			continue
		}
		for field := range bytes.FieldsSeq(rest) {
			n, _ := strconv.ParseUint(string(field), 10, 64)
			if string(name) == "MemTotal" {
				total = n * 1024
			} else {
				avail = n * 1024
			}
			break
		}
		if total != 0 && avail != 0 {
			break
		}
	}
	return
}

// ParseCPUStat returns aggregate non-idle deltas from the first cpu line.
func ParseCPUStat(b []byte) (cpuTimes, bool) {
	for line := range bytes.Lines(b) {
		rest, ok := bytes.CutPrefix(line, []byte("cpu "))
		if !ok {
			continue
		}
		var times cpuTimes
		fields := 0
		for x := range bytes.FieldsSeq(rest) {
			n, _ := strconv.ParseUint(string(x), 10, 64)
			times.total += n
			if fields == 3 || fields == 4 {
				times.idle += n
			}
			fields++
		}
		if fields < 4 {
			return cpuTimes{}, false
		}
		return times, true
	}
	return cpuTimes{}, false
}

// ParseConntrack counts entries and connections by original source address.
func ParseConntrack(b []byte) (int, map[string]int) {
	return scanConntrack(bytes.NewReader(b))
}

func scanConntrack(r io.Reader) (int, map[string]int) {
	// Scanner reuses its buffer. Only allocate a stable key for a new source.
	sources := make(map[string]*int, 32)
	count := 0
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		count++
		for f := range bytes.FieldsSeq(line) {
			if ip, ok := bytes.CutPrefix(f, []byte("src=")); ok {
				counter := sources[string(ip)]
				if counter == nil {
					counter = new(int)
					sources[string(ip)] = counter
				}
				*counter++
				break
			}
		}
	}
	if sc.Err() != nil {
		return 0, nil
	}
	perIP := make(map[string]int, len(sources))
	for ip, counter := range sources {
		perIP[ip] = *counter
	}
	return count, perIP
}
