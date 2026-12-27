package stewards

import (
	"bytes"
	"context"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	portSpeedPath = "/proc/laninfo/portspeed"
	portPoll      = 500 * time.Millisecond
	switchCheck   = 30 * time.Second
)

// Stock firmware publishes bits transferred during its last refresh, even
// though the fields are named *_bps. Each port refreshes independently.
type portWindow struct {
	last, sum      netCounters
	since, changed time.Time
	base           netCounters
	anchor         time.Time
	stuckZero      bool
}

type portCache struct {
	mu    sync.Mutex
	at    time.Time
	ports [9]portWindow
}

// In between hardware reads, pending is an estimate for display only.
// The next pair of actual counters replaces it, never adding it twice.
type wanCache struct {
	live    portWindow
	checked time.Time
	pending netCounters
}

func (w wanCache) continuous(prev wanCache) bool {
	return !w.live.since.IsZero() && w.live.since == prev.live.since
}

func (m *Monitor) sampleSwitchLocked(iface string, now time.Time) (netCounters, wanCache, bool) {
	s := m.Switch
	p, _ := s.cached(s.wan, now)
	w := wanCache{live: p}
	prev := m.cache
	continuous := m.lastHardware && m.wanIface == iface && w.continuous(prev)
	if continuous && now.Truncate(switchCheck).Equal(prev.checked.Truncate(switchCheck)) {
		w.checked = prev.checked
		w.pending.Rx = p.sum.Rx - p.base.Rx
		w.pending.Tx = p.sum.Tx - p.base.Tx
		return m.lastNet[iface], w, true
	}
	m.mu.Unlock()
	actual, ok := s.read(s.wan)
	m.mu.Lock()
	if !ok {
		if !continuous {
			return netCounters{}, wanCache{}, false
		}
		// Close this interval with the observed bytes. Differencing the
		// next hardware read against this estimate reconciles the gap.
		actual = m.lastNet[iface]
		actual.Rx += p.sum.Rx - p.base.Rx
		actual.Tx += p.sum.Tx - p.base.Tx
	}
	w.checked = m.now()
	if c := s.cache; c != nil {
		c.mu.Lock()
		wan := &c.ports[s.wan[3]-'0']
		if ok {
			// An idle port can legitimately repeat zero forever. Only
			// distrust it when a whole unchanged interval contradicts
			// actual traffic, and only until the next firmware update.
			if continuous && p.last == (netCounters{}) && !p.changed.After(prev.checked) &&
				wan.changed == p.changed && actual != m.lastNet[iface] {
				wan.stuckZero = true
				w.live = portWindow{}
			}
			wan.base, wan.anchor = wan.sum, w.checked
		} else if wan.since == p.since {
			wan.base, wan.anchor = p.sum, time.Time{}
		}
		c.mu.Unlock()
	}
	return actual, w, true
}

func parsePortSpeed(line []byte) (byte, netCounters, bool) {
	const (
		havePort = 1 << iota
		haveRX
		haveTX
	)
	var port byte
	var flags byte
	var n netCounters
	for field := range bytes.FieldsSeq(line) {
		if flags == 0 {
			idx, ok := ethIndex(string(field))
			if !ok {
				break
			}
			port, flags = idx, havePort
			continue
		}
		k, v, ok := bytes.Cut(field, []byte(":"))
		if !ok || (string(k) != "rx_bps" && string(k) != "tx_bps") {
			continue
		}
		bits, err := strconv.ParseUint(string(v), 10, 63)
		if err != nil || bits%8 != 0 {
			return 0, netCounters{}, false
		}
		if string(k) == "rx_bps" {
			if flags&haveRX != 0 {
				return 0, netCounters{}, false
			}
			n.Rx = bits / 8
			flags |= haveRX
		} else {
			if flags&haveTX != 0 {
				return 0, netCounters{}, false
			}
			n.Tx = bits / 8
			flags |= haveTX
		}
	}
	return port, n, flags == havePort|haveRX|haveTX
}

func (c *portCache) poll(r ProcReader, now time.Time) bool {
	raw, err := r.ReadFile(portSpeedPath)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || now.Before(c.at) || now.Sub(c.at) > 3*portPoll {
		c.ports = [9]portWindow{}
	}
	c.at = now
	var seen uint16
	if err == nil {
		for line := range bytes.Lines(raw) {
			n, delta, ok := parsePortSpeed(line)
			if !ok {
				continue
			}
			if seen&(1<<n) != 0 {
				c.ports[n] = portWindow{}
				continue
			}
			seen |= 1 << n
			p := &c.ports[n]
			if p.since.IsZero() || (p.last != delta && p.stalled(now)) {
				// The first snapshot may predate the start of observation.
				*p = portWindow{since: now}
			} else if p.last == delta {
				continue
			} else {
				p.sum.Rx += delta.Rx
				p.sum.Tx += delta.Tx
				// The first interval can overlap the hardware anchor. Use
				// it for live rates only. After a long idle the interval
				// starts entirely after the anchor.
				if !p.anchor.IsZero() {
					if now.Sub(p.anchor) < 4*portPoll {
						p.base = p.sum
					}
					p.anchor = time.Time{}
				}
			}
			p.last, p.changed = delta, now
		}
	}
	for i := range c.ports {
		if seen&(1<<i) == 0 {
			c.ports[i] = portWindow{}
		}
	}
	return seen != 0
}

func (p portWindow) stalled(now time.Time) bool {
	return p.stuckZero || p.last != (netCounters{}) && now.Sub(p.changed) >= 4*portPoll
}

func (s *SwitchStats) cached(iface string, now time.Time) (portWindow, bool) {
	if s == nil || s.cache == nil {
		return portWindow{}, false
	}
	n, ok := ethIndex(iface)
	if !ok {
		return portWindow{}, false
	}
	c := s.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.ports[n]
	// Repeated zero is normal on an idle link. A frozen non-zero report
	// must not keep displaying traffic after the firmware stops updating.
	if p.since.IsZero() || now.Sub(c.at) > 3*portPoll || p.stalled(now) {
		return portWindow{}, false
	}
	return p, true
}

// The driver uses single_open. Rewinding the same descriptor refreshes all
// ports without allocating a new file and byte slice every half second.
type portFile struct {
	f   *os.File
	buf [2048]byte // Nine ethN rows, including peak fields.
}

func (r *portFile) close() {
	if r.f != nil {
		r.f.Close()
		r.f = nil
	}
}

func (r *portFile) ReadFile(path string) ([]byte, error) {
	if r.f == nil {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		r.f = f
	} else if _, err := r.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	n, err := r.f.Read(r.buf[:])
	if n == len(r.buf) {
		return nil, io.ErrShortBuffer
	}
	return r.buf[:n], err
}

// WatchPortSpeeds is the sole reader for both monitoring loops. A blocked
// station query or a slow dual-WAN metadata refresh cannot stall it.
func (s *SwitchStats) WatchPortSpeeds(ctx context.Context) {
	if s == nil || s.cache == nil {
		return
	}
	t := time.NewTicker(portPoll)
	defer t.Stop()
	var r portFile
	defer r.close()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !s.cache.poll(&r, time.Now()) {
				r.close()
			}
		}
	}
}
