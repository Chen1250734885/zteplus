package app

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/stewards"
)

const wanAccountInterval = 5 * time.Second

// WANBreakdownStatus returns the current state of the optional WAN/LAN split.
func (a *App) WANBreakdownStatus() stewards.WANBreakdownStatus {
	if a.wanAcct == nil {
		return stewards.WANBreakdownStatus{}
	}
	return a.wanAcct.Status()
}

// SetWANBreakdown toggles per-connection WAN accounting and persists the
// choice in config.traffic.wan_breakdown. Turning it off restores the
// nf_conntrack_acct sysctl to its pre-enable value; already accumulated ledger
// bytes are kept.
func (a *App) SetWANBreakdown(enabled bool) (stewards.WANBreakdownStatus, error) {
	if a.wanAcct == nil {
		return stewards.WANBreakdownStatus{}, stewards.ErrWANAccountingUnsupported
	}
	a.wanAcctMu.Lock()
	defer a.wanAcctMu.Unlock()
	if a.wanAcctClosed {
		return a.wanAcct.Status(), errors.New("服务正在停止，已拒绝变更外网流量拆分开关")
	}
	prevEnabled := a.wanAcct.Enabled()
	if enabled {
		if err := a.wanAcct.Enable(); err != nil {
			return a.wanAcct.Status(), err
		}
		if a.store != nil {
			if uerr := a.store.Update(func(c *config.Config) error {
				c.Traffic.WANBreakdown = true
				return nil
			}); uerr != nil {
				if !prevEnabled {
					_ = a.wanAcct.Disable()
				}
				return a.wanAcct.Status(), uerr
			}
		}
		return a.wanAcct.Status(), nil
	}
	// Disable path: persist config=false BEFORE calling Disable() so a config
	// write failure never resets active flow baselines or triggers double-counting.
	if a.store != nil {
		if uerr := a.store.Update(func(c *config.Config) error {
			c.Traffic.WANBreakdown = false
			return nil
		}); uerr != nil {
			return a.wanAcct.Status(), uerr
		}
	}
	if err := a.wanAcct.Disable(); err != nil {
		if a.store != nil && prevEnabled {
			_ = a.store.Update(func(c *config.Config) error {
				c.Traffic.WANBreakdown = true
				return nil
			})
		}
		return a.wanAcct.Status(), err
	}
	return a.wanAcct.Status(), nil
}

// wanAccountLoop samples the conntrack table every 5 s while the split is on.
// With the toggle off it does no I/O at all.
func (a *App) wanAccountLoop(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	a.wanAccountTick()
	t := time.NewTicker(wanAccountInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.wanAccountTick()
		}
	}
}

func (a *App) wanAccountTick() {
	if a.wanAcct == nil || a.devTraffic == nil || !a.wanAcct.Enabled() {
		return
	}
	deltas, err := a.wanAcct.Scan()
	if err != nil {
		if msg := err.Error(); msg != a.wanAcctLastErr {
			a.wanAcctLastErr = msg
			a.log.Printf("wan breakdown: conntrack scan failed: %v", err)
		}
		return
	}
	a.wanAcctLastErr = ""
	if len(deltas) == 0 {
		return
	}
	// Attribute active conntrack flows only to online non-internal devices so
	// an offline stale entry after DHCP lease reuse never steals traffic.
	macByIP := make(map[string]string, 32)
	for _, d := range a.devs.List() {
		if !d.Online || d.MAC == "" || d.Internal {
			continue
		}
		for _, raw := range deviceIPs(d) {
			if ip := canonicalDeviceIP(raw); ip != "" {
				if _, exists := macByIP[ip]; !exists {
					macByIP[ip] = d.MAC
				}
			}
		}
	}
	now := a.now()
	rolled := false
	for _, delta := range deltas {
		mac, ok := macByIP[delta.IP]
		if !ok {
			// Router-local traffic or a client without a known MAC is ignored;
			// it is exactly the non-WAN noise that made raw conntrack totals
			// exceed the ppp0 counter during testing.
			continue
		}
		if a.devTraffic.RecordWANDelta(mac, delta.RxBytes, delta.TxBytes, now) {
			rolled = true
		}
	}
	// Persist only on calendar day rollover (matching links/laninfo ledgers)
	// to uphold zero routine flash wear; Close() and export flush the rest.
	if rolled {
		a.saveDeviceTraffic(false)
		a.publishDayRolledEvent("conntrack-acct")
	}
}

func deviceIPs(d model.Device) []string {
	out := make([]string, 0, 2+len(d.IPv6Addrs))
	if d.IP != "" {
		out = append(out, d.IP)
	}
	if d.IPv6 != "" {
		out = append(out, d.IPv6)
	}
	out = append(out, d.IPv6Addrs...)
	return out
}

func canonicalDeviceIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return s
}
