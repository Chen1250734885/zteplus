package stewards

import (
	"bytes"
	"context"
	"strconv"
	"sync"
	"time"

	"zteplus/internal/hwprofile"
)

type portReader func(port byte) (netCounters, bool)

// isVerifiedSwitchtstSHA256 gates direct /dev/switch_dev ioctl access to stock
// /bin/switchtst binaries whose Command=56 request layout (0x4a8 B, inbytes at
// +16, outbytes at +112) has been verified on live firmware.
func isVerifiedSwitchtstSHA256(sum string) bool {
	switch sum {
	case "4af2e149453d6759f3720e8e300c4ba50c0e0d80eabbe2a822b0744930e80a8a", // SR7420 V1.0.0.2B4.8000 / SR7410 7B4 (identical binary)
		"c6f3949098d58cd91d185b3cc43e2fd41c009c4b713eb7c8fbc44516ef1e8fd0": // SR7420 V1.0.0.3B6.8000 / SR7410 8B4 (identical binary)
		return true
	default:
		return false
	}
}

// SwitchStats reads the physical port counters, including hardware-forwarded
// packets. The WAN and device samplers share the mapping and stock cache.
type SwitchStats struct {
	portRoles
	roleMu      sync.Mutex // protects bridge snapshots shared by the two samplers
	cmd         CommandRunner
	bridge      hwprofile.FSReader
	direct      portReader
	cache       *portCache
	failMu      sync.Mutex
	failRetryAt [9]time.Time
}

type portRoles struct {
	wan        string
	wanPort    byte
	lan        uint16 // One bit per logical ethN.
	bridged    bool   // LAN membership confirmed from br0, not factory defaults.
	generation [9]uint32
	// silk maps ethN to the stock chassis silkscreen from DevInfo.DeviceSummary.
	silk map[string]string
}

// silkName returns the chassis silkscreen name for iface, or "" when the
// firmware exposes none.
func (p *portRoles) silkName(iface string) string {
	if p == nil || len(p.silk) == 0 {
		return ""
	}
	return p.silk[iface]
}

type portIdentity struct {
	name       string
	generation uint32
}

func (p *portRoles) identity(name string) portIdentity {
	id := portIdentity{name: name}
	if n, ok := ethIndex(name); ok {
		id.generation = p.generation[n]
	}
	return id
}

var defaultPortRoles = portRoles{wan: "eth0", lan: 0x1fe} // legacy eth1..eth8

func rolesForWAN(name string) portRoles {
	if name == "" {
		return defaultPortRoles
	}
	roles := portRoles{wan: name, lan: 0x1ff}
	if n, ok := ethIndex(name); ok {
		roles.wanPort = n
		roles.lan &^= 1 << n
	}
	return roles
}

func (s *SwitchStats) rolesOrDefault(wan string) portRoles {
	if s == nil {
		return rolesForWAN(wan)
	}
	return s.roles()
}

func (p *portRoles) isLANPort(name string) bool {
	n, ok := ethIndex(name)
	return ok && p.lan&(1<<n) != 0
}

func (p *portRoles) inBridge(name string) bool {
	return p.bridged && p.isLANPort(name)
}

func (s *SwitchStats) hasCounters() bool {
	return s != nil && (s.direct != nil || s.cmd != nil)
}

// verifiedSwitchBoards strictly allowlists router models whose switch port
// numbering, 64-bit hardware byte counters, and /proc/laninfo/portspeed
// semantics have been real-device validated. Other models stay on standard
// /proc/net/dev counters until individually verified to avoid port mismatches,
// 32-bit wraparound misreads, or subprocess fork storms on compact hardware.
var verifiedSwitchBoards = map[string]bool{
	"SR7410": true,
	"SR7420": true,
}

// NewZTESwitchStats enables hardware switch stats only for real-device-verified
// models with a usable fast counter source (either the verified read-only ioctl
// reader or /proc/laninfo/portspeed cache). With no fast source, keep only
// independently detected bridge roles, never a command in the sampling loops.
func NewZTESwitchStats(hw hwprofile.Profile, cmd CommandRunner) *SwitchStats {
	if !verifiedSwitchBoards[hw.BoardType] || !hw.ExplicitWANPort || cmd == nil {
		return nil
	}
	s := probeProfileSwitch(hw, cmd, nativeSwitchReader(), hwprofile.OSReader{})
	if !s.hasCounters() {
		return s
	}
	var pf portFile
	c := new(portCache)
	now := time.Now()
	if c.poll(&pf, now) {
		s.cache = c
		if _, ok := s.cached(s.wan, now); !ok && s.direct == nil {
			s.cache = nil
		}
	}
	pf.close()
	if s.direct == nil && s.cache == nil {
		return bridgeOnly(s.bridge)
	}
	return s
}

// Physical roles are useful even when accounting must use netdev. A nil
// command runner makes it impossible to poll switchtst in this mode.
func bridgeOnly(fs hwprofile.FSReader) *SwitchStats {
	if fs == nil {
		return nil
	}
	return &SwitchStats{bridge: fs}
}

func probeProfileSwitch(hw hwprofile.Profile, cmd CommandRunner, direct portReader, fs hwprofile.FSReader) *SwitchStats {
	dynamic := hw.UsesBridgePorts()
	s := probeSwitch(hw.SwitchProbePorts(), cmd, direct)
	if dynamic {
		if s == nil {
			return bridgeOnly(fs)
		}
		s.bridge = fs
	}
	return s
}

// Return a snapshot by value. A socket can leave and rejoin br0 between
// device samples. Invalidate only that socket's baseline if either loop
// observed the intervening role, even if its name and counters survived.
func (s *SwitchStats) roles() portRoles {
	if s == nil {
		return defaultPortRoles
	}
	s.roleMu.Lock()
	defer s.roleMu.Unlock()
	if s.bridge != nil {
		wan, lan := hwprofile.BridgePorts(s.bridge)
		changed := lan ^ s.lan
		for i := range s.generation {
			if changed&(1<<i) != 0 {
				s.generation[i]++
			}
		}
		s.wan, s.lan, s.bridged = wan, lan, true
		s.wanPort, _ = ethIndex(wan)
	}
	return s.portRoles
}

func probeSwitch(ports []hwprofile.EthPort, cmd CommandRunner, direct portReader) *SwitchStats {
	s := switchPorts(ports, cmd)
	if s == nil {
		return nil
	}
	if direct != nil {
		s.direct = direct
		if _, ok := s.read(s.wan); ok {
			return s
		}
		s.direct = nil
	}
	if _, ok := s.read(s.wan); !ok {
		return nil
	}
	return s
}

// switchtst uses the logical ethN index. The Port column in ethernetmac
// contains PHY IDs, which can be unrelated to this index.
func ethIndex(name string) (byte, bool) {
	if len(name) != 4 || name[:3] != "eth" {
		return 0, false
	}
	n := name[3] - '0'
	return n, n <= 8
}

func switchPorts(ports []hwprofile.EthPort, cmd CommandRunner) *SwitchStats {
	s := &SwitchStats{cmd: cmd}
	for _, p := range ports {
		n, ok := ethIndex(p.Name)
		if !ok {
			continue
		}
		if p.Name == s.wan || s.lan&(1<<n) != 0 {
			return nil
		}
		switch p.Role {
		case "wan":
			if s.wan != "" {
				return nil
			}
			s.wan = p.Name
			s.wanPort = n
		case "lan":
			s.lan |= 1 << n
		}
	}
	if s.wan == "" || s.lan == 0 {
		return nil
	}
	return s
}

// SetWANPort rebinds which physical switch port is accounted as WAN. The old
// WAN port returns to the LAN mask and the new one leaves it, so device
// attribution follows the override. It only accepts ports already present in
// the switch mapping and must be called before sampling starts.
func (s *SwitchStats) SetWANPort(name string) bool {
	if s == nil {
		return false
	}
	s.roleMu.Lock()
	defer s.roleMu.Unlock()
	if s.wan == "" {
		return false
	}
	n, ok := ethIndex(name)
	if !ok {
		return false
	}
	if name == s.wan {
		s.bridge = nil
		s.bridged = false
		return true
	}
	if s.lan&(1<<n) == 0 {
		return false
	}
	s.lan &^= 1 << n
	s.lan |= 1 << s.wanPort
	s.wan, s.wanPort = name, n
	s.bridge = nil
	s.bridged = false
	return true
}

// Mapping returns the active WAN port name and sorted LAN port names for
// diagnostics. Returns ("", nil) when s is nil.
func (s *SwitchStats) Mapping() (string, []string) {
	if s == nil {
		return "", nil
	}
	roles := s.roles()
	var lan []string
	for i := byte(0); i <= 8; i++ {
		if roles.lan&(1<<i) != 0 {
			lan = append(lan, "eth"+strconv.Itoa(int(i)))
		}
	}
	return roles.wan, lan
}

// Throttle the command fallback independently per missing, stalled, or
// repeatedly failing port when running in cache mode without a direct reader.
func (s *SwitchStats) readSample(iface string, now time.Time, healthy bool) (netCounters, bool) {
	n, ok := ethIndex(iface)
	if !ok {
		return netCounters{}, false
	}
	if c := s.cache; c != nil && s.direct == nil {
		if !healthy {
			c.mu.Lock()
			if now.Before(c.retryAt[n]) {
				c.mu.Unlock()
				return netCounters{}, false
			}
			c.retryAt[n] = now.Add(switchCheck)
			c.mu.Unlock()
		}
		s.failMu.Lock()
		if now.Before(s.failRetryAt[n]) {
			s.failMu.Unlock()
			return netCounters{}, false
		}
		s.failMu.Unlock()
	}
	ctr, ok := s.read(iface)
	if s.cache != nil && s.direct == nil {
		s.failMu.Lock()
		if ok {
			s.failRetryAt[n] = time.Time{}
		} else {
			s.failRetryAt[n] = now.Add(switchCheck)
		}
		s.failMu.Unlock()
	}
	return ctr, ok
}

func (s *SwitchStats) read(iface string) (netCounters, bool) {
	n, ok := ethIndex(iface)
	if !ok {
		return netCounters{}, false
	}
	if s.direct != nil {
		return s.direct(n)
	}
	if s.cmd == nil {
		return netCounters{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	port := strconv.Itoa(int(n))
	out, _, err := s.cmd.Run(ctx, "/bin/switchtst", "-gpstatics", port)
	if err != nil {
		return netCounters{}, false
	}
	var reported, inBytes, outBytes []byte
	for line := range bytes.Lines(out) {
		key, value, ok := bytes.Cut(line, []byte("="))
		if !ok {
			continue
		}
		switch string(bytes.TrimSpace(key)) {
		case "port":
			reported = bytes.TrimSpace(value)
		case "Statistics1.inbytes":
			inBytes = bytes.TrimSpace(value)
		case "Statistics1.outbytes":
			outBytes = bytes.TrimSpace(value)
		}
	}
	rx, rxErr := strconv.ParseUint(string(inBytes), 10, 64)
	tx, txErr := strconv.ParseUint(string(outBytes), 10, 64)
	if string(reported) != port || rxErr != nil || txErr != nil {
		return netCounters{}, false
	}
	return netCounters{Rx: rx, Tx: tx}, true
}
