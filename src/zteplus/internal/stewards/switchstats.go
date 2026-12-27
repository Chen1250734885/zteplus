package stewards

import (
	"bytes"
	"context"
	"strconv"
	"time"

	"zteplus/internal/hwprofile"
)

type portReader func(port byte) (netCounters, bool)

// SwitchStats reads the physical port counters, including hardware-forwarded
// packets. The WAN and device samplers share the mapping and stock cache.
type SwitchStats struct {
	cmd    CommandRunner
	wan    string
	lan    uint16 // One bit per physical LAN port.
	direct portReader
	cache  *portCache
}

// NewZTESwitchStats requires a usable stock counter, not a particular model.
// Preserve the BE5100 baseline until its port mapping has been validated.
func NewZTESwitchStats(hw hwprofile.Profile, cmd CommandRunner) *SwitchStats {
	if hw.BoardType == "SR7100" || cmd == nil {
		return nil
	}
	s := probeSwitch(hw.Ports, cmd, nativeSwitchReader())
	if s != nil {
		c := new(portCache)
		if c.poll(OSProcReader{}, time.Now()) {
			s.cache = c
		}
	}
	return s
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
		switch p.Role {
		case "wan":
			if s.wan != "" {
				return nil
			}
			s.wan = p.Name
		case "lan":
			s.lan |= 1 << n
		}
	}
	if s.wan == "" || s.lan == 0 {
		return nil
	}
	return s
}

func (s *SwitchStats) read(iface string) (netCounters, bool) {
	if s.direct != nil {
		return s.direct(iface[3] - '0')
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	port := iface[3:]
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
