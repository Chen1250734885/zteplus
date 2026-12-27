package stewards

import (
	"context"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/hwprofile"
)

// SwitchStats reads the physical port counters, including hardware-forwarded
// packets. The WAN and device samplers share this immutable mapping.
type SwitchStats struct {
	cmd CommandRunner
	wan string
	lan map[string]bool
}

// NewZTESwitchStats enables only the verified switchtst layout. Its port
// numbers are logical ethN indices, not the PHY IDs in ethernetmac.
func NewZTESwitchStats(hw hwprofile.Profile, cmd CommandRunner) *SwitchStats {
	if hw.BoardType != "SR7420" || cmd == nil {
		return nil
	}
	s := &SwitchStats{cmd: cmd, lan: make(map[string]bool)}
	for _, p := range hw.Ports {
		if len(p.Name) != 4 || !strings.HasPrefix(p.Name, "eth") || p.Name[3] < '0' || p.Name[3] > '8' {
			continue
		}
		switch p.Role {
		case "wan":
			if s.wan != "" {
				return nil
			}
			s.wan = p.Name
		case "lan":
			s.lan[p.Name] = true
		}
	}
	if s.wan == "" || len(s.lan) == 0 {
		return nil
	}
	return s
}

func (s *SwitchStats) read(iface string, fallback netCounters) netCounters {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	port := strings.TrimPrefix(iface, "eth")
	out, _, err := s.cmd.Run(ctx, "/bin/switchtst", "-gpstatics", port)
	if err != nil {
		return fallback
	}
	var reported, inBytes, outBytes string
	for line := range strings.Lines(string(out)) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "port":
			reported = strings.TrimSpace(value)
		case "Statistics1.inbytes":
			inBytes = strings.TrimSpace(value)
		case "Statistics1.outbytes":
			outBytes = strings.TrimSpace(value)
		}
	}
	rx, rxErr := strconv.ParseUint(inBytes, 10, 64)
	tx, txErr := strconv.ParseUint(outBytes, 10, 64)
	if reported != port || rxErr != nil || txErr != nil {
		return fallback
	}
	return netCounters{Rx: rx, Tx: tx, hardware: true}
}
