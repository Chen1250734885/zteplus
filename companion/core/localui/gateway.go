package localui

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus-companion/core/webclient"
)

// GatewayInfo describes the auto-detected local router gateway, optional ZTE
// fingerprint verification results, and fallback candidate addresses for the
// connect screen.
type GatewayInfo struct {
	Detected       string   `json:"detected,omitempty"`
	Source         string   `json:"source,omitempty"`
	Candidates     []string `json:"candidates,omitempty"`
	ZTERouters     []string `json:"zte_routers,omitempty"`
	Recommended    string   `json:"recommended,omitempty"`
	GatewayIsZTE   *bool    `json:"gateway_is_zte,omitempty"`
	Probed         bool     `json:"probed,omitempty"`
	Scanned        bool     `json:"scanned,omitempty"`
	ScannedSubnets []string `json:"scanned_subnets,omitempty"`
}

// zteHostProbeFunc reports whether a local private IPv4 host serves the stock
// ZTE unauthenticated login-token endpoint.
type zteHostProbeFunc func(ctx context.Context, host string, timeout time.Duration) bool

// lanScanSubnet represents one private IPv4 /24 subnet derived from a local
// non-VPN network interface for user-initiated LAN discovery.
type lanScanSubnet struct {
	Prefix    [3]byte
	SkipHosts map[byte]bool
}

func (s lanScanSubnet) CIDR() string {
	return fmt.Sprintf("%d.%d.%d.0/24", s.Prefix[0], s.Prefix[1], s.Prefix[2])
}

// isPrivateRouterIPv4 reports whether ip is a private RFC1918 LAN IPv4 address
// suitable as a home router gateway. It explicitly rejects loopback, link-local,
// CGNAT (100.64.0.0/10, e.g. Tailscale), and benchmark/Fake-IP ranges
// (198.18.0.0/15, e.g. virtual TUN / Fake-IP ranges).
func isPrivateRouterIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil || v4.IsUnspecified() || v4.IsLoopback() || v4.IsMulticast() || v4.IsLinkLocalUnicast() {
		return false
	}
	// Reject Fake-IP (198.18.0.0/15) and CGNAT/Tailscale (100.64.0.0/10).
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return false
	}
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	// RFC1918 only: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
	switch {
	case v4[0] == 10:
		return true
	case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
		return true
	case v4[0] == 192 && v4[1] == 168:
		return true
	default:
		return false
	}
}

func isVirtualOrVPNInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, token := range []string{
		"utun", "tun", "tap", "wg", "wireguard", "tailscale",
		"meta", "wintun",
		"zerotier", "ppp", "vpn", "docker", "veth", "br-", "virbr",
		"vmnet", "vbox", "vethernet", "hyper-v", "wsl", "loopback",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// inferRouterCandidatesFromInterfaces extracts likely router ".1" gateway IPs
// from active non-VPN RFC1918 IPv4 interfaces on this host.
func inferRouterCandidatesFromInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualOrVPNInterfaceName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || !isPrivateRouterIPv4(v4) {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 16 || ones > 30 {
				continue
			}
			gw := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				gw[i] = v4[i] & ipNet.Mask[i]
			}
			gw[3] |= 1
			if gw.Equal(v4) || !isPrivateRouterIPv4(gw) {
				continue
			}
			s := gw.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// detectGatewayInfo probes the OS default route first and falls back to local
// private interface subnet inference. It performs zero network I/O.
func detectGatewayInfo() GatewayInfo {
	info := GatewayInfo{}
	seen := map[string]bool{}
	addCandidate := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		if parsed := net.ParseIP(ip); parsed == nil || !isPrivateRouterIPv4(parsed) {
			return
		}
		seen[ip] = true
		info.Candidates = append(info.Candidates, ip)
	}

	if gw, source := detectPlatformDefaultGateway(); gw != "" {
		if parsed := net.ParseIP(gw); parsed != nil && isPrivateRouterIPv4(parsed) {
			info.Detected = parsed.To4().String()
			info.Source = source
			addCandidate(info.Detected)
		}
	}
	for _, cand := range inferRouterCandidatesFromInterfaces() {
		addCandidate(cand)
		if info.Detected == "" {
			info.Detected = cand
			info.Source = "interface"
		}
	}
	addCandidate("192.168.5.1")
	return info
}

func probeZTEHostFast(ctx context.Context, host string, timeout time.Duration) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil || !isPrivateRouterIPv4(ip) {
		return false
	}
	return webclient.ProbeZTERouter(ctx, ip.To4().String(), timeout)
}

func dialTCPFast(ctx context.Context, host string, port int, timeout time.Duration) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil || !isPrivateRouterIPv4(ip) {
		return false
	}
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.To4().String(), strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func orderZTERouters(ips []string, detected string) []string {
	sort.Slice(ips, func(i, j int) bool {
		a, b := ips[i], ips[j]
		rank := func(s string) int {
			if detected != "" && s == detected {
				return 0
			}
			if s == "192.168.5.1" {
				return 1
			}
			return 2
		}
		ra, rb := rank(a), rank(b)
		if ra != rb {
			return ra < rb
		}
		ipa, ipb := net.ParseIP(a).To4(), net.ParseIP(b).To4()
		if ipa != nil && ipb != nil {
			return bytes.Compare(ipa, ipb) < 0
		}
		return a < b
	})
	return ips
}

func finalizeGatewayProbe(base GatewayInfo, zteSet map[string]bool, allCandidates []string, scannedSubnets []string) GatewayInfo {
	out := base
	out.Probed = true
	if len(scannedSubnets) > 0 {
		out.ScannedSubnets = append([]string(nil), scannedSubnets...)
	}

	zteList := make([]string, 0, len(zteSet))
	for ip, ok := range zteSet {
		if ok {
			zteList = append(zteList, ip)
		}
	}
	zteList = orderZTERouters(zteList, base.Detected)
	out.ZTERouters = zteList

	if base.Detected != "" {
		isZTE := zteSet[base.Detected]
		out.GatewayIsZTE = &isZTE
	}

	switch {
	case base.Detected != "" && zteSet[base.Detected]:
		out.Recommended = base.Detected
	case zteSet["192.168.5.1"]:
		out.Recommended = "192.168.5.1"
	case len(zteList) > 0:
		out.Recommended = zteList[0]
	default:
		// Never blindly recommend a non-ZTE gateway (for example, an upstream
		// soft router or optical modem); fall back to the stock ZTE address.
		out.Recommended = "192.168.5.1"
	}

	seen := map[string]bool{}
	ordered := make([]string, 0, len(zteList)+len(allCandidates)+1)
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		if parsed := net.ParseIP(ip); parsed == nil || !isPrivateRouterIPv4(parsed) {
			return
		}
		seen[ip] = true
		ordered = append(ordered, ip)
	}
	for _, ip := range zteList {
		add(ip)
	}
	add("192.168.5.1")
	if base.Detected != "" {
		add(base.Detected)
	}
	for _, ip := range allCandidates {
		add(ip)
	}
	out.Candidates = ordered
	return out
}

// probeGatewayCandidates verifies which local gateway/interface candidates
// actually serve a ZTE router login-token endpoint so upstream soft routers
// are never auto-selected by mistake.
func probeGatewayCandidates(ctx context.Context, base GatewayInfo, extraHosts []string, probe zteHostProbeFunc) GatewayInfo {
	seen := map[string]bool{}
	var candidates []string
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		parsed := net.ParseIP(ip)
		if parsed == nil || !isPrivateRouterIPv4(parsed) {
			return
		}
		s := parsed.To4().String()
		if seen[s] {
			return
		}
		seen[s] = true
		candidates = append(candidates, s)
	}
	add(base.Detected)
	for _, c := range base.Candidates {
		add(c)
	}
	for _, h := range extraHosts {
		add(h)
	}
	add("192.168.5.1")

	if probe == nil {
		out := base
		out.Candidates = candidates
		return out
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		zteSet = map[string]bool{}
	)
	for _, ip := range candidates {
		ip := ip
		wg.Add(1)
		go func() {
			defer wg.Done()
			if probe(pctx, ip, 700*time.Millisecond) {
				mu.Lock()
				zteSet[ip] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return finalizeGatewayProbe(base, zteSet, candidates, nil)
}

// activePrivateScanSubnets derives up to two active non-VPN private IPv4 /24
// subnets from local interfaces, prioritizing the subnet that contains
// preferredGateway.
func activePrivateScanSubnets(preferredGateway string) []lanScanSubnet {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	byPrefix := map[[3]byte]*lanScanSubnet{}
	var order [][3]byte
	addPrefix := func(v4 net.IP, skipSelf bool) {
		if v4 == nil || !isPrivateRouterIPv4(v4) {
			return
		}
		pfx := [3]byte{v4[0], v4[1], v4[2]}
		sub, exists := byPrefix[pfx]
		if !exists {
			sub = &lanScanSubnet{Prefix: pfx, SkipHosts: map[byte]bool{}}
			byPrefix[pfx] = sub
			order = append(order, pfx)
		}
		if skipSelf {
			sub.SkipHosts[v4[3]] = true
		}
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualOrVPNInterfaceName(iface.Name) {
			continue
		}
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || !isPrivateRouterIPv4(v4) {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 16 || ones > 30 {
				continue
			}
			addPrefix(v4, true)
		}
	}

	var prefPfx [3]byte
	hasPref := false
	if gw := net.ParseIP(strings.TrimSpace(preferredGateway)).To4(); gw != nil && isPrivateRouterIPv4(gw) {
		prefPfx = [3]byte{gw[0], gw[1], gw[2]}
		hasPref = true
	}

	var out []lanScanSubnet
	added := map[[3]byte]bool{}
	if hasPref {
		if sub, ok := byPrefix[prefPfx]; ok {
			out = append(out, *sub)
			added[prefPfx] = true
		}
	}
	for _, pfx := range order {
		if added[pfx] {
			continue
		}
		out = append(out, *byPrefix[pfx])
		added[pfx] = true
		if len(out) >= 2 {
			break
		}
	}
	return out
}

// scanLANForZTERouters scans candidate gateways plus the local private /24
// subnets (on explicit user request) to find ZTE routers even when operating
// in wired AP/bridge mode with a DHCP-assigned non-.1 address.
func scanLANForZTERouters(
	ctx context.Context,
	base GatewayInfo,
	extraHosts []string,
	subnets []lanScanSubnet,
	tcpProbe func(ctx context.Context, host string, port int, timeout time.Duration) bool,
	zteProbe zteHostProbeFunc,
) GatewayInfo {
	if zteProbe == nil {
		return probeGatewayCandidates(ctx, base, extraHosts, nil)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	seenTarget := map[string]bool{}
	var (
		priorityTargets []string
		scanTargets     []string
		scannedCIDRs    []string
	)
	addTarget := func(ip string, priority bool) {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			return
		}
		parsed := net.ParseIP(ip)
		if parsed == nil || !isPrivateRouterIPv4(parsed) {
			return
		}
		s := parsed.To4().String()
		if seenTarget[s] {
			return
		}
		seenTarget[s] = true
		if priority {
			priorityTargets = append(priorityTargets, s)
		}
		scanTargets = append(scanTargets, s)
	}

	addTarget(base.Detected, true)
	addTarget("192.168.5.1", true)
	for _, c := range base.Candidates {
		addTarget(c, true)
	}
	for _, h := range extraHosts {
		addTarget(h, true)
	}
	if len(subnets) > 2 {
		subnets = subnets[:2]
	}
	for _, sub := range subnets {
		scannedCIDRs = append(scannedCIDRs, sub.CIDR())
		for hostByte := 1; hostByte <= 254; hostByte++ {
			if sub.SkipHosts[byte(hostByte)] {
				continue
			}
			ip := net.IPv4(sub.Prefix[0], sub.Prefix[1], sub.Prefix[2], byte(hostByte)).String()
			addTarget(ip, false)
		}
	}

	const workers = 48
	jobs := make(chan string, workers*2)
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		zteSet = map[string]bool{}
	)
	workerCount := workers
	if len(scanTargets) < workerCount {
		workerCount = len(scanTargets)
	}
	if workerCount < 1 {
		workerCount = 1
	}
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if sctx.Err() != nil {
					return
				}
				if tcpProbe != nil && !tcpProbe(sctx, ip, webclient.DefaultPort, 350*time.Millisecond) {
					continue
				}
				if zteProbe(sctx, ip, 700*time.Millisecond) {
					mu.Lock()
					zteSet[ip] = true
					mu.Unlock()
				}
			}
		}()
	}
	for _, ip := range scanTargets {
		select {
		case jobs <- ip:
		case <-sctx.Done():
		}
		if sctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()

	res := finalizeGatewayProbe(base, zteSet, priorityTargets, scannedCIDRs)
	res.Scanned = true
	return res
}

// parseLinuxProcNetRoute extracts the lowest-metric private RFC1918 default
// IPv4 gateway from /proc/net/route, ignoring VPN/TUN virtual interfaces.
func parseLinuxProcNetRoute(content string) string {
	bestMetric := int(^uint(0) >> 1)
	bestGW := ""
	for i, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(raw)
		if len(fields) < 8 {
			continue
		}
		iface := fields[0]
		if isVirtualOrVPNInterfaceName(iface) {
			continue
		}
		dest := fields[1]
		gwHex := fields[2]
		if dest != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x3 != 0x3 { // RTF_UP | RTF_GATEWAY
			continue
		}
		gwVal, err := strconv.ParseUint(gwHex, 16, 32)
		if err != nil || gwVal == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gwVal))
		ip := net.IPv4(b[0], b[1], b[2], b[3])
		if !isPrivateRouterIPv4(ip) {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		if metric < bestMetric {
			bestMetric = metric
			bestGW = ip.String()
		}
	}
	return bestGW
}

// parseDarwinRouteOutput parses `route -n get default` output.
func parseDarwinRouteOutput(out string) string {
	var gw, iface string
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "gateway:") {
			gw = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		} else if strings.HasPrefix(line, "interface:") {
			iface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	if isVirtualOrVPNInterfaceName(iface) {
		return ""
	}
	ip := net.ParseIP(gw)
	if ip == nil || !isPrivateRouterIPv4(ip) {
		return ""
	}
	return ip.To4().String()
}

// parseDarwinNetstatOutput parses `netstat -rn -f inet` output to find a
// non-VPN private default gateway.
func parseDarwinNetstatOutput(out string) string {
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		iface := fields[len(fields)-1]
		if isVirtualOrVPNInterfaceName(iface) {
			continue
		}
		ip := net.ParseIP(fields[1])
		if ip != nil && isPrivateRouterIPv4(ip) {
			return ip.To4().String()
		}
	}
	return ""
}
