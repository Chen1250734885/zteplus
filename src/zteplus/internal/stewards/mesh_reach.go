package stewards

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	meshProbeTimeout     = 400 * time.Millisecond
	meshProbeConcurrency = 8
	// Only ZTE stock firmware has the EasyMesh tables, and its LAN bridge is br0.
	meshLANBridge = "br0"
)

// meshReachProbe returns the current management IP of every given node MAC that
// answers on the LAN right now. MACs that do not answer are omitted.
type meshReachProbe func(macs []string) map[string]string

type meshDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type meshProber struct {
	readARP    func() []byte
	readLeases func() []byte
	dial       meshDialFunc
	now        func() time.Time
	timeout    time.Duration // per node
}

// newMeshReachProbe confirms nodes that P1905DeviceInfo does not report as
// active. ARP entries and leases can outlive the device and only map a node MAC
// to an address, so a TCP answer (accept or refuse) is always required.
//
// Known limit: a connected node with neither a br0 ARP entry nor an unexpired
// lease has no address to ask and stays offline.
func newMeshReachProbe(ctx context.Context) meshReachProbe {
	read := func(path string) func() []byte {
		return func() []byte {
			b, _ := os.ReadFile(path)
			return b
		}
	}
	p := meshProber{
		readARP:    read("/proc/net/arp"),
		readLeases: read("/tmp/dhcp.leases"),
		dial:       (&net.Dialer{}).DialContext,
		now:        time.Now,
		timeout:    meshProbeTimeout,
	}
	return func(macs []string) map[string]string { return p.probe(ctx, macs) }
}

// meshProbeIPv4 accepts only RFC 1918 addresses, which rules out public, CGNAT,
// link-local, multicast and broadcast targets.
func meshProbeIPv4(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw)).To4()
	if ip == nil || !ip.IsPrivate() {
		return ""
	}
	return ip.String()
}

func meshARPAddresses(arp []byte) map[string]string {
	out := map[string]string{}
	for _, d := range ParseARP(arp) {
		if d.Interface != meshLANBridge {
			continue
		}
		mac, ip := normalizeMeshMAC(d.MAC), meshProbeIPv4(d.IP)
		if mac != "" && ip != "" {
			out[mac] = ip
		}
	}
	return out
}

// meshLeaseAddresses reads "<expiry> <mac> <ip> ..." lines that are still valid;
// expiry 0 means the lease never expires.
func meshLeaseAddresses(leases []byte, now time.Time) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(leases), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		expiry, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || (expiry != 0 && expiry <= now.Unix()) {
			continue
		}
		mac, ip := normalizeMeshMAC(f[1]), meshProbeIPv4(f[2])
		if mac != "" && ip != "" {
			out[mac] = ip
		}
	}
	return out
}

func (p meshProber) probe(ctx context.Context, macs []string) map[string]string {
	if ctx == nil {
		ctx = context.Background()
	}
	arp := meshARPAddresses(p.readARP())
	leases := meshLeaseAddresses(p.readLeases(), p.now())

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		out  = map[string]string{}
		seen = map[string]bool{}
		sem  = make(chan struct{}, meshProbeConcurrency)
	)
	for _, raw := range macs {
		mac := normalizeMeshMAC(raw)
		if mac == "" || seen[mac] {
			continue
		}
		seen[mac] = true
		ip, inARP := arp[mac]
		if !inARP {
			ip = leases[mac]
		}
		if ip == "" {
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if !p.answers(ctx, ip) {
				return
			}
			// The leased address may belong to another device by now. The dial just
			// refreshed ARP, so require it to map this node to the same address.
			if !inARP && meshARPAddresses(p.readARP())[mac] != ip {
				return
			}
			mu.Lock()
			out[mac] = ip
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func (p meshProber) answers(ctx context.Context, ip string) bool {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	conn, err := p.dial(ctx, "tcp4", net.JoinHostPort(ip, "80"))
	if err == nil {
		_ = conn.Close()
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}
