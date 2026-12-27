package stewards

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

const meshProbeTimeout = 400 * time.Millisecond

// meshReachProbe returns the current management IP of every given node MAC that
// answers on the LAN right now. MACs that do not answer are omitted.
type meshReachProbe func(macs []string) map[string]string

type meshDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// newMeshReachProbe confirms nodes that both stock tables report as inactive.
// The ARP table only maps a node MAC to its current IP: completed entries can
// outlive the device, so a TCP answer (accept or refuse) is required as well.
func newMeshReachProbe(ctx context.Context) meshReachProbe {
	return func(macs []string) map[string]string {
		arp, err := os.ReadFile("/proc/net/arp")
		if err != nil {
			return nil
		}
		return probeMeshNodes(ctx, macs, arp, (&net.Dialer{}).DialContext, meshProbeTimeout)
	}
}

func probeMeshNodes(ctx context.Context, macs []string, arp []byte, dial meshDialFunc, timeout time.Duration) map[string]string {
	ipByMAC := map[string]string{}
	for _, d := range ParseARP(arp) {
		mac, ip := normalizeMeshMAC(d.MAC), normalizeMeshIPv4(d.IP)
		if mac != "" && ip != "" {
			ipByMAC[mac] = ip
		}
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out = map[string]string{}
	)
	for _, mac := range macs {
		ip := ipByMAC[mac]
		if ip == "" {
			continue
		}
		wg.Add(1)
		go func(mac, ip string) {
			defer wg.Done()
			conn, err := dial(ctx, "tcp4", net.JoinHostPort(ip, "80"))
			if err == nil {
				_ = conn.Close()
			} else if !errors.Is(err, syscall.ECONNREFUSED) {
				return
			}
			mu.Lock()
			out[mac] = ip
			mu.Unlock()
		}(mac, ip)
	}
	wg.Wait()
	return out
}
