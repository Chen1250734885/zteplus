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

const (
	meshProbeTimeout     = 400 * time.Millisecond // per node
	meshProbeConcurrency = 8
)

// meshReachProbe returns the current management IP of every given node MAC that
// answers on the LAN right now. MACs that do not answer are omitted.
type meshReachProbe func(macs []string) map[string]string

type meshDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// newMeshReachProbe confirms nodes that P1905DeviceInfo does not report as
// active. The ARP table only maps a node MAC to its current IP: completed entries
// can outlive the device, so a TCP answer (accept or refuse) is required as well.
// A node without a completed ARP entry has no address to ask and stays offline.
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
	if ctx == nil {
		ctx = context.Background()
	}
	ipByMAC := map[string]string{}
	for _, d := range ParseARP(arp) {
		// The EasyMesh tables only exist on ZTE stock firmware, whose LAN bridge is
		// br0. IsPrivate rules out public, CGNAT, link-local and multicast targets.
		if ip := net.ParseIP(d.IP).To4(); d.Interface == "br0" && ip.IsPrivate() {
			ipByMAC[normalizeMeshMAC(d.MAC)] = ip.String()
		}
	}

	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out = map[string]string{}
		sem = make(chan struct{}, meshProbeConcurrency)
	)
	for _, mac := range macs {
		ip := ipByMAC[mac]
		if ip == "" {
			continue
		}
		delete(ipByMAC, mac) // ask each node once
		sem <- struct{}{}
		wg.Add(1)
		go func(mac, ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			conn, err := dial(dialCtx, "tcp4", net.JoinHostPort(ip, "80"))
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
