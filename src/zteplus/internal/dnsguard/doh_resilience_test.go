package dnsguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type dohBlackholeConn struct {
	net.Conn
	dead   *atomic.Bool
	closed atomic.Bool
}

func (c *dohBlackholeConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func (c *dohBlackholeConn) Read(p []byte) (int, error) {
	for {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		if c.dead.Load() {
			time.Sleep(25 * time.Millisecond)
			continue
		}
		_ = c.Conn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		n, err := c.Conn.Read(p)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			continue
		}
		return n, err
	}
}

func (c *dohBlackholeConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.dead.Load() {
		// Simulate kernel TCP send buffer accepting small HTTP/2 frames while
		// the remote drops all packets silently (no RST/FIN).
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func TestDoHHTTP2Blackhole(t *testing.T) {
	t.Run("Ping", func(t *testing.T) { testBlackhole(t, false) })
	t.Run("ThreeFailures", func(t *testing.T) { testBlackhole(t, true) })
}
func testBlackhole(t *testing.T, reset bool) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, err := io.ReadAll(r.Body)
		if err != nil || len(q) < 12 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		parsed, err := ParseQuery(q)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := BuildAnswer(parsed, typeA, []byte{1, 2, 3, 4}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	var dials atomic.Int32
	var firstDead atomic.Bool
	baseDialer := &net.Dialer{Timeout: time.Second}

	r, err := newResolver(ResolverConfig{
		Strategy: "failover",
		Upstreams: []ResolverUpstream{
			{ID: "doh-1", Name: "Test DoH", Address: srv.URL + "/dns-query", Role: "domestic"},
		},
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	r.roots = pool
	r.setup()
	defer r.Close()

	// Replace transport dialer so connection #1 can be blackholed on demand while
	// preserving the HTTP/2 ping configuration built by newHTTPClient().
	wrapDial := func(c *http.Client) {
		tr := c.Transport.(*http.Transport)
		if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout <= 0 || tr.HTTP2.PingTimeout <= 0 {
			t.Fatal("missing HTTP/2 liveness checks")
		}
		tr.HTTP2.SendPingTimeout = 120 * time.Millisecond
		tr.HTTP2.PingTimeout = 120 * time.Millisecond
		if reset {
			tr.HTTP2.SendPingTimeout = time.Hour
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := dials.Add(1)
			raw, err := baseDialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if n == 1 {
				return &dohBlackholeConn{Conn: raw, dead: &firstDead}, nil
			}
			return raw, nil
		}
	}
	wrapDial(r.getHTTPClient())

	query, err := bootstrapQuery("example.com", 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	// Warmup establishes HTTP/2 connection #1.
	ctx0, cancel0 := context.WithTimeout(context.Background(), 2*time.Second)
	resp0, err := r.attempt(ctx0, r.upstreams[0], query, "udp")
	cancel0()
	if err != nil || len(resp0) < 12 {
		t.Fatalf("warmup DoH query failed: err=%v len=%d", err, len(resp0))
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 1 warmup dial, got %d", dials.Load())
	}

	// Blackhole connection #1 (simulating overnight PPPoE WAN IP change).
	firstDead.Store(true)

	first := r.getHTTPClient()
	if reset {
		for i := 1; i <= 3; i++ {
			ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			_, err := r.attempt(ctx, r.upstreams[0], query, "udp")
			cancel()
			if err == nil || dials.Load() != 1 || (r.getHTTPClient() != first) != (i == 3) {
				t.Fatalf("failure %d: err=%v dials=%d reset=%t", i, err, dials.Load(), r.getHTTPClient() != first)
			}
		}
		wrapDial(r.getHTTPClient())
	}
	recovered := false
	for i := 0; i < 6; i++ {
		qctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		resp, err := r.attempt(qctx, r.upstreams[0], query, "udp")
		cancel()
		if err == nil && len(resp) >= 12 {
			recovered = true
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !reset && r.getHTTPClient() != first {
		t.Fatal("PING did not recover independently")
	}
	if !recovered {
		t.Fatalf("DoH HTTP/2 did not recover from blackholed TCP connection (dials=%d)", dials.Load())
	}
	if dials.Load() < 2 {
		t.Fatalf("expected fresh TCP dial after blackhole, got dials=%d", dials.Load())
	}
}

func TestResetTransportReplacesHTTPClientWithoutAffectingCustomClient(t *testing.T) {
	r, err := newResolver(ResolverConfig{Strategy: "fastest"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	r.setup()
	first := r.getHTTPClient()
	r.resetTransport(false)
	second := r.getHTTPClient()
	if first == second {
		t.Fatal("transport not replaced on first failure burst")
	}
	r.resetTransport(false)
	if second != r.getHTTPClient() {
		t.Fatal("rapid retries should share a transport")
	}
	r.resetTransport(true)
	if second == r.getHTTPClient() {
		t.Fatal("WAN changes must bypass the rate limit")
	}

	custom := &http.Client{Timeout: time.Second}
	r2, err := newResolver(ResolverConfig{Strategy: "fastest"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	r2.http = custom
	r2.setup()
	r2.resetTransport(true)
	if r2.getHTTPClient() != custom {
		t.Fatal("resetTransport overwrote injected custom HTTP client")
	}
}

func TestDoHResponseErrorsKeepTransport(t *testing.T) {
	for _, status := range []int{400, 503, 200} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte("bad")) }))
		defer srv.Close()
		r, err := newResolver(ResolverConfig{Upstreams: []ResolverUpstream{{Address: srv.URL}}}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		r.roots = x509.NewCertPool()
		r.roots.AddCert(srv.Certificate())
		r.setup()
		defer r.Close()
		first := r.getHTTPClient()
		for range 3 {
			if _, err := r.attempt(t.Context(), r.upstreams[0], makeQuery("test.example", typeA, 1), "udp"); err == nil {
				t.Fatal("expected response error")
			}
		}
		if first != r.getHTTPClient() {
			t.Fatalf("HTTP %d reset transport", status)
		}
	}
}
