package app

import (
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
)

func TestDNSFailureKeepsCaptureAndRaisesAlert(t *testing.T) {
	a, dp := newDecoupleApp(t)
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = true
		c.DNS.StockFallback = false
		c.DNS.Upstreams = []config.DNSUpstream{
			{ID: "dead-udp", Name: "Dead", Address: "127.0.0.1:1", Role: "domestic", Enabled: true},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := a.dns.ApplyResolverConfig(buildResolverConfig(a.store.Get(), a.dns.StockUpstream())); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	a.modeMu.Lock()
	if err := a.syncLocalDNSLocked(ctx, a.store.Get()); err != nil {
		a.modeMu.Unlock()
		t.Fatalf("syncLocalDNSLocked: %v", err)
	}
	a.modeMu.Unlock()
	if !dp.DNSCaptureActive() {
		t.Fatal("expected DNS capture active before failure")
	}

	// Trigger 5 consecutive uncached DNS failures while :1054 listener remains bound.
	q := buildAQueryForTest("fail.example")
	for range 5 {
		_ = a.dns.Process(q, "192.0.2.1", "udp")
	}

	a.inspectHealth()
	st := a.Status()
	if st.Adblock.DNSState != "failed" {
		t.Fatalf("Adblock.DNSState = %q, want failed", st.Adblock.DNSState)
	}
	hasUpstreamAlert := false
	for _, al := range st.Alerts {
		if al.Code == "dns_upstream_failed" {
			hasUpstreamAlert = true
		}
	}
	if !hasUpstreamAlert {
		t.Fatalf("expected dns_upstream_failed alert, got alerts=%+v", st.Alerts)
	}

	if err := a.reconcileDataplane(ctx); err != nil {
		t.Fatal(err)
	}
	if !dp.DNSCaptureActive() || dp.bypass != 0 {
		t.Fatal("upstream failures must not bypass DNS or tear down plugin redirects with stock fallback disabled")
	}
	// A failed probe must keep the latched alert even with just one sample.
	if err := a.dns.ApplyResolverConfig(buildResolverConfig(a.store.Get(), a.dns.StockUpstream())); err != nil {
		t.Fatal(err)
	}
	a.probeDNSRecovery(ctx)
	a.inspectHealth()
	if n, failed, _ := a.dns.RecentOutcomes(); n != 1 || failed != 1 || a.healthSample().DNSState != "failed" {
		t.Fatalf("outage probe: %d failures in %d", failed, n)
	}
	// A working replacement resolver clears the alert after a successful query.
	if err := a.dns.ApplyResolverConfig(dnsguard.ResolverConfig{StockAddress: a.dns.StockUpstream()}); err != nil {
		t.Fatal(err)
	}
	a.inspectHealth()
	if got := a.Status().Adblock.DNSState; got != "failed" {
		t.Fatalf("an empty sample window does not prove recovery: %q", got)
	}
	if got := a.healthSample().DNSState; got != "failed" {
		t.Fatalf("automation state = %s", got)
	}
	a.probeDNSRecovery(ctx)
	a.probeDNSRecovery(ctx)
	if n, failed, _ := a.dns.RecentOutcomes(); n != 1 || failed != 0 {
		t.Fatalf("probe outcomes = %d/%d", failed, n)
	}
	if err := a.dns.Stop(); err != nil {
		t.Fatal(err)
	}
	a.inspectHealth()
	if !a.upstreamFailureActive() || a.healthSample().DNSState != "down" {
		t.Fatal("listener stop must not report upstream recovery")
	}
	if err := a.dns.Start(); err != nil {
		t.Fatal(err)
	}
	a.inspectHealth()
	if got := a.Status().Adblock.DNSState; got != "answered" {
		t.Fatalf("after recovery: %q", got)
	}
	for _, alert := range a.Status().Alerts {
		if alert.Code == "dns_upstream_failed_recovered" {
			return
		}
	}
	t.Fatal("missing recovery notification")
}
