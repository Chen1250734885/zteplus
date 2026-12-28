package stewards

import (
	"context"
	"os"
	"testing"
	"time"
	"zteplus/internal/model"
)

type fakeLinkCmd struct {
	out map[string]string
}

func (f fakeLinkCmd) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	return []byte(f.out[key]), nil, nil
}

func TestFieldLinkMeter(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	wifi := map[string]map[string]*station{"wlan0": stations([]byte("Station " + mac + " (on wlan0)\n rx bytes: 400\n tx bytes: 600\n signal: -55 dBm\n tx bitrate: 1200.9 MBit/s\n"))}
	devs := []model.Device{{MAC: mac, Online: true, Interface: "wlan0"}, {MAC: "02:00:00:00:00:02", Online: true, Interface: "eth1"}}
	var m LinkMeter
	at := time.Now()
	sample := func(n int) {
		m.update(devs, map[string]int{"eth1": n}, wifi, map[string]netCounters{"eth1": wifi["wlan0"][mac].netCounters}, at)
		at = at.Add(2 * time.Second)
	}
	sample(1)
	wifi["wlan0"][mac].Rx += 200
	wifi["wlan0"][mac].Tx += 100
	sample(1)
	for _, d := range devs {
		if d.RxBps != 400 || d.TxBps != 800 || d.RateSource == "" {
			t.Fatal(d)
		}
	}
	if devs[0].Signal != -55 || devs[0].LinkMbps != 1200.9 {
		t.Fatal(devs[0])
	}
	sample(2)
	if devs[1].RateSource != "" {
		t.Fatal("shared port attributed to device")
	}
	wifi["wlan0"][mac].Rx = 1
	sample(1)
	for _, d := range devs {
		if d.RateSource != "" {
			t.Fatal("stale counter")
		}
	}
}

func TestApstatsFallbackAndMultiLANPorts(t *testing.T) {
	const macWifi = "02:00:00:00:00:11"
	const macEth4 = "02:00:00:00:00:14"
	const macEth0 = "02:00:00:00:00:10"

	rawApstats := "Tx Data Bytes = 999999\nRx Data Bytes = 888888\n" +
		"Node Level Stats: " + macWifi + " (under VAP wlan4)\n" +
		"Tx Data Bytes                   = 1000\n" +
		"Rx Data Bytes                   = 2000\n" +
		"Last tx rate                    = 2161800\n" +
		"Ack RSSI chain 1: RSSI -59 \t SNR 37\n" +
		"Ack RSSI chain 2: RSSI -65 \t SNR 31\n"

	parsed := apstatsStations([]byte(rawApstats))
	st := parsed[macWifi]
	if st == nil || !st.rxOK || !st.txOK || st.Tx != 1000 || st.Rx != 2000 {
		t.Fatalf("unexpected apstats station: %+v", st)
	}
	if st.signal != -59 || st.link != 2161.8 {
		t.Fatalf("unexpected signal/link: signal=%d link=%v", st.signal, st.link)
	}

	// Verify multi-LAN port support (eth1..eth4) while excluding eth0 (WAN).
	devs := []model.Device{
		{MAC: macWifi, Online: true, Interface: "wlan4"},
		{MAC: macEth4, Online: true, Interface: "eth4"},
		{MAC: macEth0, Online: true, Interface: "eth0"},
	}
	wifi := map[string]map[string]*station{"wlan4": parsed}
	nets := map[string]netCounters{
		"eth4": {Rx: 500, Tx: 1000},
		"eth0": {Rx: 500, Tx: 1000},
	}
	ports := map[string]int{"wlan4": 1, "eth4": 1, "eth0": 1}
	var m LinkMeter
	t0 := time.Now()
	m.update(devs, ports, wifi, nets, t0)
	parsed[macWifi].Tx += 500
	parsed[macWifi].Rx += 250
	nets["eth4"] = netCounters{Rx: 750, Tx: 1500}
	nets["eth0"] = netCounters{Rx: 750, Tx: 1500}
	m.update(devs, ports, wifi, nets, t0.Add(2*time.Second))

	if devs[0].RateSource != "wifi" || devs[0].RxBps != 2000 || devs[0].TxBps != 1000 || devs[0].Signal != -59 || devs[0].LinkMbps != 2161.8 {
		t.Fatalf("wifi apstats device mismatch: %+v", devs[0])
	}
	if devs[1].RateSource != "port" || devs[1].RxBps != 2000 || devs[1].TxBps != 1000 {
		t.Fatalf("eth4 LAN device mismatch: %+v", devs[1])
	}
	if devs[2].RateSource != "" {
		t.Fatalf("WAN eth0 should not be attributed as LAN port: %+v", devs[2])
	}

	// Verify Sample falls back to Qualcomm apstats + wlanconfig when iw returns empty output.
	cmd := fakeLinkCmd{out: map[string]string{
		"/sbin/iw dev wlan4 station dump": "",
		"/sbin/apstats -v -i wlan4 -R":    rawApstats,
		"/sbin/wlanconfig wlan4 list sta": "ADDR AID CHAN TXRATE RXRATE RSSI MINRSSI MAXRSSI IDLE TXSEQ RXSEQ CAPS XCAPS ACAPS ERP STATE MAXRATE HTCAPS VHTCAPS ASSOCTIME IEs MODE RXNSS TXNSS PSMODE\n" +
			macWifi + " 1 44 2161M 1441M -49 -54 -37 0 0 65535 EPsR EBOI NULL 0 b 2882400 AWPSM gGs 00:00:00 RSN WME IEEE80211_MODE_11BEA_EHT160 2 2 0\n",
	}}
	sampleDevs := []model.Device{{MAC: macWifi, Online: true, Interface: "wlan4"}}
	var m2 LinkMeter
	m2.Sample(sampleDevs, cmd)
	if sampleDevs[0].Signal != -49 || sampleDevs[0].LinkMbps != 2161.8 || sampleDevs[0].WiFiMode != "Wi-Fi 7 · 160MHz" {
		t.Fatalf("Sample Qualcomm fallback did not populate combined RSSI/link/mode: %+v", sampleDevs[0])
	}

	// Ensure DeviceRegistry.SetTraffic preserves Signal, LinkMbps, and WiFiMode.
	arpPath := t.TempDir() + "/arp"
	if err := os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 "+macWifi+" * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := NewDeviceRegistry(arpPath, "", nil, func() time.Time { return t0 })
	reg.Refresh()
	reg.SetTraffic(sampleDevs)
	got := reg.List()
	if len(got) != 1 || got[0].Signal != -49 || got[0].LinkMbps != 2161.8 || got[0].WiFiMode != "Wi-Fi 7 · 160MHz" {
		t.Fatalf("DeviceRegistry.SetTraffic dropped wifi telemetry: %+v", got)
	}
}

func TestApplyLaninfoRatesFallbackAndEdgeCases(t *testing.T) {
	const (
		macFallback = "02:00:00:00:00:21"
		macWiFi     = "02:00:00:00:00:22"
		macPort     = "02:00:00:00:00:23"
		macOffline  = "02:00:00:00:00:24"
		macInternal = "02:00:00:00:00:25"
	)
	deltaCalls := 0
	m := &LinkMeter{
		OnDelta: func(string, uint64, uint64, string, time.Time) { deltaCalls++ },
	}
	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	devs := []model.Device{
		{MAC: macFallback, Online: true},
		{MAC: macWiFi, Online: true, RateSource: "wifi", RxBps: 777, TxBps: 888},
		{MAC: macPort, Online: true, RateSource: "port", RxBps: 333, TxBps: 444},
		{MAC: macOffline, Online: false},
		{MAC: macInternal, Online: true, Internal: true},
	}
	links := map[string]DeviceLinkMeta{
		macFallback: {Active: true, RxBytes: 1000, TxBytes: 2000},
		macWiFi:     {Active: true, RxBytes: 1000, TxBytes: 2000},
		macPort:     {Active: true, RxBytes: 1000, TxBytes: 2000},
		macOffline:  {Active: false, RxBytes: 1000, TxBytes: 2000},
		macInternal: {Active: true, RxBytes: 1000, TxBytes: 2000},
	}

	// 1. Baseline call: no rate yet.
	m.ApplyLaninfoRates(devs, links, base)
	if devs[0].RateSource != "" || devs[0].RxBps != 0 || devs[0].TxBps != 0 {
		t.Fatalf("expected baseline tick to leave RateSource empty, got %+v", devs[0])
	}

	// 2. Short interval (< 5s) with changed counters must not divide by 2s.
	links[macFallback] = DeviceLinkMeta{Active: true, RxBytes: 26000, TxBytes: 7000}
	devs[0].RateSource, devs[0].RxBps, devs[0].TxBps = "", 0, 0
	m.ApplyLaninfoRates(devs, links, base.Add(2*time.Second))
	if devs[0].RateSource != "" {
		t.Fatalf("short interval <5s should not publish laninfo rate, got %+v", devs[0])
	}

	// 3. Valid 25s interval computes exact average rate (25000*8/25 = 8000, 5000*8/25 = 1600)
	//    without disturbing wifi/port/offline/internal entries or calling OnDelta.
	m.ApplyLaninfoRates(devs, links, base.Add(25*time.Second))
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 8000 || devs[0].TxBps != 1600 {
		t.Fatalf("laninfo rate mismatch: %+v", devs[0])
	}
	if devs[1].RateSource != "wifi" || devs[1].RxBps != 777 || devs[1].TxBps != 888 {
		t.Fatalf("wifi device overwritten: %+v", devs[1])
	}
	if devs[2].RateSource != "port" || devs[2].RxBps != 333 || devs[2].TxBps != 444 {
		t.Fatalf("port device overwritten: %+v", devs[2])
	}
	if devs[3].RateSource != "" || devs[4].RateSource != "" {
		t.Fatalf("offline/internal device should stay unrated: %+v %+v", devs[3], devs[4])
	}
	if deltaCalls != 0 {
		t.Fatalf("ApplyLaninfoRates must not invoke OnDelta, got %d calls", deltaCalls)
	}

	// 4. Cached unchanged snapshot at +30s (5s after last refresh) holds last rate.
	devs[0].RateSource, devs[0].RxBps, devs[0].TxBps = "", 0, 0
	m.ApplyLaninfoRates(devs, links, base.Add(30*time.Second))
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 8000 || devs[0].TxBps != 1600 {
		t.Fatalf("cached unchanged snapshot did not hold rate: %+v", devs[0])
	}

	// 5. Next refresh at +50s computes true 25s interval (not 20s spike).
	links[macFallback] = DeviceLinkMeta{Active: true, RxBytes: 51000, TxBytes: 12000}
	devs[0].RateSource, devs[0].RxBps, devs[0].TxBps = "", 0, 0
	m.ApplyLaninfoRates(devs, links, base.Add(50*time.Second))
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 8000 || devs[0].TxBps != 1600 {
		t.Fatalf("post-cache refresh spiked or drifted: %+v", devs[0])
	}

	// 6. Unchanged counters beyond hold window (35s) drop cleanly to 0 bps.
	devs[0].RateSource, devs[0].RxBps, devs[0].TxBps = "", 0, 0
	m.ApplyLaninfoRates(devs, links, base.Add(90*time.Second))
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 0 || devs[0].TxBps != 0 {
		t.Fatalf("idle device past hold window should report 0 laninfo bps: %+v", devs[0])
	}

	// 7. Counter reset clears rate and re-baselines cleanly.
	links[macFallback] = DeviceLinkMeta{Active: true, RxBytes: 500, TxBytes: 100}
	devs[0].RateSource, devs[0].RxBps, devs[0].TxBps = "", 0, 0
	m.ApplyLaninfoRates(devs, links, base.Add(100*time.Second))
	if devs[0].RateSource != "" || devs[0].RxBps != 0 || devs[0].TxBps != 0 {
		t.Fatalf("counter reset should clear rate and re-baseline: %+v", devs[0])
	}

	// 8. Subsequent valid delta after reset works again.
	links[macFallback] = DeviceLinkMeta{Active: true, RxBytes: 1500, TxBytes: 600}
	m.ApplyLaninfoRates(devs, links, base.Add(110*time.Second))
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 800 || devs[0].TxBps != 400 {
		t.Fatalf("post-reset laninfo rate mismatch: %+v", devs[0])
	}

	// 9. Stale interval (> 180s) resets baseline instead of averaging hours.
	links[macFallback] = DeviceLinkMeta{Active: true, RxBytes: 999999, TxBytes: 999999}
	devs[0].RateSource, devs[0].RxBps, devs[0].TxBps = "", 0, 0
	m.ApplyLaninfoRates(devs, links, base.Add(400*time.Second))
	if devs[0].RateSource != "" {
		t.Fatalf("stale interval >180s must reset baseline: %+v", devs[0])
	}

	// 10. Clock moving backwards resets baseline safely.
	links[macFallback] = DeviceLinkMeta{Active: true, RxBytes: 1005000, TxBytes: 1005000}
	m.ApplyLaninfoRates(devs, links, base.Add(390*time.Second))
	if devs[0].RateSource != "" {
		t.Fatalf("backward clock jump must reset baseline: %+v", devs[0])
	}

	// 11. Empty links clears stale baseline map.
	m.ApplyLaninfoRates(devs, nil, base.Add(400*time.Second))
	if len(m.laninfoPrev) != 0 {
		t.Fatalf("expected empty links to clear laninfoPrev, got %+v", m.laninfoPrev)
	}
}

func TestApplyLaninfoRatesSnapshot60sCacheCycle(t *testing.T) {
	const mac = "02:00:00:00:00:31"
	m := &LinkMeter{}
	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	makeDevs := func() []model.Device { return []model.Device{{MAC: mac, Online: true}} }

	// seq=1 baseline at t=0.
	links1 := map[string]DeviceLinkMeta{mac: {Active: true, RxBytes: 1000, TxBytes: 500}}
	devs := makeDevs()
	m.ApplyLaninfoRatesSnapshot(devs, links1, base, 1, base)
	if devs[0].RateSource != "" {
		t.Fatalf("baseline seq=1 should leave RateSource empty, got %+v", devs[0])
	}

	// seq=2 at t=60s: 60000B rx / 60s = 8000 bps, 15000B tx / 60s = 2000 bps.
	fetched2 := base.Add(60 * time.Second)
	links2 := map[string]DeviceLinkMeta{mac: {Active: true, RxBytes: 61000, TxBytes: 15500}}
	devs = makeDevs()
	m.ApplyLaninfoRatesSnapshot(devs, links2, fetched2, 2, fetched2)
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 8000 || devs[0].TxBps != 2000 {
		t.Fatalf("seq=2 rate mismatch: %+v", devs[0])
	}

	// Repeated polls seeing cached seq=2 across full 60s standalone TTL (including >35s!)
	// must hold the valid rate cleanly without dropping to 0.
	for _, age := range []time.Duration{10 * time.Second, 40 * time.Second, 58 * time.Second, 94 * time.Second} {
		devs = makeDevs()
		m.ApplyLaninfoRatesSnapshot(devs, links2, fetched2, 2, fetched2.Add(age))
		if devs[0].RateSource != "laninfo" || devs[0].RxBps != 8000 || devs[0].TxBps != 2000 {
			t.Fatalf("cached seq=2 dropped rate at age=%v: %+v", age, devs[0])
		}
	}

	// Past 95s hold window, stale cached seq=2 drops to 0.
	devs = makeDevs()
	m.ApplyLaninfoRatesSnapshot(devs, links2, fetched2, 2, fetched2.Add(96*time.Second))
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 0 || devs[0].TxBps != 0 {
		t.Fatalf("stale seq=2 past 95s should report 0 bps: %+v", devs[0])
	}

	// New seq=3 at t=120s with ZERO byte delta resets idle client accurately to 0 bps
	// and advances baseline to t=120s.
	fetched3 := base.Add(120 * time.Second)
	devs = makeDevs()
	m.ApplyLaninfoRatesSnapshot(devs, links2, fetched3, 3, fetched3)
	if devs[0].RateSource != "laninfo" || devs[0].RxBps != 0 || devs[0].TxBps != 0 {
		t.Fatalf("idle new seq=3 should reset rate to 0 bps: %+v", devs[0])
	}
	if prev := m.laninfoPrev[mac]; !prev.at.Equal(fetched3) || prev.seq != 3 {
		t.Fatalf("idle new seq=3 did not advance baseline: %+v", prev)
	}
}
