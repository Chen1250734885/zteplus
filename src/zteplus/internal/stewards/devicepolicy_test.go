package stewards

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestParseIPv6NeighAndRegistryMerge(t *testing.T) {
	raw := "" +
		"2001:0db8:0000:0000::10 dev br0 lladdr AA:BB:CC:DD:EE:01 REACHABLE\n" +
		"2001:db8::10 dev br0 lladdr aa-bb-cc-dd-ee-01 STALE\n" +
		"fd00::10 dev br0 lladdr aa:bb:cc:dd:ee:01 router DELAY\n" +
		"2001:db8::11 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n" +
		"fe80::1 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n" +
		"fe80::2%br0 dev br0 lladdr aa:bb:cc:dd:ee:01 STALE\n" +
		"ff02::fb dev br0 lladdr aa:bb:cc:dd:ee:01 PERMANENT\n" +
		"::1 dev lo lladdr aa:bb:cc:dd:ee:01 PERMANENT\n" +
		":: dev br0 lladdr aa:bb:cc:dd:ee:01 STALE\n" +
		"::ffff:192.168.5.10 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n" +
		"2001:db8::99 dev br0 FAILED\n" +
		"2001:db8::98 dev br0 lladdr aa:bb:cc:dd:ee:01 FAILED\n" +
		"2001:db8::97 dev br0 lladdr aa:bb:cc:dd:ee:01 INCOMPLETE\n" +
		"2001:db8::96 dev br0 lladdr 01:00:5e:00:00:01 REACHABLE\n" +
		"2001:db8::95 dev br0 lladdr 00:00:00:00:00:00 REACHABLE\n"

	got := ParseIPv6Neigh([]byte(raw))
	want := map[string][]string{
		"aa:bb:cc:dd:ee:01": {"2001:db8::10", "2001:db8::11", "fd00::10"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseIPv6Neigh = %+v, want %+v", got, want)
	}
	if ParseIPv6Neigh([]byte("fe80::1 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n")) != nil {
		t.Fatal("expected nil when only link-local rows exist")
	}

	// Verify ApplyIPv6Neighbors preserves existing primary IPv6 while deduplicating & sorting.
	devs := []model.Device{
		{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.5.10", IPv6: "2001:0db8::10", Online: true},
		{MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.5.11", Online: true},
		{MAC: "aa:bb:cc:dd:ee:03", Internal: true, Online: true},
	}
	ApplyIPv6Neighbors(devs, map[string][]string{
		"aa:bb:cc:dd:ee:01": {"2001:db8::10", "2001:db8::11", "fd00::10"},
		"aa:bb:cc:dd:ee:02": {"2001:db8::22", "2001:db8::20"},
		"aa:bb:cc:dd:ee:03": {"2001:db8::33"},
	})
	if devs[0].IPv6 != "2001:0db8::10" || !reflect.DeepEqual(devs[0].IPv6Addrs, []string{"2001:db8::10", "2001:db8::11", "fd00::10"}) {
		t.Fatalf("dev0 merge mismatch: %+v", devs[0])
	}
	if devs[1].IPv6 != "2001:db8::20" || !reflect.DeepEqual(devs[1].IPv6Addrs, []string{"2001:db8::20", "2001:db8::22"}) {
		t.Fatalf("dev1 fill mismatch: %+v", devs[1])
	}
	if len(devs[2].IPv6Addrs) != 0 {
		t.Fatalf("internal device must not receive IPv6Addrs: %+v", devs[2])
	}

	// Verify ApplyDeviceLinkMeta keeps IPv6Addrs populated with meta.IPv6 deduplicated.
	ApplyDeviceLinkMeta(devs[:1], map[string]DeviceLinkMeta{
		"aa:bb:cc:dd:ee:01": {IPv6: "2001:db8::12"},
	})
	if devs[0].IPv6 != "2001:db8::12" || !reflect.DeepEqual(devs[0].IPv6Addrs, []string{"2001:db8::10", "2001:db8::11", "2001:db8::12", "fd00::10"}) {
		t.Fatalf("ApplyDeviceLinkMeta IPv6Addrs mismatch: %+v", devs[0])
	}

	// Verify DeviceRegistry.SetIPv6Neighbors, nil preservation, slice cloning, and SetTraffic propagation.
	arpPath := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	reg := NewDeviceRegistry(arpPath, "", nil, func() time.Time { return now })
	reg.Refresh()
	reg.SetIPv6Neighbors(got)
	snap := reg.List()
	if snap[0].IPv6 != "2001:db8::10" || !reflect.DeepEqual(snap[0].IPv6Addrs, want["aa:bb:cc:dd:ee:01"]) {
		t.Fatalf("registry SetIPv6Neighbors mismatch: %+v", snap[0])
	}
	// Mutating returned slice must not mutate registry state.
	snap[0].IPv6Addrs[0] = "mutated"
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6Addrs[0] != "2001:db8::10" {
		t.Fatalf("registry slice was aliased: %+v", gotDev)
	}
	// nil map preserves known addresses.
	reg.SetIPv6Neighbors(nil)
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || len(gotDev.IPv6Addrs) != 3 {
		t.Fatalf("nil SetIPv6Neighbors should preserve existing addresses: %+v", gotDev)
	}
	// Empty non-nil map clears stale IPv6Addrs.
	reg.SetIPv6Neighbors(map[string][]string{})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || len(gotDev.IPv6Addrs) != 0 {
		t.Fatalf("empty SetIPv6Neighbors should clear stale addresses: %+v", gotDev)
	}
	// SetTraffic propagates IPv6Addrs cleanly.
	reg.SetTraffic([]model.Device{{MAC: "aa:bb:cc:dd:ee:01", IPv6: "2001:db8::15", IPv6Addrs: []string{"2001:db8::15", "2001:db8::10"}}})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "2001:db8::15" || !reflect.DeepEqual(gotDev.IPv6Addrs, []string{"2001:db8::10", "2001:db8::15"}) {
		t.Fatalf("SetTraffic did not propagate IPv6Addrs: %+v", gotDev)
	}
	// Empty neighbor snapshot clears rotated neighbor IPv6 from d.IPv6 when stockIPv6 is unset.
	reg.SetIPv6Neighbors(map[string][]string{})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "" || len(gotDev.IPv6Addrs) != 0 {
		t.Fatalf("stale neighbor IPv6 lingered in d.IPv6: %+v", gotDev)
	}
	// When stockIPv6 is set separately, clearing neighbor IPv6 preserves stock IPv6.
	reg.SetStockIPv6(map[string]string{"aa:bb:cc:dd:ee:01": "2001:db8::99"})
	reg.SetIPv6Neighbors(map[string][]string{"aa:bb:cc:dd:ee:01": {"2001:db8::50"}})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "2001:db8::99" || !reflect.DeepEqual(gotDev.IPv6Addrs, []string{"2001:db8::50"}) {
		t.Fatalf("stock IPv6 should stay separate from neighbor IPv6Addrs: %+v", gotDev)
	}
	reg.SetIPv6Neighbors(map[string][]string{})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "2001:db8::99" || len(gotDev.IPv6Addrs) != 0 {
		t.Fatalf("clearing neighbors should retain stock IPv6 only: %+v", gotDev)
	}
}
