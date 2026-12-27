package stewards

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"syscall"
	"testing"
	"time"
)

func meshStaleFixture(p1905Active, lanActive string) (cfg, p1905, lan string) {
	cfg = `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Mode" val="2"/><DM name="Enable" val="1"/></Row></Tbl>`
	p1905 = fmt.Sprintf(`<Tbl name="P1905DeviceInfo" RowCount="1"><Row No="0"><DM name="MacAddr" val="aa:bb:cc:00:00:01"/><DM name="ModelName" val="ZXSLC SR7105"/><DM name="Active" val="%s"/></Row></Tbl>`, p1905Active)
	lan = fmt.Sprintf(`<Tbl name="LaninfoDev" RowCount="2">
		<Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:01"/><DM name="IPAddress" val="192.0.2.11"/><DM name="Active" val="%s"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="2"/><DM name="Interface" val="wlan7"/></Row>
		<Row No="1"><DM name="MACAddress" val="11:22:33:44:55:01"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:01"/></Row>
	</Tbl>`, lanActive)
	return cfg, p1905, lan
}

func TestMeshNodeOnlineEvidence(t *testing.T) {
	answers := func([]string) map[string]string {
		return map[string]string{"aa:bb:cc:00:00:01": "192.0.2.21"}
	}
	silent := func([]string) map[string]string { return nil }
	for _, tc := range []struct {
		name, p1905, lan string
		probe            meshReachProbe
		online, probed   bool
		ip               string
	}{
		{"p1905 active", "1", "0", silent, true, false, "192.0.2.11"},
		{"stale p1905, laninfo active", "0", "1", silent, true, false, "192.0.2.11"},
		{"both stale, node answers", "0", "0", answers, true, true, "192.0.2.21"},
		{"both inactive, no answer", "0", "0", silent, false, true, "192.0.2.11"},
		{"both inactive, no probe", "0", "0", nil, false, false, "192.0.2.11"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probed := false
			var probe meshReachProbe
			if tc.probe != nil {
				probe = func(macs []string) map[string]string {
					probed = true
					return tc.probe(macs)
				}
			}
			cfg, p1905, lan := meshStaleFixture(tc.p1905, tc.lan)
			topo := parseMeshTopology(cfg, p1905, lan, time.Now(), probe)
			if topo == nil || len(topo.Nodes) != 1 {
				t.Fatalf("unexpected topology: %+v", topo)
			}
			want := 0
			if tc.online {
				want = 1
			}
			n := topo.Nodes[0]
			// The attached client is only reported while its node is online.
			if n.Online != tc.online || topo.OnlineCount != want || n.ClientCount != want || n.IP != tc.ip || probed != tc.probed {
				t.Fatalf("probed=%v online_count=%d node=%+v", probed, topo.OnlineCount, n)
			}
		})
	}
}

func TestProbeMeshNodesRequiresLiveAnswer(t *testing.T) {
	arp := []byte(`IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         aa:bb:cc:00:00:01     *        br0
192.0.2.2        0x1         0x2         aa:bb:cc:00:00:02     *        br0
192.0.2.3        0x1         0x2         aa:bb:cc:00:00:03     *        br0
192.0.2.4        0x1         0x0         aa:bb:cc:00:00:04     *        br0
192.0.2.6        0x1         0x2         aa:bb:cc:00:00:06     *        br0
`)
	dial := func(ctx context.Context, _, address string) (net.Conn, error) {
		switch address {
		case "192.0.2.1:80":
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		case "192.0.2.2:80":
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		case "192.0.2.3:80": // completed ARP entry left behind by a dead node
			<-ctx.Done()
			return nil, ctx.Err()
		}
		t.Errorf("unexpected dial to %s", address)
		return nil, errors.New("unexpected")
	}
	// 04 is an incomplete ARP entry, 05 is absent, 06 was not asked about.
	macs := []string{"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03", "aa:bb:cc:00:00:04", "aa:bb:cc:00:00:05"}
	got := probeMeshNodes(context.Background(), macs, arp, dial, 20*time.Millisecond)
	want := map[string]string{"aa:bb:cc:00:00:01": "192.0.2.1", "aa:bb:cc:00:00:02": "192.0.2.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
