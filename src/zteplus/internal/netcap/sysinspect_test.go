package netcap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestConntrackSummarySnapshotAggregatesV4V6AndExcludesPrivateDstPorts(t *testing.T) {
	dir := t.TempDir()
	ctPath := filepath.Join(dir, "nf_conntrack")
	maxPath := filepath.Join(dir, "nf_conntrack_max")
	lines := []string{
		"ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.5.10 dst=203.0.113.10 sport=52001 dport=443 src=203.0.113.10 dst=198.51.100.2 sport=443 dport=52001 [ASSURED] mark=0 use=2",
		"ipv4     2 tcp      6 110 TIME_WAIT src=192.168.5.10 dst=203.0.113.11 sport=52002 dport=443 src=203.0.113.11 dst=198.51.100.2 sport=443 dport=52002 [ASSURED] mark=0 use=2",
		"ipv4     2 tcp      6 55 SYN_SENT src=192.168.5.10 dst=203.0.113.12 sport=52003 dport=8443 [UNREPLIED] src=203.0.113.12 dst=198.51.100.2 sport=8443 dport=52003 mark=0 use=2",
		// Private, loopback, and link-local destinations must be excluded from TopDstPorts and WAN count.
		"ipv4     2 udp      17 28 src=192.168.5.10 dst=192.168.5.1 sport=53000 dport=53 src=192.168.5.1 dst=192.168.5.10 sport=53 dport=53000 mark=0 use=2",
		"ipv4     2 tcp      6 100 ESTABLISHED src=192.168.5.20 dst=127.0.0.1 sport=53001 dport=9099 src=127.0.0.1 dst=192.168.5.20 sport=9099 dport=53001 [ASSURED] mark=0 use=2",
		"ipv6     10 udp     17 30 src=2001:db8::10 dst=fe80::1 sport=54000 dport=547 [UNREPLIED] src=fe80::1 dst=2001:db8::10 sport=547 dport=54000 mark=0 use=1",
		"ipv6     10 udp     17 170 src=2001:db8::10 dst=2001:db8:1::1 sport=54001 dport=443 src=2001:db8:1::1 dst=2001:db8::10 sport=443 dport=54001 [ASSURED] mark=0 use=1",
		"ipv4     2 icmp     1 29 src=192.168.5.20 dst=203.0.113.20 type=8 code=0 id=1 src=203.0.113.20 dst=198.51.100.2 type=0 code=0 id=1 mark=0 use=1",
		"ipv4     2 unknown  47 29 src=192.168.5.20 dst=10.0.0.2 mark=0 use=1",
	}
	if err := os.WriteFile(ctPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(maxPath, []byte("200\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sum, err := ConntrackSummarySnapshot(ConntrackSummaryOpts{
		ProcPath: ctPath,
		MaxPath:  maxPath,
		TopN:     5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 8 || sum.Max != 200 || sum.Percent != 4 || sum.UnrepliedCount != 2 {
		t.Fatalf("unexpected totals: %+v", sum)
	}
	if sum.ByProto["tcp"] != 3 || sum.ByProto["udp"] != 3 || sum.ByProto["icmp"] != 1 || sum.ByProto["other"] != 1 {
		t.Fatalf("unexpected ByProto: %+v", sum.ByProto)
	}
	if sum.ByState["ESTABLISHED"] != 2 || sum.ByState["TIME_WAIT"] != 0 || sum.ByState["SYN_SENT"] != 1 ||
		sum.ByState["ASSURED"] != 3 || sum.ByState["UNREPLIED"] != 2 {
		t.Fatalf("unexpected ByState: %+v", sum.ByState)
	}
	if len(sum.TopClients) != 3 {
		t.Fatalf("expected 3 clients, got %+v", sum.TopClients)
	}
	c0 := sum.TopClients[0]
	if c0.IP != "192.168.5.10" || c0.Total != 3 || c0.TCP != 2 || c0.UDP != 1 || c0.WAN != 1 || c0.Unreplied != 1 {
		t.Fatalf("unexpected top client: %+v", c0)
	}
	// Replied external WAN destination ports only (TIME_WAIT skipped): tcp/443 (1), udp/443 (1); unreplied tcp/8443 excluded.
	if len(sum.TopDstPorts) != 2 {
		t.Fatalf("expected 2 replied WAN dst ports (private/loopback/link-local/unreplied excluded), got %+v", sum.TopDstPorts)
	}
	if sum.TopDstPorts[0] != (ConntrackPortRank{Proto: "tcp", Port: 443, Count: 1}) {
		t.Fatalf("unexpected top port: %+v", sum.TopDstPorts[0])
	}

	// Ensure compact JSON output and non-nil collections.
	rawJSON, err := json.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	if len(rawJSON) > 2048 {
		t.Fatalf("expected compact JSON <= 2048 bytes, got %d: %s", len(rawJSON), rawJSON)
	}

	// Verify TopN clamp to maxConntrackTopN (20).
	var many []string
	for i := 1; i <= 30; i++ {
		many = append(many, fmt.Sprintf("ipv4 2 tcp 6 100 ESTABLISHED src=192.168.5.%d dst=203.0.113.1 sport=50000 dport=%d src=203.0.113.1 dst=198.51.100.2 sport=%d dport=50000 [ASSURED] mark=0 use=1", i, 1000+i, 1000+i))
	}
	manyPath := filepath.Join(dir, "nf_conntrack_many")
	if err := os.WriteFile(manyPath, []byte(strings.Join(many, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sumMany, err := ConntrackSummarySnapshot(ConntrackSummaryOpts{ProcPath: manyPath, MaxPath: maxPath, TopN: 99})
	if err != nil {
		t.Fatal(err)
	}
	if len(sumMany.TopClients) != 20 || len(sumMany.TopDstPorts) != 20 {
		t.Fatalf("expected TopN clamped to 20, got clients=%d ports=%d", len(sumMany.TopClients), len(sumMany.TopDstPorts))
	}
}

func TestReadKernelLogsBoundsScrubsFiltersAndHighlights(t *testing.T) {
	var lines []string
	lines = append(lines, "[    0.000000] Booting Linux on synthetic board")
	// Add 20 critical kernel events so highlight capping at 15 is verified.
	for i := 1; i <= 20; i++ {
		lines = append(lines, fmt.Sprintf("[  100.%06d] eth0: link is down (flap %d)", i, i))
	}
	lines = append(lines, "[  200.000000] wifi_key=synth-dmesg-secret ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthDmesgKey")
	lines = append(lines, "[  201.000000] Out of memory: Killed process 999 (demo) total-vm:512000kB")
	lines = append(lines, "[  202.000000] usb 1-1: USB disconnect, device number 2")
	lines = append(lines, "[  203.000000] ffe: table full, falling back to slow path")
	lines = append(lines, "[  204.000000] harmless info heartbeat")

	r := &fakeCmdRunner{
		outputs: map[string]struct {
			stdout string
			stderr string
			err    error
		}{
			"dmesg": {stdout: strings.Join(lines, "\n") + "\n"},
		},
	}

	rep, err := ReadKernelLogs(context.Background(), r, LogTailOpts{
		Level:    "warn_error",
		Contains: "usb",
		Lines:    50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Source != "kernel" || rep.File != "dmesg" || !rep.Exists {
		t.Fatalf("unexpected metadata: %+v", rep)
	}
	if len(rep.Lines) != 1 || !strings.Contains(rep.Lines[0], "USB disconnect") {
		t.Fatalf("unexpected filtered lines: %#v", rep.Lines)
	}
	// Highlights cover bounded buffer (capped at 15 latest critical lines).
	if len(rep.Highlights) != maxKernelHighlights {
		t.Fatalf("expected %d highlights, got %d: %#v", maxKernelHighlights, len(rep.Highlights), rep.Highlights)
	}
	if !strings.Contains(rep.Highlights[len(rep.Highlights)-1], "ffe: table full") {
		t.Fatalf("expected latest highlight to be ffe line, got %q", rep.Highlights[len(rep.Highlights)-1])
	}

	// Verify unconditional secret scrubbing (even with ScrubSecrets: false) and 512 KiB tail cap.
	big := strings.Repeat("[   10.000000] normal kernel padding line for ring cap verification\n", 10000) +
		"[   99.000000] auth token=synth-big-tok sha1!! aa:bb:cc:dd:ee:ff ssh-rsa AAAAB3SyntheticKey\n"
	bigRunner := &fakeCmdRunner{
		outputs: map[string]struct {
			stdout string
			stderr string
			err    error
		}{
			"dmesg": {stdout: big},
		},
	}
	bigRep, err := ReadKernelLogs(context.Background(), bigRunner, LogTailOpts{Lines: 5, ScrubSecrets: false})
	if err != nil {
		t.Fatal(err)
	}
	if !bigRep.Truncated || bigRep.SizeBytes != int64(len(big)) {
		t.Fatalf("expected truncated big dmesg: %+v", bigRep)
	}
	last := bigRep.Lines[len(bigRep.Lines)-1]
	for _, secret := range []string{"synth-big-tok", "aa:bb:cc:dd:ee:ff", "AAAAB3SyntheticKey"} {
		if strings.Contains(last, secret) {
			t.Fatalf("kernel log leaked %q in %q", secret, last)
		}
	}

	// Error when dmesg fails with no stdout.
	errRunner := &fakeCmdRunner{
		outputs: map[string]struct {
			stdout string
			stderr string
			err    error
		}{
			"dmesg": {stderr: "permission denied", err: errors.New("exit status 1")},
		},
	}
	if _, err := ReadKernelLogs(context.Background(), errRunner, LogTailOpts{}); err == nil {
		t.Fatal("expected error when dmesg fails without stdout")
	}
}

func TestReadBootLogsCombinesLabelsScrubsAndAllocatesFairly(t *testing.T) {
	dir := t.TempDir()
	sshPath := filepath.Join(dir, "ssh-boot.log")
	zpPath := filepath.Join(dir, "zteplus-boot.log")
	now := time.Date(2026, 12, 28, 20, 0, 0, 0, time.UTC)

	sshBody := strings.Join([]string{
		"2026-12-28T19:50:00Z WARN ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthBootSSHKey host",
		"2026-12-28T19:51:00Z dropbear sha1!! 11:22:33:44:55:66:77:88",
	}, "\n") + "\n"
	var zpLines []string
	for i := 1; i <= 20; i++ {
		zpLines = append(zpLines, fmt.Sprintf("2026-12-28T19:55:%02dZ WARN zteplus boot step %d", i, i))
	}
	if err := os.WriteFile(sshPath, []byte(sshBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zpPath, []byte(strings.Join(zpLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ReadBootLogs(BootLogOpts{
		Paths:        []string{sshPath, zpPath, filepath.Join(dir, "missing.log")},
		Lines:        6,
		SinceMinutes: 15,
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Source != "boot" || !rep.Exists || !rep.Truncated || rep.File != "ssh-boot.log,zteplus-boot.log" {
		t.Fatalf("unexpected boot metadata: %+v", rep)
	}
	if len(rep.Lines) != 6 {
		t.Fatalf("expected 6 lines, got %d: %#v", len(rep.Lines), rep.Lines)
	}
	joined := strings.Join(rep.Lines, "\n")
	if !strings.Contains(joined, "[ssh-boot.log]") || !strings.Contains(joined, "[zteplus-boot.log]") {
		t.Fatalf("expected both source labels preserved fairly:\n%s", joined)
	}
	for _, secret := range []string{"AAAAC3NzaC1lZDI1NTE5AAAAISynthBootSSHKey", "11:22:33:44:55:66:77:88"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("boot log leaked %q:\n%s", secret, joined)
		}
	}

	// Missing files only -> Exists=false without error.
	emptyRep, err := ReadBootLogs(BootLogOpts{Paths: []string{filepath.Join(dir, "none.log")}})
	if err != nil || emptyRep.Exists || len(emptyRep.Lines) != 0 {
		t.Fatalf("expected missing boot logs to return empty non-error: %+v err=%v", emptyRep, err)
	}
}

func TestProcessTopSnapshotReadsOnlyStatAndStatus(t *testing.T) {
	procRoot := t.TempDir()
	makeProc := func(pid int, comm, state string, utime, stime uint64, threads int, rssKB uint64) {
		pdir := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(pdir, 0o755); err != nil {
			t.Fatal(err)
		}
		// Fields after ") ": state(3), ppid(4)..majflt(13), utime(14), stime(15), cutime(16)..nice(19), threads(20).
		stat := fmt.Sprintf("%d (%s) %s 1 %d %d 0 -1 4194304 0 0 0 0 %d %d 0 0 20 0 %d 0 123\n",
			pid, comm, state, pid, pid, utime, stime, threads)
		status := fmt.Sprintf("Name:\t%s\nState:\t%s (sleeping)\nVmRSS:\t%d kB\nThreads:\t%d\n", comm, state, rssKB, threads)
		if err := os.WriteFile(filepath.Join(pdir, "stat"), []byte(stat), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "status"), []byte(status), 0o600); err != nil {
			t.Fatal(err)
		}
		// Plant unreadable/sentinel cmdline and environ to verify ProcessTopSnapshot never touches them.
		if err := os.WriteFile(filepath.Join(pdir, "cmdline"), []byte("SENTINEL_CMDLINE_SECRET"), 0o000); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "environ"), []byte("TOKEN=SENTINEL_ENVIRON_SECRET"), 0o000); err != nil {
			t.Fatal(err)
		}
	}

	makeProc(10, "zteplus", "S", 100, 50, 8, 24576)
	makeProc(20, "worker (sub)", "R", 500, 300, 4, 8192)
	makeProc(30, "kthreadd", "S", 5, 10, 1, 0)
	// Non-numeric /proc entry must be ignored.
	if err := os.MkdirAll(filepath.Join(procRoot, "self"), 0o755); err != nil {
		t.Fatal(err)
	}

	rep, err := ProcessTopSnapshot(ProcessTopOpts{
		ProcRoot: procRoot,
		RSSLimit: 2,
		CPULimit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.TotalProcesses != 3 {
		t.Fatalf("expected 3 processes, got %d", rep.TotalProcesses)
	}
	if len(rep.TopByRSS) != 2 || rep.TopByRSS[0].PID != 10 || rep.TopByRSS[0].RSSBytes != 24576*1024 || rep.TopByRSS[0].Threads != 8 {
		t.Fatalf("unexpected TopByRSS: %+v", rep.TopByRSS)
	}
	// Comm with spaces and nested parens must parse accurately.
	if len(rep.TopByCPU) != 2 || rep.TopByCPU[0].PID != 20 || rep.TopByCPU[0].Comm != "worker (sub)" || rep.TopByCPU[0].CPUTicks != 800 {
		t.Fatalf("unexpected TopByCPU: %+v", rep.TopByCPU)
	}
	encoded, _ := json.Marshal(rep)
	if strings.Contains(string(encoded), "SENTINEL_") {
		t.Fatalf("process snapshot leaked cmdline/environ sentinel: %s", encoded)
	}
}

func TestNetworkInspectSnapshotHandlesTable90AndIPv6Neighbors(t *testing.T) {
	r := &fakeCmdRunner{
		outputs: map[string]struct {
			stdout string
			stderr string
			err    error
		}{
			"ip -4 route": {
				stdout: "default via 198.51.100.1 dev ppp0\n192.168.5.0/24 dev br0 proto kernel scope link src 192.168.5.1\n",
			},
			"ip -6 route": {
				stdout: "2001:db8::/64 dev br0 proto kernel metric 256\ndefault via fe80::1 dev ppp0\n",
			},
			"ip -4 rule": {
				stdout: "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n",
			},
			"ip -4 route show table 90": {
				stderr: "Error: ipv4: FIB table does not exist.",
				err:    errors.New("exit status 2"),
			},
			"ip -6 neigh": {
				stdout: strings.Join([]string{
					"2001:db8::20 dev br0 lladdr 02:00:00:00:00:02 REACHABLE",
					"2001:db8::10 dev br0 lladdr 02:00:00:00:00:02 STALE",
					"2001:db8::10 dev br0 lladdr 02:00:00:00:00:02 DELAY", // dup
					"fd00::5 dev br0 lladdr 02:00:00:00:00:01 REACHABLE",
					"fe80::1234 dev br0 lladdr 02:00:00:00:00:02 REACHABLE", // link-local excluded
					"2001:db8::99 dev br0 FAILED",                           // FAILED excluded
				}, "\n") + "\n",
			},
		},
	}

	rep, err := NetworkInspectSnapshot(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("absent table 90 must not error: %v", rep.Errors)
	}
	if rep.Table90Present || len(rep.Table90Routes) != 0 {
		t.Fatalf("expected table 90 absent: %+v", rep)
	}
	if len(rep.IPv4Routes) != 2 || len(rep.IPv6Routes) != 2 || len(rep.IPv4Rules) != 2 {
		t.Fatalf("unexpected routes/rules: %+v", rep)
	}
	if len(rep.IPv6Neighbors) != 2 {
		t.Fatalf("expected 2 MAC groups, got %+v", rep.IPv6Neighbors)
	}
	if rep.IPv6Neighbors[0].MAC != "02:00:00:00:00:01" || len(rep.IPv6Neighbors[0].Addrs) != 1 || rep.IPv6Neighbors[0].Addrs[0] != "fd00::5" {
		t.Fatalf("unexpected group 0: %+v", rep.IPv6Neighbors[0])
	}
	if rep.IPv6Neighbors[1].MAC != "02:00:00:00:00:02" || len(rep.IPv6Neighbors[1].Addrs) != 2 ||
		rep.IPv6Neighbors[1].Addrs[0] != "2001:db8::10" || rep.IPv6Neighbors[1].Addrs[1] != "2001:db8::20" {
		t.Fatalf("unexpected group 1: %+v", rep.IPv6Neighbors[1])
	}

	// Table 90 present case.
	r.outputs["ip -4 route show table 90"] = struct {
		stdout string
		stderr string
		err    error
	}{
		stdout: "default dev ppp0 scope link\n",
	}
	rep2, err := NetworkInspectSnapshot(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if !rep2.Table90Present || len(rep2.Table90Routes) != 1 {
		t.Fatalf("expected table 90 present: %+v", rep2)
	}
}

func TestConntrackSummaryDedupKernelCountAndJSONScrub(t *testing.T) {
	dir := t.TempDir()
	ctPath := filepath.Join(dir, "nf_conntrack")
	maxPath := filepath.Join(dir, "nf_conntrack_max")
	countPath := filepath.Join(dir, "nf_conntrack_count")
	lines := []string{
		// Duplicate 5-tuple must only be counted once.
		"ipv4 2 tcp 6 300 ESTABLISHED src=192.168.5.10 dst=203.0.113.10 sport=50001 dport=443 src=203.0.113.10 dst=198.51.100.1 sport=443 dport=50001 [ASSURED] mark=0 use=1",
		"ipv4 2 tcp 6 299 ESTABLISHED src=192.168.5.10 dst=203.0.113.10 sport=50001 dport=443 src=203.0.113.10 dst=198.51.100.1 sport=443 dport=50001 [ASSURED] mark=0 use=1",
		// Expiring timeout=0 entry must be skipped.
		"ipv4 2 tcp 6 0 CLOSE src=192.168.5.10 dst=203.0.113.11 sport=50002 dport=443 src=203.0.113.11 dst=198.51.100.1 sport=443 dport=50002 mark=0 use=1",
		// Local PREROUTING redirect (reply src is private) must NOT count as WAN.
		"ipv4 2 udp 17 30 src=192.168.5.10 dst=203.0.113.53 sport=55000 dport=53 src=192.168.5.1 dst=192.168.5.10 sport=1054 dport=55000 mark=0 use=1",
	}
	if err := os.WriteFile(ctPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(maxPath, []byte("200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(countPath, []byte("50\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := ConntrackSummarySnapshot(ConntrackSummaryOpts{ProcPath: ctPath, MaxPath: maxPath, TopN: 5})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 2 || sum.Percent != 25 || len(sum.TopClients) != 1 || sum.TopClients[0].WAN != 1 {
		t.Fatalf("unexpected dedup/count/WAN summary: %+v", sum)
	}

	// ScrubSecrets aligns wpa_psk and escaped quotes across JSON and KV forms.
	scrubbed := ScrubSecrets(`{"wpa_psk":"my\"supersecret","token":"abc123"} wpa_psk=othersecret`)
	for _, secret := range []string{"supersecret", "abc123", "othersecret"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("ScrubSecrets leaked %q: %s", secret, scrubbed)
		}
	}
}

func TestConntrackSummarySkipsTimeWaitAndUpgradesReplied(t *testing.T) {
	dir := t.TempDir()
	ctPath := filepath.Join(dir, "nf_conntrack")
	maxPath := filepath.Join(dir, "nf_conntrack_max")
	lines := []string{
		// TIME_WAIT must be skipped (matching netmon.go).
		"ipv4 2 tcp 6 120 TIME_WAIT src=192.168.5.10 dst=203.0.113.10 sport=50001 dport=443 src=203.0.113.10 dst=198.51.100.1 sport=443 dport=50001 [ASSURED] mark=0 use=1",
		// Duplicate 5-tuple: first UNREPLIED, second replied WAN entry.
		"ipv4 2 tcp 6 120 SYN_SENT src=192.168.5.10 dst=203.0.113.20 sport=50002 dport=443 [UNREPLIED] src=203.0.113.20 dst=198.51.100.1 sport=443 dport=50002 mark=0 use=1",
		"ipv4 2 tcp 6 120 ESTABLISHED src=192.168.5.10 dst=203.0.113.20 sport=50002 dport=443 src=203.0.113.20 dst=198.51.100.1 sport=443 dport=50002 [ASSURED] mark=0 use=1",
	}
	if err := os.WriteFile(ctPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(maxPath, []byte("100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := ConntrackSummarySnapshot(ConntrackSummaryOpts{ProcPath: ctPath, MaxPath: maxPath, TopN: 5})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 1 || sum.UnrepliedCount != 0 || sum.ByState["UNREPLIED"] != 0 {
		t.Fatalf("expected TIME_WAIT skipped and UNREPLIED upgraded, got %+v", sum)
	}
	if len(sum.TopClients) != 1 || sum.TopClients[0].WAN != 1 || sum.TopClients[0].Unreplied != 0 {
		t.Fatalf("expected client WAN=1 Unreplied=0, got %+v", sum.TopClients)
	}
	if len(sum.TopDstPorts) != 1 || sum.TopDstPorts[0].Port != 443 || sum.TopDstPorts[0].Count != 1 {
		t.Fatalf("expected upgraded WAN port 443 count=1, got %+v", sum.TopDstPorts)
	}
}
