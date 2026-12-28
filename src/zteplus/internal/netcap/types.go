// Package netcap provides pure-Go stdlib network diagnostics for ZTEPlus:
// bounded AF_PACKET live capture & protocol decoding, active DNS/TCP/TLS/HTTP
// direct reachability probing, and read-only iptables / conntrack / log snapshots.
//
// Zero third-party dependencies and zero flash writes are permitted.
package netcap

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

var (
	// ErrUnsupportedPlatform is returned by Capture on non-Linux operating systems.
	ErrUnsupportedPlatform = errors.New("netcap: packet capture requires Linux AF_PACKET")
	// ErrCaptureBusy is returned when another live capture is already running.
	ErrCaptureBusy = errors.New("netcap: another capture is already in progress")
)

const (
	DefaultCaptureDuration = 5 * time.Second
	MaxCaptureDuration     = 30 * time.Second
	DefaultMaxPackets      = 200
	MaxCapturePackets      = 500
	DefaultMaxFlows        = 64
	DefaultProbeTimeout    = 5 * time.Second
	MaxProbeTimeout        = 15 * time.Second
)

// fakeIPPrefix matches RFC 2544 benchmark / Fake-IP addresses (198.18.0.0/16).
var fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/16")

// LinkType tells DecodePacket whether raw bytes start with an Ethernet header
// or a raw L3 IP header.
type LinkType uint8

const (
	LinkEthernet LinkType = iota // ARPHRD_ETHER (1), ARPHRD_LOOPBACK (772)
	LinkRawIP                    // ARPHRD_NONE (65534: tun0/sidestore), ARPHRD_PPP (512: ppp0)
)

// RawPacket is one captured frame passed to the pure-Go decoder (also the unit-test seam).
type RawPacket struct {
	Timestamp time.Time
	Iface     string
	Direction string // "in" | "out" | "bcast" | "mcast" | "other" | ""
	Link      LinkType
	Data      []byte
}

// PacketSource abstracts AF_PACKET reads so CaptureWithSource is unit-testable on all OSes.
type PacketSource interface {
	Next(ctx context.Context) (RawPacket, error) // io.EOF stops cleanly
	Close() error
}

// --- 1. Live Packet Capture ---

// CaptureOpts configures one bounded live packet capture.
type CaptureOpts struct {
	Iface          string        `json:"iface,omitempty"`           // "br0" | WAN | "sidestore" | "tun0" | "lo" | "any" (default "br0")
	Duration       time.Duration `json:"duration,omitempty"`        // default 5s, clamped [1s, 30s]
	MaxPackets     int           `json:"max_packets,omitempty"`     // default 200, clamped [1, 500]
	ClientIP       string        `json:"client_ip,omitempty"`       // matches src or dst IP
	Port           int           `json:"port,omitempty"`            // matches src or dst TCP/UDP port (0 = any)
	Proto          string        `json:"proto,omitempty"`           // "all" | "tcp" | "udp" | "icmp" | "dns" | "tls"
	DomainContains string        `json:"domain_contains,omitempty"` // case-insensitive substring on DNS QName or TLS SNI
	ExcludePorts   []int         `json:"exclude_ports,omitempty"`   // e.g. console 9099 / core API 9090 unless Port matches
	IncludePackets *bool         `json:"include_packets,omitempty"` // default true (bounded timeline)
}

// CaptureStats summarises one capture run.
type CaptureStats struct {
	Iface         string `json:"iface"`
	ElapsedMS     int64  `json:"elapsed_ms"`
	TotalSeen     int    `json:"total_seen"`
	TotalMatched  int    `json:"total_matched"`
	TimelineCount int    `json:"timeline_count"`
	FlowCount     int    `json:"flow_count"`
	Truncated     bool   `json:"truncated"`
}

// DNSInfo is decoded DNS header, question, and answer metadata.
type DNSInfo struct {
	ID         uint16   `json:"id"`
	IsResponse bool     `json:"is_response"`
	QName      string   `json:"qname,omitempty"`
	QType      string   `json:"qtype,omitempty"` // A | AAAA | HTTPS | CNAME | TXT | ...
	RCode      int      `json:"rcode"`
	RCodeName  string   `json:"rcode_name,omitempty"` // NOERROR | NXDOMAIN | SERVFAIL | REFUSED
	Truncated  bool     `json:"tc,omitempty"`
	Answers    []string `json:"answers,omitempty"` // up to 6 A/AAAA/CNAME values
	MinTTL     uint32   `json:"min_ttl,omitempty"`
}

// TLSInfo is decoded TLS ClientHello metadata.
type TLSInfo struct {
	SNI     string   `json:"sni,omitempty"`
	ALPN    []string `json:"alpn,omitempty"`
	Version string   `json:"version,omitempty"` // TLS1.2 | TLS1.3 | ...
}

// ICMPInfo is decoded ICMPv4 / ICMPv6 metadata.
type ICMPInfo struct {
	IPVersion   uint8  `json:"ip_version"` // 4 | 6
	Type        uint8  `json:"type"`
	Code        uint8  `json:"code"`
	Meaning     string `json:"meaning,omitempty"`      // port_unreachable | admin_prohibited | host_unreachable | echo_request | ...
	EmbeddedDst string `json:"embedded_dst,omitempty"` // e.g. "udp://142.250.1.1:443" decoded from ICMP Unreachable payload
}

// PacketEvent is one decoded packet in the capture timeline.
type PacketEvent struct {
	OffsetMS  int64     `json:"t_ms"`
	Iface     string    `json:"iface,omitempty"`
	Direction string    `json:"dir,omitempty"`
	Length    int       `json:"len"`
	VLAN      uint16    `json:"vlan,omitempty"`
	SrcMAC    string    `json:"src_mac,omitempty"`
	Proto     string    `json:"proto"` // tcp | udp | icmp | icmpv6
	SrcIP     string    `json:"src_ip"`
	SrcPort   uint16    `json:"src_port,omitempty"`
	DstIP     string    `json:"dst_ip"`
	DstPort   uint16    `json:"dst_port,omitempty"`
	TCPFlags  string    `json:"tcp_flags,omitempty"` // e.g. "SYN", "SYN,ACK", "RST", "FIN,ACK"
	DNS       *DNSInfo  `json:"dns,omitempty"`
	TLS       *TLSInfo  `json:"tls,omitempty"`
	ICMP      *ICMPInfo `json:"icmp,omitempty"`
}

// FlowSummary aggregates bidirectional packets belonging to one 5-tuple / ICMP pair.
type FlowSummary struct {
	Iface       string    `json:"iface,omitempty"`
	Proto       string    `json:"proto"`
	SrcIP       string    `json:"src_ip"`
	SrcPort     uint16    `json:"src_port,omitempty"`
	DstIP       string    `json:"dst_ip"`
	DstPort     uint16    `json:"dst_port,omitempty"`
	SrcMAC      string    `json:"src_mac,omitempty"`
	Packets     int       `json:"packets"`
	Bytes       int       `json:"bytes"`
	FirstMS     int64     `json:"first_ms"`
	LastMS      int64     `json:"last_ms"`
	TCPFlags    string    `json:"tcp_flags,omitempty"` // union of seen flags
	SYNs        int       `json:"syns,omitempty"`
	SYNACKs     int       `json:"syn_acks,omitempty"`
	RSTs        int       `json:"rsts,omitempty"`
	Retransmits int       `json:"retransmits,omitempty"`
	SNI         string    `json:"sni,omitempty"`
	ALPN        []string  `json:"alpn,omitempty"`
	DNS         *DNSInfo  `json:"dns,omitempty"`
	ICMP        *ICMPInfo `json:"icmp,omitempty"`
	Anomalies   []string  `json:"anomalies,omitempty"` // syn_no_reply | tcp_rst | tcp_retransmit | icmp_unreachable | icmp_admin_prohibited | dns_error | dns_no_reply | rogue_dns_53 | dot_853 | quic_443 | fake_ip_dst
}

// CaptureReport is the structured result of one live capture.
type CaptureReport struct {
	Stats   CaptureStats  `json:"stats"`
	Flows   []FlowSummary `json:"flows"`             // sorted anomalies-first then packets desc, capped at DefaultMaxFlows
	Packets []PacketEvent `json:"packets,omitempty"` // bounded timeline up to MaxPackets
	Notes   []string      `json:"notes,omitempty"`   // e.g. FFE/NPU offload visibility note
}

// --- 2. Live Active Probe (DNS + Direct TCP/TLS/HTTP) ---

// DNSProbeTarget selects one DNS resolver to compare during Probe.
type DNSProbeTarget struct {
	Label    string `json:"label,omitempty"`     // e.g. "real_1054", "stock_53", "custom"
	Address  string `json:"address"`             // "127.0.0.1:1054", "https://1.1.1.1/dns-query", "tls://223.5.5.5:853"
	ViaProxy bool   `json:"via_proxy,omitempty"` // route DoH/DoT through ProbeOpts.ProxyURL
}

// ProbeOpts configures an active end-to-end reachability probe.
type ProbeOpts struct {
	Target      string           `json:"target"`                 // domain, host:port, or http(s):// URL
	Port        int              `json:"port,omitempty"`         // default 443 (or 80 for http://)
	QType       string           `json:"qtype,omitempty"`        // "A" (default) | "AAAA" | "HTTPS"
	DNSTargets  []DNSProbeTarget `json:"dns_targets,omitempty"`  // DNS resolvers to compare
	DirectDNS   string           `json:"direct_dns,omitempty"`   // optional resolver addr for Direct TCP/TLS dial
	ProxyURL    string           `json:"proxy_url,omitempty"`    // optional relay URL (unused in standalone direct mode)
	CheckDirect *bool            `json:"check_direct,omitempty"` // default true
	CheckProxy  *bool            `json:"check_proxy,omitempty"`  // default true when ProxyURL != ""
	CheckTLS    *bool            `json:"check_tls,omitempty"`    // default true when port==443 or https
	CheckHTTP   bool             `json:"check_http,omitempty"`   // send HTTP HEAD after TCP/TLS
	HTTPPath    string           `json:"http_path,omitempty"`    // default "/"
	CAFile      string           `json:"ca_file,omitempty"`      // BE5100 CA bundle via util.LoadCertPool
	Timeout     time.Duration    `json:"timeout,omitempty"`      // default 5s, max 15s
}

// DNSProbeOutcome is the result of querying one DNS resolver.
type DNSProbeOutcome struct {
	Label     string   `json:"label,omitempty"`
	Address   string   `json:"address"`
	Protocol  string   `json:"protocol"` // udp | doh | dot
	ViaProxy  bool     `json:"via_proxy,omitempty"`
	OK        bool     `json:"ok"`
	RTTMS     int64    `json:"rtt_ms"`
	RCode     int      `json:"rcode"`
	RCodeName string   `json:"rcode_name,omitempty"`
	Answers   []string `json:"answers,omitempty"`
	IsFakeIP  bool     `json:"is_fake_ip,omitempty"` // true if any answer in 198.18.0.0/16
	Error     string   `json:"error,omitempty"`
}

// TLSProbeInfo records negotiated TLS parameters and leaf certificate identity.
type TLSProbeInfo struct {
	OK           bool   `json:"ok"`
	Version      string `json:"version,omitempty"`
	ALPN         string `json:"alpn,omitempty"`
	ServerName   string `json:"server_name,omitempty"`
	CertSubject  string `json:"cert_subject,omitempty"`
	CertIssuer   string `json:"cert_issuer,omitempty"`
	CertNotAfter string `json:"cert_not_after,omitempty"`
	HandshakeMS  int64  `json:"handshake_ms"`
	Error        string `json:"error,omitempty"`
}

// HTTPProbeInfo records one HTTP HEAD exchange over the probed connection.
type HTTPProbeInfo struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	TTFBMS     int64  `json:"ttfb_ms"`
	Location   string `json:"location,omitempty"`
	Server     string `json:"server,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ConnProbeOutcome captures TCP/TLS/HTTP timing and failure classification.
type ConnProbeOutcome struct {
	OK          bool           `json:"ok"`
	ResolvedIP  string         `json:"resolved_ip,omitempty"`
	TCPMS       int64          `json:"tcp_ms,omitempty"`
	TotalMS     int64          `json:"total_ms"`
	TLS         *TLSProbeInfo  `json:"tls,omitempty"`
	HTTP        *HTTPProbeInfo `json:"http,omitempty"`
	FailedStage string         `json:"failed_stage,omitempty"` // dns | tcp_connect | proxy_connect | tls_handshake | http_head
	ErrorKind   string         `json:"error_kind,omitempty"`   // timeout | connection_reset | connection_refused | eof | cert_error | other
	Error       string         `json:"error,omitempty"`
}

// ProbeReport summarises DNS comparisons and direct reachability.
type ProbeReport struct {
	Target          string            `json:"target"`
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	RequestedStages []string          `json:"requested_stages,omitempty"`
	ExecutedStages  []string          `json:"executed_stages,omitempty"`
	SkippedStages   map[string]string `json:"skipped_stages,omitempty"`
	DNS             []DNSProbeOutcome `json:"dns,omitempty"`
	Direct          *ConnProbeOutcome `json:"direct,omitempty"`
	Proxy           *ConnProbeOutcome `json:"proxy,omitempty"`
	Verdict         string            `json:"verdict"`         // both_ok | direct_blocked_proxy_ok | proxy_failed_direct_ok | both_failed | direct_ok | direct_failed | proxy_ok | proxy_failed | dns_only | nothing_probed
	Hints           []string          `json:"hints,omitempty"` // concise diagnostic takeaways
}

// --- 3. Read-Only Kernel / Firewall / Log Snapshot Helpers ---

// CmdRunner abstracts external command execution (dataplane.ExecRunner satisfies it).
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// IPTablesOpts configures read-only iptables/ip6tables counter inspection.
type IPTablesOpts struct {
	IncludeIPv6 bool     `json:"include_ipv6,omitempty"` // default true (best-effort)
	Tables      []string `json:"tables,omitempty"`       // optional filter: nat | mangle | filter
}

// RuleCounter is one parsed line from "iptables -t <table> -v -n -x -L <chain>".
type RuleCounter struct {
	Num         int    `json:"num"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	Target      string `json:"target"`
	Proto       string `json:"proto"`
	InIface     string `json:"in_iface"`
	OutIface    string `json:"out_iface"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Extra       string `json:"extra,omitempty"`
}

// ChainCounters is one inspected netfilter chain.
type ChainCounters struct {
	Family  string        `json:"family"` // ipv4 | ipv6
	Table   string        `json:"table"`  // nat | mangle | filter
	Chain   string        `json:"chain"`  // ZTEPLUS_* or parent jump summary
	Present bool          `json:"present"`
	Rules   []RuleCounter `json:"rules"`
}

// IPTablesReport collects all inspected ZTEPlus netfilter chains.
type IPTablesReport struct {
	Chains []ChainCounters `json:"chains"`
	Errors []string        `json:"errors,omitempty"`
}

// ConntrackOpts configures streaming /proc/net/nf_conntrack inspection.
type ConntrackOpts struct {
	ProcPath string `json:"-"` // default "/proc/net/nf_conntrack" (test seam)
	MaxPath  string `json:"-"` // default "/proc/sys/net/netfilter/nf_conntrack_max"
	ClientIP string `json:"client_ip,omitempty"`
	Port     int    `json:"port,omitempty"`
	Proto    string `json:"proto,omitempty"` // tcp | udp | icmp
	Limit    int    `json:"limit,omitempty"` // default 100, max 300
}

// ConntrackEntry is one parsed row from /proc/net/nf_conntrack.
type ConntrackEntry struct {
	Proto     string `json:"proto"`
	State     string `json:"state,omitempty"`
	TimeoutS  int    `json:"timeout_s"`
	OrigSrc   string `json:"orig_src"`
	OrigDst   string `json:"orig_dst"`
	OrigSport int    `json:"orig_sport,omitempty"`
	OrigDport int    `json:"orig_dport,omitempty"`
	ReplySrc  string `json:"reply_src,omitempty"`
	ReplyDst  string `json:"reply_dst,omitempty"`
	Packets   uint64 `json:"packets,omitempty"`
	Bytes     uint64 `json:"bytes,omitempty"`
	Mark      string `json:"mark,omitempty"`
	Assured   bool   `json:"assured,omitempty"`
	Unreplied bool   `json:"unreplied,omitempty"`
}

// ConntrackSummaryOpts configures streaming /proc/net/nf_conntrack aggregation.
type ConntrackSummaryOpts struct {
	ProcPath string `json:"-"`               // default "/proc/net/nf_conntrack" (test seam)
	MaxPath  string `json:"-"`               // default "/proc/sys/net/netfilter/nf_conntrack_max"
	TopN     int    `json:"top_n,omitempty"` // default 10, max 20 (applies to TopClients and TopDstPorts)
}

// ConntrackClientRank aggregates connection counts for one source IP.
type ConntrackClientRank struct {
	IP        string `json:"ip"`
	Total     int    `json:"total"`
	TCP       int    `json:"tcp,omitempty"`
	UDP       int    `json:"udp,omitempty"`
	WAN       int    `json:"wan,omitempty"`
	Unreplied int    `json:"unreplied,omitempty"`
}

// ConntrackPortRank aggregates external/WAN destination port counts.
type ConntrackPortRank struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	Count int    `json:"count"`
}

// ConntrackSummary is a compact single-pass aggregation of /proc/net/nf_conntrack.
type ConntrackSummary struct {
	Total          int                   `json:"total"`
	Max            int                   `json:"max,omitempty"`
	Percent        float64               `json:"percent,omitempty"`
	UnrepliedCount int                   `json:"unreplied_count"`
	ByProto        map[string]int        `json:"by_proto"`
	ByState        map[string]int        `json:"by_state"`
	TopClients     []ConntrackClientRank `json:"top_clients"`
	TopDstPorts    []ConntrackPortRank   `json:"top_dst_ports"`
}

// ConntrackReport summarises /proc/net/nf_conntrack.
type ConntrackReport struct {
	Total     int              `json:"total"`
	Max       int              `json:"max,omitempty"`
	Matched   int              `json:"matched"`
	Truncated bool             `json:"truncated"`
	Entries   []ConntrackEntry `json:"entries"`
}

// LogTailOpts configures bounded read-only tmpfs / kernel log tailing.
type LogTailOpts struct {
	RuntimeDir   string    `json:"-"`                       // cfg.RuntimeDir (reads <RuntimeDir>/logs/<allowed>)
	Source       string    `json:"source"`                  // "init" | "daemon" (ignored by ReadKernelLogs)
	Lines        int       `json:"lines,omitempty"`         // default 100, max 300
	MaxBytes     int64     `json:"max_bytes,omitempty"`     // default 64 KiB, max 128 KiB (512 KiB cap for ReadKernelLogs)
	Contains     string    `json:"contains,omitempty"`      // case-insensitive substring filter
	Level        string    `json:"level,omitempty"`         // "" | "all" | "warn_error"
	SinceMinutes int       `json:"since_minutes,omitempty"` // keeps lines within last N minutes when timestamp is parseable; un-timestamped lines are kept
	ScrubSecrets bool      `json:"scrub_secrets,omitempty"` // redacts tokens, passwords, cookies, Authorization, PPPoE/Wi-Fi secrets, SSH pubkeys & sha1!! fingerprints
	Now          time.Time `json:"-"`                       // optional clock seam for deterministic SinceMinutes tests
}

// BootLogOpts configures bounded read-only boot log reading across ssh-boot and zteplus-boot logs.
type BootLogOpts struct {
	Paths        []string  `json:"-"`                       // default ["/var/log/ssh-boot.log", "/var/log/zteplus-boot.log"] (test seam)
	Lines        int       `json:"lines,omitempty"`         // default 100, max 300
	MaxBytes     int64     `json:"max_bytes,omitempty"`     // per-file tail cap: default 64 KiB, max 128 KiB
	Contains     string    `json:"contains,omitempty"`      // case-insensitive substring filter
	Level        string    `json:"level,omitempty"`         // "" | "all" | "warn_error"
	SinceMinutes int       `json:"since_minutes,omitempty"` // keeps lines within last N minutes when timestamp is parseable; un-timestamped lines are kept
	Now          time.Time `json:"-"`                       // optional clock seam for deterministic SinceMinutes tests
}

// LogTailReport is one bounded tail snapshot of an allowlisted tmpfs, kernel, or boot log.
type LogTailReport struct {
	Source     string   `json:"source"`
	File       string   `json:"file"`
	Exists     bool     `json:"exists"`
	SizeBytes  int64    `json:"size_bytes"`
	Truncated  bool     `json:"truncated"`
	Lines      []string `json:"lines"`
	Highlights []string `json:"highlights,omitempty"` // up to 15 critical kernel events (ReadKernelLogs)
}

// ProcessTopOpts configures pure-Go /proc process inspection (stat + status only).
type ProcessTopOpts struct {
	ProcRoot string `json:"-"`                   // default "/proc" (test seam)
	RSSLimit int    `json:"rss_limit,omitempty"` // default 12, max 25
	CPULimit int    `json:"cpu_limit,omitempty"` // default 10, max 25
}

// ProcessEntry holds safe non-secret process metrics from /proc/<pid>/{stat,status}.
type ProcessEntry struct {
	PID      int    `json:"pid"`
	Comm     string `json:"comm"`
	State    string `json:"state,omitempty"`
	RSSBytes uint64 `json:"rss_bytes"`
	Threads  int    `json:"threads"`
	CPUTicks uint64 `json:"cpu_ticks"`
}

// ProcessTopReport summarises the heaviest processes by RSS and CPU ticks.
type ProcessTopReport struct {
	TotalProcesses int            `json:"total_processes"`
	TopByRSS       []ProcessEntry `json:"top_by_rss"`
	TopByCPU       []ProcessEntry `json:"top_by_cpu"`
}

// IPv6NeighborGroup groups non-link-local reachable/stale IPv6 addresses by MAC.
type IPv6NeighborGroup struct {
	MAC   string   `json:"mac"`
	Addrs []string `json:"addrs"`
}

// NetworkInspectReport holds bounded read-only routing, policy-rule, and IPv6 neighbor snapshots.
type NetworkInspectReport struct {
	IPv4Routes     []string            `json:"ipv4_routes"`
	IPv6Routes     []string            `json:"ipv6_routes"`
	IPv4Rules      []string            `json:"ipv4_rules"`
	Table90Routes  []string            `json:"table90_routes,omitempty"`
	Table90Present bool                `json:"table90_present"`
	IPv6Neighbors  []IPv6NeighborGroup `json:"ipv6_neighbors"`
	Truncated      bool                `json:"truncated,omitempty"`
	Errors         []string            `json:"errors,omitempty"`
}

func isFakeIPString(s string) bool {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return fakeIPPrefix.Contains(addr.Unmap())
}
