package main

import (
	"strconv"
	"strings"
)

// ChainName is the only iptables chain this module ever touches.
const ChainName = "NORA_ADBLOCK"

const (
	QueueDNS = 0
	QueueSNI = 1
	// QueueQUIC 只在 QUIC_MODE=2（解析 Initial）时使用：UDP/443 被
	// 送进用户态，由 handleQUIC 读 ClientHello 的 SNI 后再回 verdict。
	QueueQUIC = 2
)

// Connmark fast path (v1.0.9): when the SNI handler has decided a TCP
// flow, its verdict stamps the connection with one of these connmarks
// (SetVerdictWithConnMark). Later packets of the same connection are
// then resolved entirely in the kernel by the two connmark rules in
// setupCommands — allowed flows RETURN before the queue rules, blocked
// flows DROP — and never round-trip to userspace again. The in-daemon
// flow table stays as the fallback for packets that were already queued
// before the mark landed (and for kernels without NFQA_CT support).
//
// The values are ours alone: they must never collide with the BoxProxy
// packet marks (16777216/33554432/50331648 — those are fwmarks matched
// with "-m mark"; these are connmarks matched with "-m connmark") nor
// with each other. 0x4E52 = "NR".
const (
	ConnMarkAllow uint32 = 0x4E520001
	ConnMarkBlock uint32 = 0x4E520002
	// SelfMark (fix54r45): fwmark the module's own ipblock builder stamps
	// on its upstream DNS sockets (SO_MARK). DNS_CAPTURE_ROOT queues
	// port 53 before the uid exemptions, so the builder's root queries
	// for ~148k blocklist domains were judged and NXDOMAINed by our own
	// daemon (device: 639k judged / 637k blocked in minutes, IP list
	// starved to 34 entries). Marked self traffic RETURNs before the
	// DNS queue, unconditionally.
	SelfMark uint32 = 0x4E520020
)

// sniPorts is the single source of truth for SNI/Host filtering: the
// iptables rules below AND the handleSNI hook both read this list, so
// adding a port can no longer leave one side behind (v1.2.0 added the
// Cloudflare alt-HTTPS ports to the rules and forgot the hook — those
// ports were queued and then unconditionally accepted).
//
// 853 (DoT) is deliberately NOT in this list: DoT resolvers are
// fail-closed on Android (private DNS "hostname" mode), so queueing
// 853 unconditionally costs a userspace round-trip per handshake and
// turns an accidental resolver block into "no internet". 853 is queued
// only when DOT_FILTER=1, see the separate block in setupCommands.
// NEVER write a literal SNI port anywhere else.
// r49: +8080/8888 (plain-HTTP alt ports HTTPDNS/ad SDKs use when 80
// is filtered) and +9443 (TLS alt). Order matters for the linear
// chain scan: hot ports first, new ports last. Plain HTTP on the
// TLS ports and TLS on the plain ports are both judged (handleSNI
// dispatches on payload, not port).
// r50: +8000/8081/9000 (plain-HTTP alt ports) and +3128 (HTTP
// proxy port; CONNECT/absolute-form judged like any HTTP request).
var sniPorts = []uint16{443, 8443, 80, 2053, 2083, 2087, 2096, 8080, 8888, 9443, 8000, 8081, 9000, 3128}

// quicPorts are the UDP ports QUIC is judged/rejected on (r49):
// 443 plus the alt-HTTPS ports, where Cloudflare-style HTTP/3 also
// answers. The old chain only covered UDP/443, so moving the same
// connection to UDP/8443 skipped QUIC judging entirely (and, in
// mode 1, the REJECT that forces TCP fallback). DoQ (UDP/853) is
// deliberately not here: it is queued only under DOT_FILTER and
// judged by the DoH endpoint table only, like TCP/853.
var quicPorts = []uint16{443, 8443, 2053, 2083, 2087, 2096}

// isPlainHTTPPort reports ports whose traffic is normally cleartext
// HTTP on shared hosting: no-name flows there are not counted as
// judged and never take the ECH IP fallback (association too weak).
func isPlainHTTPPort(p uint16) bool {
	switch p {
	case 80, 8080, 8888, 8000, 8081, 9000, 3128: // r50 alt-HTTP/proxy ports
		return true
	}
	return false
}

// isHTTPSPort reports ports where a no-SNI TLS/QUIC flow may take
// the ECH IP fallback (r49: the new plain-HTTP ports must not —
// a shared-hosting IP learned from one ad domain would kill
// unrelated cleartext flows).
func isHTTPSPort(p uint16) bool {
	switch p {
	case 443, 8443, 2053, 2083, 2087, 2096, 9443:
		return true
	}
	return false
}

// dotPort is TCP 853 (DNS over TLS). The hook accepts it only when
// DOT_FILTER is on, so the two sides stay in sync through cfg.DOTFilter
// instead of through this slice.
const dotPort uint16 = 853

// doqAltPort is the pre-RFC-9250 DoQ port (draft era, still used by
// some clients/resolvers). r50: queued and judged exactly like
// 853 — only under DOT_FILTER (QUIC mode 2), DoH endpoint table
// only, never blanket-rejected in mode 1.
const doqAltPort uint16 = 784

// isDoTPort reports the DoT/DoQ endpoint ports judged by the DoH
// table only (r50: 853 + 784).
func isDoTPort(p uint16) bool { return p == dotPort || p == doqAltPort }

// dohCIDR ports (r50): the DoH/HTTPDNS IP fallback used to cover
// only tcp 80/443/853/8443 + udp 853/443, so a hardcoded resolver
// IP on an alt-HTTPS/alt-HTTP port or DoQ-784 walked past it.
// Dedicated resolver VIPs only (doh-check validated), never 53.
var dohCIDRTCPPorts = []uint16{80, 443, 853, 8443, 2053, 2083, 2087, 2096, 9443, 8080}
var dohCIDRUDPPorts = []uint16{443, 8443, 853, 784}

// isSNIPort reports whether a TCP destination port carries TLS (or
// plain HTTP on 80) that handleSNI knows how to inspect.
func isSNIPort(p uint16) bool {
	for _, v := range sniPorts {
		if v == p {
			return true
		}
	}
	return false
}

// which the caller prepends via bin) that (re)builds ChainName in the mangle
// table and hooks it at the head of OUTPUT. Exemption rules precede
// the NFQUEUE rules so exempt traffic never enters a queue — except
// the DNS rules under DNS_CAPTURE_ROOT (fix54r3, P1-8; fix54r27 order),
// which are deliberately placed after the proxy fwmark exemptions but
// before the uid exemptions.
//
// BoxProxy exemptions are on-demand (boxProxyPresent): when BoxProxy is not
// installed, neither its fwmark rules nor its app-uid rule are emitted. Two
// generic safety exemptions stay regardless: loopback, and uid 0 (root —
// the system and any root daemon must never be filtered).
// setupCommands keeps the old 3-arg shape for the existing tests
// (rules_test.go / filters_hotswap_test.go call it directly) and means
// "IPv4 rules". Production goes through setupCommandsFor with the bin's
// family, because DoH's CIDR rules are family-specific.
func setupCommands(cfg Config, exemptUIDs []int, boxProxyPresent bool) [][]string {
	return setupCommandsFor(cfg, exemptUIDs, boxProxyPresent, false)
}

func setupCommandsFor(cfg Config, exemptUIDs []int, boxProxyPresent bool, v6 bool) [][]string {
	cmds := [][]string{
		{"-w", "-t", "mangle", "-N", ChainName}, // tolerated to fail if chain exists
		{"-w", "-t", "mangle", "-F", ChainName},
	}
	add := func(args ...string) {
		full := []string{"-w", "-t", "mangle", "-A", ChainName}
		cmds = append(cmds, append(full, args...))
	}
	// fix54r3 (P1-8): the DNS queue rules, emitted either here (early,
	// DNS_CAPTURE_ROOT=1) or at step 5 below (default order).
	addDNS := func() {
		add("-p", "udp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		add("-p", "tcp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		// r49: unicast DNS on 5353 (the documented OpenDNS alt
		// port) bypassed the port-53 queue entirely. Multicast
		// mDNS (224.0.0.0/4, ff00::/8) is excluded in-kernel so
		// local service discovery never round-trips to userspace.
		if v6 {
			add("-p", "udp", "!", "-d", "ff00::/8", "--dport", "5353", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		} else {
			add("-p", "udp", "!", "-d", "224.0.0.0/4", "--dport", "5353", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		}
		add("-p", "tcp", "--dport", "5353", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		// r50: unicast LLMNR (5355) is DNS wire format and a
		// name-resolution side channel; multicast is excluded
		// in-kernel like mDNS so local discovery stays local.
		if v6 {
			add("-p", "udp", "!", "-d", "ff00::/8", "--dport", "5355", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		} else {
			add("-p", "udp", "!", "-d", "224.0.0.0/4", "--dport", "5355", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		}
	}
	// 1) loopback always passes (also under DNS_CAPTURE_ROOT: a local
	// resolver on lo must not be captured)
	add("-o", "lo", "-j", "RETURN")
	// r41: Box DNS hijack loop guard — redirected DNS may leave via a
	// non-lo interface with a loopback dst, and Box relay traffic
	// carries sport 1053; neither must re-enter the DNS queue
	// (real device: hijacked relay budget exhausted, 37680 similar).
	if v6 {
		add("-d", "::1/128", "-j", "RETURN")
	} else {
		add("-d", "127.0.0.0/8", "-j", "RETURN")
	}
	// r42: unconditional (Box detection flicker must not reopen the
	// loop) and scoped to dport 53 (sport 1053 to 443 must not skip SNI).
	add("-p", "udp", "--sport", "1053", "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN") // r48: app-bindable port, root only
	add("-p", "tcp", "--sport", "1053", "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN")
	// 2) packets carrying a proxy mark pass (BoxProxy core: exempt even
	// under DNS_CAPTURE_ROOT, otherwise its own upstream DNS would loop
	// through the queue -- fix54r27)
	// fix54r45: mark exemptions are unconditional. Gating them on Box
	// detection flicker reopened the DNS loop (core upstream queries
	// judged/NXDOMAINed, relay budget exhausted); the marks are
	// specific values app traffic does not carry in mangle OUTPUT
	// (Box eBPF marks at tc egress, after this chain).
	for _, m := range append([]uint32{SelfMark}, cfg.ProxyMarks...) {
		if m == 0 {
			continue // "--mark 0/0" matches every packet: never emit it
		}
		s := strconv.FormatUint(uint64(m), 10)
		add("-m", "mark", "--mark", s+"/"+s, "-j", "RETURN")
	}
	// 2b) fix54r27: DNS_CAPTURE_ROOT=1 (default) puts the udp/tcp 53
	// queue rules here -- after mark exemptions, BEFORE uid exemptions --
	// so app DNS that Android's netd/root resolver sends on behalf of
	// apps is judged (WiFi-AGH-like coverage) instead of bypassing the
	// queue via the uid-0 RETURN. Marked proxy-core DNS already returned
	// above; loopback returned at step 1. Explicit =0 keeps DNS at
	// step 5 (historical order).
	if cfg.DNSFilter && cfg.DNSCaptureRoot {
		addDNS()
	}
	// 3) uid exemptions: uid 0 (root) always passes for non-DNS traffic;
	// proxy app uids only when BoxProxy is actually installed.
	for _, uid := range exemptUIDs {
		if !boxProxyPresent && uid != 0 {
			continue
		}
		add("-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
	}
	// 3b) connmark fast path: connections the daemon already decided
	// are resolved in the kernel and never enter a queue again. After
	// every exemption, before QUIC and the queue rules.
	// fix54r37: emit each rule only when a filter that stamps that
	// mark is on — with SNI/DoH/DoT/QUIC-parse all off, a stale
	// connmark from before the switch flip must not keep dropping
	// (or returning) traffic no filter is judging anymore. Allow is
	// stamped by the SNI handler (SNI/DoH/DoT); block additionally
	// by the QUIC handler (mode 2).
	sniLike := cfg.SNIFilter || cfg.DOHFilter || cfg.DOTFilter
	if sniLike {
		add("-m", "connmark", "--mark", strconv.FormatUint(uint64(ConnMarkAllow), 10)+"/4294967295", "-j", "RETURN")
	}
	if sniLike || cfg.QUICMode == 2 {
		add("-m", "connmark", "--mark", strconv.FormatUint(uint64(ConnMarkBlock), 10)+"/4294967295", "-j", "DROP")
	}
	// 3c) QUIC_EXEMPT_PACKAGES: apps that legitimately speak UDP/443 with
	// no TCP fallback (some games / VoIP SDKs). Resolved through
	// packages.list at rule-build time, like the BoxProxy uids.
	// fix54r3 (P1-10): this RETURN used to match ALL traffic from the
	// app, so exempting it from QUIC also exempted its DNS and SNI
	// from every queue rule below. Scope it to udp/443, exactly like
	// the filter-chain copy in rejectCommands. (Kept in mangle rather
	// than deleted so the exemption is visible/symmetric in both
	// chains; the filter copy is the one that actually skips the
	// REJECT/NFQUEUE, a mangle RETURN alone would not.)
	for _, uid := range resolvePackageUIDs(cfg.QUICExemptPkgs) {
		for _, port := range quicPorts { // r49: exemption covers alt ports too
			add("-p", "udp", "--dport", strconv.Itoa(int(port)), "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
		}
	}
	// 4) QUIC (UDP/443) and the DoH IP fallback are REJECT rules and are
	// NOT built here: the kernel's xt_REJECT target registers with
	// .table = "filter", so appending it to this mangle chain fails with
	// EINVAL and the rule goes missing while the panel still says
	// "blocking" (verified on iptables-nft: RULE_APPEND failed (Invalid
	// argument), and on iptables-legacy: Invalid argument). See
	// rejectCommands()/RejectChainName below.
	// 5) DNS filtering (default position, after every exemption;
	// fix54r3 P1-8: with DNS_CAPTURE_ROOT it was already emitted at
	// step 1b and must not be duplicated here)
	if cfg.DNSFilter && !cfg.DNSCaptureRoot {
		addDNS()
	}
	// 6) SNI / Host filtering. No connbytes cap: every packet of a
	// flow on these ports is queued until the daemon has decided it
	// (a connbytes 1:8 cap let a ClientHello split across packets —
	// or arriving after packet 8 — bypass SNI filtering entirely).
	// Decided flows are resolved in the kernel by the connmark fast
	// path, so only the pre-decision packets round-trip to userspace.
	// Besides the standard ports, Cloudflare-style HTTPS alt ports
	// (2053/2083/2087/2096) are queued too.
	if cfg.SNIFilter {
		for _, port := range sniPorts {
			add("-p", "tcp", "--dport", strconv.Itoa(int(port)),
				"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueSNI), "--queue-bypass")
		}
	} else if cfg.DOHFilter {
		// SNI off, DoH endpoint blocking on: queue every SNI port
		// (r49: 443+8443; r50: DoH/HTTPDNS endpoints also answer
		// on the CF alt ports, 9443 and plain-HTTP ports — the
		// handler applies BlockedDoH only, so the switch keeps
		// its own meaning instead of silently doing nothing).
		for _, port := range sniPorts {
			add("-p", "tcp", "--dport", strconv.Itoa(int(port)),
				"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueSNI), "--queue-bypass")
		}
	}
	// 6b) DoT: independent of SNI_FILTER. A blocked DoT resolver on
	// Android means "connected, no internet" with no fallback to plain
	// DNS, so it stays opt-in and adblock.sh dot-precheck refuses to
	// turn it on when the system resolver itself is in the list.
	if cfg.DOTFilter {
		add("-p", "tcp", "--dport", strconv.Itoa(int(dotPort)),
			"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueSNI), "--queue-bypass")
	}
	// hook into OUTPUT (checked/inserted by caller)
	return cmds
}

// hookCommand inserts the OUTPUT jump if missing.
func hookCommand() []string {
	return []string{"-w", "-t", "mangle", "-I", "OUTPUT", "1", "-j", ChainName}
}

func hookCheckCommand() []string {
	return []string{"-w", "-t", "mangle", "-C", "OUTPUT", "-j", ChainName}
}

// teardownCommands removes the OUTPUT jump and deletes ChainName.
func teardownCommands() [][]string {
	return [][]string{
		{"-w", "-t", "mangle", "-D", "OUTPUT", "-j", ChainName},
		{"-w", "-t", "mangle", "-F", ChainName},
		{"-w", "-t", "mangle", "-X", ChainName},
	}
}

// RejectChainName carries every rule that should answer with an error
// instead of a silent drop. It lives in the filter table because
// xt_REJECT registers with .table = "filter".
const RejectChainName = "NORA_ADBLOCK_REJ"

// needReject reports whether any REJECT rule is configured at all.
func needReject(cfg Config) bool {
	// 模式 2 也要建这条链：REJECT 目标在 mangle 里非法，而 UDP/443 的
	// NFQUEUE 规则必须挂在 filter 表（setupCommands 建的是 mangle）。
	return cfg.QUICMode == 1 || cfg.QUICMode == 2 || cfg.DOHFilter
}

// rejectCommands builds the filter-table REJECT chain: exemptions
// first, then the REJECT rules.
func rejectCommands(cfg Config, exemptUIDs []int, boxProxyPresent bool, v6 bool) [][]string {
	cmds := [][]string{
		{"-w", "-t", "filter", "-N", RejectChainName},
		{"-w", "-t", "filter", "-F", RejectChainName},
	}
	add := func(args ...string) {
		cmds = append(cmds, append([]string{"-w", "-t", "filter", "-A", RejectChainName}, args...))
	}
	add("-o", "lo", "-j", "RETURN")
	for _, uid := range exemptUIDs {
		if !boxProxyPresent && uid != 0 {
			continue
		}
		add("-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
	}
	// r48 DoH/HTTPDNS IP fallback BEFORE the connmark RETURN: the SNI
	// hook stamps ConnMarkAllow on no-SNI/IP-literal flows, which used
	// to short-circuit exactly the flows this list exists for. Ports
	// 80/443/853 tcp + 853 udp (HTTPDNS plain HTTP, DoH, DoT/DoQ by
	// hardcoded IP); never 53, so a wrong entry cannot kill plain DNS.
	// Entries are dedicated resolver VIPs validated by doh-check.
	if cfg.DOHFilter {
		for _, cidr := range loadDoHNets(v6) {
			// r50: port sets in dohCIDRTCPPorts/dohCIDRUDPPorts
			// (alt-HTTPS, 8080 HTTPDNS, DoQ 784 included; in
			// QUIC mode 2 the udp REJECTs also precede the QUIC
			// queue, which is fine for dedicated resolver VIPs).
			for _, port := range dohCIDRTCPPorts {
				add("-p", "tcp", "--dport", strconv.Itoa(int(port)), "-d", cidr, "-j", "REJECT")
			}
			for _, port := range dohCIDRUDPPorts {
				add("-p", "udp", "--dport", strconv.Itoa(int(port)), "-d", cidr, "-j", "REJECT")
			}
		}
	}
	// A flow the SNI hook already allowed must not be rejected by a CIDR
	// rule below: the hook stamps ConnMarkAllow on the connection.
	// fix54r37: only when DoH CIDR rules exist to bypass — otherwise
	// a stale allow mark would exempt UDP/443 from the mode-1 REJECT.
	if cfg.DOHFilter {
		add("-m", "connmark", "--mark", strconv.FormatUint(uint64(ConnMarkAllow), 10)+"/4294967295", "-j", "RETURN")
	}
	// QUIC_MODE=1: reject instead of drop. A bare DROP gives the client
	// no signal, so it waits out its own handshake timeout (Chromium
	// 300ms–3s, some ByteDance SDKs longer) before falling back to TCP;
	// the default ICMP port-unreachable makes that fallback immediate.
	// No --reject-with: the default is icmp-port-unreachable on IPv4
	// and icmp6-port-unreachable on IPv6 automatically, while a literal
	// value would break on the other family (one command list feeds
	// both iptables and ip6tables).
	// QUIC_MODE 三种取值：
	//   0 关闭        —— 不下发任何 UDP/443 规则
	//   1 直接 REJECT —— 默认，行为与 1.3.x 完全一致
	//   2 解析 Initial —— UDP/443 进 NFQUEUE(QueueQUIC)，由用户态按 SNI
	//                    判定；--queue-bypass 保证守护不在/队列满时内核
	//                    直接放行，不会把 UDP/443 整体掐断。
	if cfg.QUICMode == 1 || cfg.QUICMode == 2 {
		for _, uid := range resolvePackageUIDs(cfg.QUICExemptPkgs) {
			for _, port := range quicPorts { // r49 alt ports
				add("-p", "udp", "--dport", strconv.Itoa(int(port)), "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
			}
			if cfg.QUICMode == 2 && cfg.DOTFilter {
				add("-p", "udp", "--dport", "853", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
				add("-p", "udp", "--dport", "784", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN") // r50 DoQ alt
			}
		}
	}
	// 档位 2 的 NFQUEUE 必须排在 Box fwmark 豁免之前（真机
	// layer_quic_judged=0 根因）：Box eBPF/redir-host 在 mangle
	// OUTPUT 给 App 包打 tun_route/fwmark 做策略路由，filter
	// OUTPUT 在 mangle 之后——mark RETURN 排在队列前等于把全部
	// 被代理的 App UDP/443 豁免掉，队列永远 0 包（DNS/SNI 队列
	// 在 mangle、本模块链排在 Box 打标前，所以那两层有判定）。
	// 核心出口不靠 mark 豁免：核心以 root / Box App uid 运行，
	// 已被上方 uid RETURN 放行，不会进队列回环。mark 豁免只留
	// 给档位 1 的全拒与 DoH CIDR（被代理流量不全拒，语义不变）。
	if cfg.QUICMode == 2 {
		for _, port := range quicPorts { // r49 alt-HTTPS QUIC
			add("-p", "udp", "--dport", strconv.Itoa(int(port)),
				"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueQUIC), "--queue-bypass")
		}
		if cfg.DOTFilter {
			// r49: DoQ (DNS-over-QUIC) on UDP/853, judged by the
			// DoH endpoint table only (sniBlockedDetail 853 path).
			// r50: +784, the draft-era DoQ port, same treatment.
			for _, port := range []uint16{dotPort, doqAltPort} {
				add("-p", "udp", "--dport", strconv.Itoa(int(port)),
					"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueQUIC), "--queue-bypass")
			}
		}
	}
	if boxProxyPresent {
		for _, m := range cfg.ProxyMarks {
			if m == 0 {
				continue
			}
			sm := strconv.FormatUint(uint64(m), 10)
			add("-m", "mark", "--mark", sm+"/"+sm, "-j", "RETURN")
		}
	}
	if cfg.QUICMode == 1 {
		for _, port := range quicPorts { // r49: alt-port QUIC also falls back to TCP
			add("-p", "udp", "--dport", strconv.Itoa(int(port)), "-j", "REJECT")
		}
	}
	return cmds
}

func rejectHookCommand() []string {
	return []string{"-w", "-t", "filter", "-I", "OUTPUT", "1", "-j", RejectChainName}
}

func rejectHookCheckCommand() []string {
	return []string{"-w", "-t", "filter", "-C", "OUTPUT", "-j", RejectChainName}
}

func rejectTeardownCommands() [][]string {
	return [][]string{
		{"-w", "-t", "filter", "-D", "OUTPUT", "-j", RejectChainName},
		{"-w", "-t", "filter", "-F", RejectChainName},
		{"-w", "-t", "filter", "-X", RejectChainName},
	}
}

// fix54r3 (P2): RuleCheck is one rule that must exist in the kernel
// after applyRules, in the exact form `iptables -w -t <Table> -C
// <Chain> <Args...>` accepts. verifyRules (main.go) should run one -C
// per entry and count/log each miss by name, instead of only counting
// NFQUEUE/REJECT substrings in `-S` output — a count cannot tell WHICH
// rule is missing (e.g. DNS udp present but tcp gone, or an exemption
// RETURN lost), and a stray extra rule can mask a missing one.
type RuleCheck struct {
	Table string
	Chain string
	Args  []string // rule spec after "-A <Chain>", verbatim for -C
}

// String renders the check for log lines (fix54r3).
func (c RuleCheck) String() string {
	return "-t " + c.Table + " -C " + c.Chain + " " + strings.Join(c.Args, " ")
}

// criticalRuleChecks (fix54r3) derives the checklist from the same
// generators applyRules installs — every -A rule of both chains, in
// generation order (so DNS_CAPTURE_ROOT ordering is verified too),
// plus the two OUTPUT jumps. Deriving instead of hand-listing means
// the checklist can never drift from what was supposed to be
// installed. The reject chain is included only when needReject(cfg);
// callers pass v6 for the ip6tables family (DoH CIDRs differ).
// Only meaningful right after applyRules for that family; when the
// daemon is disabled and chains are torn down, do not verify.
func criticalRuleChecks(cfg Config, exemptUIDs []int, boxProxyPresent bool, v6 bool) []RuleCheck {
	var out []RuleCheck
	collect := func(cmds [][]string) {
		for _, c := range cmds {
			// generated shape: -w -t <table> -A <chain> <spec...>
			if len(c) < 6 || c[0] != "-w" || c[1] != "-t" || c[3] != "-A" {
				continue // -N/-F chain admin, not a rule to verify
			}
			out = append(out, RuleCheck{
				Table: c[2],
				Chain: c[4],
				Args:  append([]string(nil), c[5:]...),
			})
		}
	}
	collect(setupCommandsFor(cfg, exemptUIDs, boxProxyPresent, v6))
	out = append(out, RuleCheck{Table: "mangle", Chain: "OUTPUT", Args: []string{"-j", ChainName}})
	if needReject(cfg) {
		collect(rejectCommands(cfg, exemptUIDs, boxProxyPresent, v6))
		out = append(out, RuleCheck{Table: "filter", Chain: "OUTPUT", Args: []string{"-j", RejectChainName}})
	}
	return out
}
