package main

import "strconv"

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
var sniPorts = []uint16{443, 8443, 80, 2053, 2083, 2087, 2096}

// dotPort is TCP 853 (DNS over TLS). The hook accepts it only when
// DOT_FILTER is on, so the two sides stay in sync through cfg.DOTFilter
// instead of through this slice.
const dotPort uint16 = 853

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
// table and hooks it at the head of OUTPUT. Exemption rules always precede
// the NFQUEUE rules so exempt traffic never enters a queue.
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
	// 1) loopback always passes
	add("-o", "lo", "-j", "RETURN")
	// 2) packets carrying a proxy mark pass
	if boxProxyPresent {
		for _, m := range cfg.ProxyMarks {
			if m == 0 {
				continue // "--mark 0/0" matches every packet: never emit it
			}
			s := strconv.FormatUint(uint64(m), 10)
			add("-m", "mark", "--mark", s+"/"+s, "-j", "RETURN")
		}
	}
	// 3) uid exemptions: uid 0 (root) always passes; proxy app uids only
	// when BoxProxy is actually installed.
	for _, uid := range exemptUIDs {
		if !boxProxyPresent && uid != 0 {
			continue
		}
		add("-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
	}
	// 3b) connmark fast path: connections the daemon already decided
	// are resolved in the kernel and never enter a queue again. After
	// every exemption, before QUIC and the queue rules.
	add("-m", "connmark", "--mark", strconv.FormatUint(uint64(ConnMarkAllow), 10)+"/4294967295", "-j", "RETURN")
	add("-m", "connmark", "--mark", strconv.FormatUint(uint64(ConnMarkBlock), 10)+"/4294967295", "-j", "DROP")
	// 3c) QUIC_EXEMPT_PACKAGES: apps that legitimately speak UDP/443 with
	// no TCP fallback (some games / VoIP SDKs). Resolved through
	// packages.list at rule-build time, like the BoxProxy uids. RETURN
	// here skips QUIC and every queue rule below for those apps only.
	for _, uid := range resolvePackageUIDs(cfg.QUICExemptPkgs) {
		add("-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
	}
	// 4) QUIC (UDP/443) and the DoH IP fallback are REJECT rules and are
	// NOT built here: the kernel's xt_REJECT target registers with
	// .table = "filter", so appending it to this mangle chain fails with
	// EINVAL and the rule goes missing while the panel still says
	// "blocking" (verified on iptables-nft: RULE_APPEND failed (Invalid
	// argument), and on iptables-legacy: Invalid argument). See
	// rejectCommands()/RejectChainName below.
	// 5) DNS filtering
	if cfg.DNSFilter {
		add("-p", "udp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
		add("-p", "tcp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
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
		// SNI off, DoH endpoint blocking on: queue 443 only. The handler
		// then applies BlockedDoH but not the ad blocklist, so the switch
		// keeps its own meaning instead of silently doing nothing.
		add("-p", "tcp", "--dport", "443",
			"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueSNI), "--queue-bypass")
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
	if boxProxyPresent {
		for _, m := range cfg.ProxyMarks {
			if m == 0 {
				continue
			}
			sm := strconv.FormatUint(uint64(m), 10)
			add("-m", "mark", "--mark", sm+"/"+sm, "-j", "RETURN")
		}
	}
	for _, uid := range exemptUIDs {
		if !boxProxyPresent && uid != 0 {
			continue
		}
		add("-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
	}
	// A flow the SNI hook already allowed must not be rejected by a CIDR
	// rule below: the hook stamps ConnMarkAllow on the connection.
	add("-m", "connmark", "--mark", strconv.FormatUint(uint64(ConnMarkAllow), 10)+"/4294967295", "-j", "RETURN")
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
			add("-p", "udp", "--dport", "443", "-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
		}
	}
	switch cfg.QUICMode {
	case 1:
		add("-p", "udp", "--dport", "443", "-j", "REJECT")
	case 2:
		add("-p", "udp", "--dport", "443",
			"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueQUIC), "--queue-bypass")
	}
	// DoH IP fallback: a hand-picked CIDR list for resolvers that apps
	// reach by hardcoded IP (no SNI to read). Only TCP 443 is touched
	// — never 80/53, so a wrong entry degrades to "that site over HTTPS
	// fails" instead of "no DNS at all". Entries are validated by
	// adblock.sh doh-check before they get here.
	if cfg.DOHFilter {
		for _, cidr := range loadDoHNets(v6) {
			add("-p", "tcp", "--dport", "443", "-d", cidr, "-j", "REJECT")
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
