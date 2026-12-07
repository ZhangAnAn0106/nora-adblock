package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	// Android 上没有 /etc/localtime，也没有 Go 默认会找的
	// /usr/share/zoneinfo，于是 time.Local 静默退回 UTC——守护进程
	// 写出的日志时间、block_observe 的小时列、restart.result 的 at=
	// 全都比手机本地慢 8 小时（1.4.0 真机现象）。嵌入 tzdata 后
	// LoadLocation 在任何 Android 上都能解析 persist.sys.timezone。
	_ "time/tzdata"

	nfqueue "github.com/florianl/go-nfqueue"
)

// bpAbsentSamples is how many consecutive "core absent" samples are
// required before the exemptions are dropped. 1.4.0 真机上 BoxProxy 的
// 核心每 20~40 秒会短暂消失一次（应用自身在重启核心），3 次采样约
// 45 秒仍会被抖动打中，每次都要拆链重装一遍规则。5 次（约 75 秒）
// 让「短暂重启」不再触发，真的停了才降级。
const bpAbsentSamples = 5

// initTimezone adopts the phone's time zone.
//
// Go 在 Android 上读不到 /etc/localtime，time.Local 会静默变成 UTC；
// 面板（WebView）用的却是手机本地时区。两边差 8 小时会让「日志检索」
// 的时间戳、block_observe 的小时列、restart.result 的 at= 全部对不上，
// 趋势图曾经因此全空。优先用 getprop 的时区名（tzdata 已嵌入），
// 失败再退回 `date +%z` 的固定偏移。
func initTimezone() {
	if tz := strings.TrimSpace(os.Getenv("TZ")); tz != "" {
		if loc, err := time.LoadLocation(tz); err == nil {
			time.Local = loc
			return
		}
	}
	if out, err := exec.Command("getprop", "persist.sys.timezone").Output(); err == nil {
		if name := strings.TrimSpace(string(out)); name != "" {
			if loc, err := time.LoadLocation(name); err == nil {
				time.Local = loc
				return
			}
		}
	}
	// date +%z → "+0800"
	if out, err := exec.Command("date", "+%z").Output(); err == nil {
		z := strings.TrimSpace(string(out))
		if len(z) == 5 && (z[0] == '+' || z[0] == '-') {
			h, e1 := strconv.Atoi(z[1:3])
			m, e2 := strconv.Atoi(z[3:5])
			if e1 == nil && e2 == nil {
				off := h*3600 + m*60
				if z[0] == '-' {
					off = -off
				}
				time.Local = time.FixedZone("", off)
			}
		}
	}
}

// modulePropPath points at the installed module.prop; override for tests.
func modulePropPath() string {
	if p := os.Getenv("NORA_ADBLOCK_MODULE_PROP"); p != "" {
		return p
	}
	return "/data/adb/modules/nora_adblock/module.prop"
}

// moduleVersion returns "" when unreadable, so a unit-test temp dir does
// not block startup. A non-empty mismatch is a hard refusal.
func moduleVersion() string {
	b, err := os.ReadFile(modulePropPath())
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "version=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "version="))
		}
	}
	return ""
}

// pidFileBody writes pid + starttime + daemon version. The first two
// fields stay compatible with old readers; the third lets the shell tell
// a stale process from the current binary.
func pidFileBody(pid int, start, version string) string {
	return fmt.Sprintf("%d %s %s\n", pid, start, version)
}

// writeRulesMeta records which branch actually emitted 853. The iptables
// listing itself cannot distinguish "independent DOT_FILTER" from "inside
// SNI_FILTER"; this file is written by the process that ran applyRules.
func writeRulesMeta(cfg Config, pid, failed int) {
	dotRule := "off"
	if cfg.DOTFilter {
		dotRule = "independent"
	}
	body := fmt.Sprintf("version=%s\npid=%d\nsni_filter=%d\ndot_filter=%d\ndoh_filter=%d\ndot_rule=%s\ndot_port=853\nrules_failed=%d\nat=%d\n",
		daemonVersion, pid, boolInt(cfg.SNIFilter), boolInt(cfg.DOTFilter), boolInt(cfg.DOHFilter), dotRule, failed, time.Now().Unix())
	path := filepath.Join(dataDir(), "rules.meta")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(body), 0644); err == nil {
		_ = os.Rename(tmp, path)
	}
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// daemonVersion is stamped into the startup log line so daemon.log alone
// proves which binary is actually running on the device (a cover-install
// without reboot keeps the old process alive — this is how you tell).
const daemonVersion = "1.4.0"

const defaultDataDir = "/data/adb/nora_adblock"

func dataDir() string {
	if d := os.Getenv("NORA_ADBLOCK_DIR"); d != "" {
		return d
	}
	return defaultDataDir
}

// loggingOn gates daemon.log file writes (config LOGGING). It defaults to on
// and is refreshed from the config file at startup and on every maintenance
// tick, so flipping LOGGING in the WebUI takes effect without a restart.
// Block counts (blocked_stats) are NOT tied to this switch.
var loggingOn atomic.Bool

func init() { loggingOn.Store(true) }

var logMu sync.Mutex

func logf(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(os.Stderr, "nora-adblockd: %s\n", msg)
	if !loggingOn.Load() {
		return
	}
	// Serialise file writes + rotation: logf is called from the
	// maintenance goroutine, the queue error handlers and the packet
	// hooks concurrently, and an unlocked rotate could rename the
	// file under another writer and lose lines.
	logMu.Lock()
	defer logMu.Unlock()
	path := filepath.Join(dataDir(), "daemon.log")
	rotateIfLarge(path, maxLogBytes)
	if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644); err == nil {
		fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
		f.Close()
	}
}

// ---------- iptables plumbing ----------

func runCmd(bin string, args []string) error {
	return exec.Command(bin, args...).Run()
}

func iptablesBins() []string {
	var bins []string
	for _, b := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(b); err == nil {
			bins = append(bins, b)
		}
	}
	return bins
}

// nfqueueAvailable 判断内核是否提供 nfnetlink_queue（NFQUEUE 目标的
// 底层）。已加载时 /proc/net/netfilter/nfnetlink_queue 一定存在；
// 不存在时尝试 modprobe 一次（部分内核把它编成模块但没自动加载）。
func nfqueueAvailable() bool {
	const p = "/proc/net/netfilter/nfnetlink_queue"
	if _, err := os.Stat(p); err == nil {
		return true
	}
	for _, mod := range []string{"nfnetlink_queue", "nfnetlink"} {
		_ = exec.Command("modprobe", mod).Run()
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func applyRules(cfg Config, uids []int, boxProxyPresent bool) {
	bins := iptablesBins()
	if len(bins) == 0 {
		// 1.3.4 F2: "loop zero times" is not "zero failures". With no
		// iptables binary the old code wrote rules.env ok=1 and the
		// panel showed green while the kernel had no rules at all.
		logf("error: no iptables/ip6tables binary found — filtering is NOT active")
		writeRulesState(1, "missing_iptables")
		writeRulesMeta(cfg, os.Getpid(), 1)
		return
	}
	totalFail := 0
	reason := ""
	// 1.4.0：QUIC_MODE=2 依赖内核的 nfnetlink_queue。极少数内核裁掉了
	// 这个模块，或 iptables 没有 NFQUEUE 目标——此时规则装不进去，
	// UDP/443 会变成「完全不过滤」（比 1.3.x 更差）。降级回模式 1
	// 的 REJECT：拦截照旧生效，只是按域名判断退化为全拦，并在面板
	// 里说清楚原因，不静默。
	if cfg.QUICMode == 2 && !nfqueueAvailable() {
		logf("QUIC_MODE=2 but nfnetlink_queue is unavailable — degrading to mode 1 (REJECT): UDP/443 is blocked wholesale, per-SNI judgement is NOT active")
		cfg.QUICMode = 1
		totalFail++
		reason = "quic_nfqueue_unavailable"
	}
	if len(bins) < 2 {
		// Name the missing family: a v4-only device must show the
		// failure explicitly instead of a green rules_ok.
		missing := "ip6tables"
		for _, want := range []string{"iptables", "ip6tables"} {
			found := false
			for _, b := range bins {
				if b == want {
					found = true
				}
			}
			if !found {
				missing = want
			}
		}
		logf("warning: only %v iptables binary found — %s is NOT filtered", bins, missing)
		totalFail++
		reason = "missing_" + missing
	}
	for _, bin := range bins {
		v6 := bin == "ip6tables"
		runSet(bin, setupCommandsFor(cfg, uids, boxProxyPresent, v6), false)
		if needReject(cfg) {
			runSet(bin, rejectCommands(cfg, uids, boxProxyPresent, v6), false)
		} else {
			runSet(bin, rejectTeardownCommands(), true)
		}
		if runCmd(bin, hookCheckCommand()) != nil {
			_ = runCmd(bin, hookCommand())
		}
		if needReject(cfg) && runCmd(bin, rejectHookCheckCommand()) != nil {
			_ = runCmd(bin, rejectHookCommand())
		}
		totalFail += verifyRules(bin, cfg)
	}
	if totalFail > 0 && reason == "" {
		reason = "install_failed"
	}
	writeRulesState(totalFail, reason)
	writeRulesMeta(cfg, os.Getpid(), totalFail)
}

// runSet runs one command list. quiet is for "clean up whatever may be
// there" lists: -N/-F/-X failing on an absent chain is normal.
func runSet(bin string, cmds [][]string, quiet bool) {
	fails := 0
	var first []string
	var firstErr error
	var firstOut []byte
	for _, args := range cmds {
		// 1.4.0：这里必须拿 stderr。之前只用 Run()，失败时把
		// iptables 的原始报错（RULE_APPEND failed: Invalid argument /
		// No chain/target/match by that name 等）丢掉了，面板只能显示
		// 一句「rule(s) failed to install」，真机排查等于瞎猜。
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			op := ""
			if len(args) >= 4 {
				op = args[3]
			}
			if op == "-N" || op == "-F" || op == "-X" || quiet {
				continue
			}
			if fails == 0 {
				first, firstErr, firstOut = args, err, out
			}
			fails++
		}
	}
	if fails > 0 {
		logf("iptables %s: %d rule(s) failed to install — cmd: %s %s — err: %v — stderr: %q",
			bin, fails, bin, strings.Join(first, " "), firstErr, strings.TrimSpace(string(firstOut)))
	}
}

// verifyRules checks the chains actually carry what the config asked
// for and returns the number of failed expectations.
func verifyRules(bin string, cfg Config) (fail int) {
	if cfg.DNSFilter || cfg.SNIFilter || cfg.DOTFilter || cfg.DOHFilter {
		want := 0
		if cfg.DNSFilter {
			want += 2
		}
		switch {
		case cfg.SNIFilter:
			want += len(sniPorts)
		case cfg.DOHFilter:
			// SNI off + DoH on: setupCommandsFor queues 443 only.
			want++
		}
		if cfg.DOTFilter {
			want++ // 853 has its own rule, independent of SNI_FILTER
		}
		out, err := exec.Command(bin, "-w", "-t", "mangle", "-S", ChainName).Output()
		if err != nil {
			logf("iptables %s: cannot list %s: %v", bin, ChainName, err)
			fail++
		} else if got := strings.Count(string(out), "NFQUEUE"); got < want {
			logf("iptables %s: %s has %d/%d NFQUEUE rules — rules did not install", bin, ChainName, got, want)
			fail++
		}
		// The chain is worthless without the OUTPUT jump: rules_ok must
		// fail when applyRules' -I OUTPUT was lost, not just when the
		// chain is short.
		if err := exec.Command(bin, "-w", "-t", "mangle", "-C", "OUTPUT", "-j", ChainName).Run(); err != nil {
			logf("iptables %s: mangle OUTPUT does not jump to %s: %v", bin, ChainName, err)
			fail++
		}
		// QUIC_MODE=2 的自检：UDP/443 必须真的被送进 QueueQUIC。
		// 注意三件事都不能省：filter 表（REJECT 目标在 mangle 非法，
		// 这条规则一直挂在 filter 的 NORA_ADBLOCK_REJ 链里）、
		// 链名、以及 --queue-bypass —— iptables -C 是整条规则的
		// 逐参数比对，少一个参数就是 "does not exist"，会在面板上
		// 报出「2 条规则没装进内核」的假阳性（v4/v6 各一条）。
		if cfg.QUICMode == 2 {
			if out, err := exec.Command(bin, "-w", "-t", "filter", "-C", RejectChainName,
				"-p", "udp", "--dport", "443", "-j", "NFQUEUE",
				"--queue-num", strconv.Itoa(QueueQUIC), "--queue-bypass").CombinedOutput(); err != nil {
				logf("iptables %s: QUIC_MODE=2 but udp/443 is not queued to %d (%v): %s",
					bin, QueueQUIC, err, strings.TrimSpace(string(out)))
				fail++
			}
		}
	}
	if needReject(cfg) {
		want := 0
		if cfg.QUICMode == 1 {
			want++
		}
		if cfg.DOHFilter {
			want += len(loadDoHNets(bin == "ip6tables"))
		}
		out, err := exec.Command(bin, "-w", "-t", "filter", "-S", RejectChainName).Output()
		if err != nil {
			logf("iptables %s: cannot list %s (filter): %v", bin, RejectChainName, err)
			fail++
		} else if got := strings.Count(string(out), "REJECT"); got < want {
			logf("iptables %s: %s has %d/%d REJECT rules — REJECT is illegal in mangle, see rejectCommands", bin, RejectChainName, got, want)
			fail++
		}
		if err := exec.Command(bin, "-w", "-t", "filter", "-C", "OUTPUT", "-j", RejectChainName).Run(); err != nil {
			logf("iptables %s: filter OUTPUT does not jump to %s: %v", bin, RejectChainName, err)
			fail++
		}
	}
	return fail
}

// writeRulesState lets the panel show "rules did not install" instead of
// leaving it in daemon.log only. reason names the failure for the panel:
// missing_iptables / missing_ip6tables / install_failed; it is cleared
// whenever fail==0 so a stale reason never survives a good apply.
func writeRulesState(fail int, reason string) {
	ok := 0
	if fail == 0 {
		ok = 1
		reason = ""
	}
	body := fmt.Sprintf("ok=%d\nfailed=%d\nreason=%s\nat=%d\n", ok, fail, reason, time.Now().Unix())
	path := filepath.Join(dataDir(), "rules.env")
	if err := os.WriteFile(path+".tmp", []byte(body), 0644); err == nil {
		_ = os.Rename(path+".tmp", path)
	}
}

func clearRules() {
	for _, bin := range iptablesBins() {
		for _, args := range teardownCommands() {
			_ = runCmd(bin, args)
		}
		// a second delete pass in case the jump was inserted twice
		_ = runCmd(bin, []string{"-w", "-t", "mangle", "-D", "OUTPUT", "-j", ChainName})
		for _, args := range rejectTeardownCommands() {
			_ = runCmd(bin, args)
		}
		_ = runCmd(bin, []string{"-w", "-t", "filter", "-D", "OUTPUT", "-j", RejectChainName})
	}
}

// ---------- flow table (SNI decisions) ----------

type flowEntry struct {
	blocked bool
	exp     time.Time
}

type flowTable struct {
	mu sync.Mutex
	m  map[string]flowEntry
}

func newFlowTable() *flowTable { return &flowTable{m: make(map[string]flowEntry)} }

func (f *flowTable) get(key string) (blocked, found bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.m[key]
	if !ok {
		return false, false
	}
	if time.Now().After(e.exp) {
		delete(f.m, key)
		return false, false
	}
	return e.blocked, true
}

func (f *flowTable) put(key string, blocked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.m) > 20000 {
		f.cleanupLocked(time.Now())
	}
	f.m[key] = flowEntry{blocked: blocked, exp: time.Now().Add(120 * time.Second)}
}

// cleanupLocked drops expired entries; f.mu must be held.
func (f *flowTable) cleanupLocked(now time.Time) {
	for k, e := range f.m {
		if now.After(e.exp) {
			delete(f.m, k)
		}
	}
}

// cleanupExpired drops expired entries (called from the slow tick, so
// stale flows do not sit in memory until the table happens to pass
// 20000 entries or the key is looked up again).
func (f *flowTable) cleanupExpired() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanupLocked(time.Now())
}

// ---------- probe buffer (fragmented ClientHello reassembly) ----------

// The SNI probe buffer.
//
// A ClientHello can be split across packets, so the hook buffers up to
// 2KB per flow and decides once the hello is whole. Since v1.3.1 the
// buffer is sequence-aware: TCP retransmits (and the rare reorder on the
// OUTPUT path) used to be appended blindly, which made the byte stream
// "ClientHello + duplicate tail" — the length field then read garbage
// and the hello either never parsed (missed block) or parsed to the
// wrong hostname (false block). Bytes are now appended only when they
// continue the expected sequence number.
//
// Bounds and why: a ClientHello is typically 300–700 bytes; ECH /
// multi-ALPN / large key_share push it to ~1.5KB, so 2048 covers >99%.
// 512 flows × 2KB = 1MB worst case, which is fine on a low-end phone and
// equals ~17 new connections/second over the 30s TTL. 30s covers slow
// retransmits without holding memory for abandoned flows.
const (
	probeMaxBytes = 2048
	probeMaxFlows = 512
	probeTTL      = 30 * time.Second
)

type probeEntry struct {
	seq   uint32 // next expected sequence number
	data  []byte
	exp   time.Time
	first time.Time
}

type probeBuffer struct {
	mu sync.Mutex
	m  map[string]*probeEntry
}

func newProbeBuffer() *probeBuffer { return &probeBuffer{m: make(map[string]*probeEntry)} }

// appendFlow returns the bytes usable for parsing and whether the caller
// should give up on this flow. giveUp means: a gap (missing bytes that
// will never arrive), a full buffer, or an expired entry — in every case
// the caller passes the packet and marks the flow allowed. A gap is
// never "waited out": the client has already sent past it, so waiting
// only burns userspace round-trips.
func (p *probeBuffer) appendFlow(key string, seq uint32, payload []byte, reasm bool) (buf []byte, giveUp bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	e := p.m[key]
	if e == nil {
		if len(p.m) >= probeMaxFlows {
			p.evictLocked(now)
		}
		e = &probeEntry{seq: seq, exp: now.Add(probeTTL), first: now}
		p.m[key] = e
	} else if now.After(e.exp) {
		delete(p.m, key)
		return nil, true
	}
	if !reasm {
		// Legacy mode: first-packet / arrival-order only, capped.
		if room := probeMaxBytes - len(e.data); room > 0 {
			if len(payload) > room {
				payload = payload[:room]
			}
			e.data = append(e.data, payload...)
		}
		return e.copyLocked(), false
	}
	// Sequence-aware path. Offsets are compared as signed 32-bit
	// differences so a rollover in the middle of a hello still works.
	diff := int32(seq - e.seq)
	switch {
	case diff == 0: // contiguous
		e.appendLocked(payload)
	case diff > 0:
		// Gap: bytes [e.seq, seq) are missing and this segment
		// starts past them, so no part of it continues the
		// buffered stream. Appending payload[diff:] (as an early
		// draft did) would silently close the hole and corrupt the
		// stream — the exact false-block §4.1 warns about. Give
		// up: the sender has already moved past the gap.
		return nil, true
	case diff < 0 && int(-diff) >= len(payload):
		// Entirely old (pure retransmit): ignore, keep waiting.
		return e.copyLocked(), false
	default:
		// Overlaps the tail we already have: append only the new bytes.
		e.appendLocked(payload[-diff:])
	}
	return e.copyLocked(), false
}

func (e *probeEntry) appendLocked(payload []byte) {
	if room := probeMaxBytes - len(e.data); room <= 0 {
		return
	} else if len(payload) > room {
		payload = payload[:room]
	}
	e.data = append(e.data, payload...)
	e.seq += uint32(len(payload))
}

func (e *probeEntry) copyLocked() []byte {
	out := make([]byte, len(e.data))
	copy(out, e.data)
	return out
}

func (p *probeBuffer) evictLocked(now time.Time) {
	for k, v := range p.m {
		if now.After(v.exp) {
			delete(p.m, k)
		}
	}
	// Still full: drop the oldest entry (by first-seen time), so a
	// burst of new connections evicts stale flows instead of a random
	// one — and the next append for the evicted key starts fresh.
	var oldest string
	var oldestAt time.Time
	for k, v := range p.m {
		if oldest == "" || v.first.Before(oldestAt) {
			oldest, oldestAt = k, v.first
		}
	}
	if oldest != "" {
		delete(p.m, oldest)
	}
}

func (p *probeBuffer) drop(key string) {
	p.mu.Lock()
	delete(p.m, key)
	p.mu.Unlock()
}

// sweep is called from slowTick (15s) so an idle flow never survives to
// the TTL just because no new connection evicted it.
func (p *probeBuffer) sweep(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.m {
		if now.After(v.exp) {
			delete(p.m, k)
		}
	}
}

// ---------- daemon core ----------

type daemon struct {
	cfg    Config
	lists  *ListManager
	blog   *blockLog
	dohLog *dohRecorder
	// connLog (1.3.4 N4) is nil in tests; noteConn guards it.
	connLog *connLogger
	flows  *flowTable
	probes *probeBuffer
	mu     sync.RWMutex
	exempt map[int]bool
	// dohNetsMod is the mtime of doh_nets.txt last seen by fastTick.
	// The CIDR list is read at rule-build time (not by the list
	// hot-reload), so a changed mtime is the trigger to re-apply.
	dohNetsMod time.Time
	// bpPresent is the latest BoxProxy detection result; it gates both the
	// iptables exemptions and the in-daemon mark/uid skip logic. uid 0
	// (root) stays exempt either way.
	bpPresent atomic.Bool
	// bpAbsent counts consecutive "core absent" samples. A single sample
	// must never drop the exemptions: during boot (or a Box core restart)
	// /proc briefly has no matching process, and one unlucky sample used to
	// turn exemptions off — the real-device log showed exempt_uids going
	// [0 10381] -> [0] with boxproxy=absent and nothing else changed.
	// Only the maintenance goroutine touches this field.
	bpAbsent int
	// tcpDNSBlocked counts blocked TCP DNS queries (they cannot be
	// answered NXDOMAIN, so they are RST or dropped — see handleDNS).
	// The count is reported in a rate-limited log line, not a file:
	// TCP DNS is rare and the log is the audit trail.
	tcpDNSBlocked atomic.Uint64
	tcpDNSLogMu   sync.Mutex
	tcpDNSLogAt   time.Time
	// chainHealAt throttles the chain-missing self-heal log (slowTick
	// runs every 15s; a permanently unhookable family must not spam
	// daemon.log).
	chainHealAt time.Time
	// requestStop is wired by run() to the shutdown path: a maintenance
	// tick that sees ENABLED=0 in the config calls it so the daemon stops
	// itself, instead of depending solely on an external --stop signal
	// (v1.1.0: the panel's total switch could report success while a
	// slow/failed stop left the daemon — and the blocking — alive).
	requestStop func()
}

// noteTCPDNSBlocked records one blocked TCP DNS query and logs it at
// most once a minute (TCP queries are rare; the log line carries the
// running total so the panel's "最近拦截" entry is not the only trace
// that a TCP query was blocked rather than the network stalling).
func (d *daemon) noteTCPDNSBlocked(name string) {
	n := d.tcpDNSBlocked.Add(1)
	d.tcpDNSLogMu.Lock()
	defer d.tcpDNSLogMu.Unlock()
	if time.Since(d.tcpDNSLogAt) > time.Minute {
		d.tcpDNSLogAt = time.Now()
		logf("tcp dns blocked: %s (tcp_blocked_total=%d; tcp queries cannot be answered NXDOMAIN, rst or drop)", name, n)
	}
}

func (d *daemon) refreshExempt() []int {
	var set map[int]bool
	if d.bpPresent.Load() {
		set = exemptUIDSet(d.cfg)
	} else {
		set = map[int]bool{0: true}
	}
	d.mu.Lock()
	d.exempt = set
	d.mu.Unlock()
	return sortedUIDs(set)
}

func (d *daemon) isExempt(a nfqueue.Attribute) bool {
	if a.Mark != nil && d.bpPresent.Load() {
		for _, m := range d.cfg.ProxyMarks {
			if *a.Mark&m == m && m != 0 {
				return true
			}
		}
	}
	if a.UID != nil {
		if *a.UID == 0 {
			return true // root is never filtered, BoxProxy or not
		}
		if !d.bpPresent.Load() {
			return false
		}
		d.mu.RLock()
		ok := d.exempt[int(*a.UID)]
		d.mu.RUnlock()
		return ok
	}
	return false
}

// verdictFail counts SetVerdict failures (queue closed, stale packet
// id, netlink buffer full). It used to be swallowed by `_ =`, leaving
// packets stuck in the queue with no trace in the log. The count is
// persisted to verdict_fail in the data dir (a separate --status
// process cannot see this process's memory) and exposed by --status;
// the log line is rate-limited to one per second.
var (
	verdictFail   atomic.Uint64
	verdictLogMu  sync.Mutex
	verdictLogAt  time.Time
	verdictFailFile = "verdict_fail"
)

func noteVerdictFail(err error, id uint32, accept bool) {
	n := verdictFail.Add(1)
	verdictLogMu.Lock()
	defer verdictLogMu.Unlock()
	if time.Since(verdictLogAt) > time.Second {
		verdictLogAt = time.Now()
		logf("set verdict failed (id=%d accept=%v count=%d): %v", id, accept, n, err)
		_ = os.WriteFile(filepath.Join(dataDir(), verdictFailFile), []byte(fmt.Sprintf("verdict_fail=%d\n", n)), 0644)
	}
}

func readVerdictFail() uint64 {
	b, err := os.ReadFile(filepath.Join(dataDir(), verdictFailFile))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "verdict_fail=") {
			if n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "verdict_fail=")), 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}

func verdict(nf *nfqueue.Nfqueue, a nfqueue.Attribute, accept bool) {
	if a.PacketID == nil {
		return
	}
	v := nfqueue.NfAccept
	if !accept {
		v = nfqueue.NfDrop
	}
	if err := nf.SetVerdict(*a.PacketID, v); err != nil {
		noteVerdictFail(err, *a.PacketID, accept)
	}
}

// verdictDecided is verdict() plus the connmark fast path: the decision
// is stamped onto the connection, so the kernel resolves the rest of
// the flow without userspace (see ConnMarkAllow/ConnMarkBlock). Used
// only by the SNI handler — deliberately never for DNS: UDP "flows"
// are 5-tuple buckets that later, unrelated queries can share, and
// stamping them would let those queries skip the DNS filter entirely.
// If the kernel refuses the connmark verdict, fall back to a plain
// verdict (the flow table then keeps deciding, as before v1.0.9).
func verdictDecided(nf *nfqueue.Nfqueue, a nfqueue.Attribute, accept bool) {
	if a.PacketID == nil {
		return
	}
	v := nfqueue.NfAccept
	mark := int(ConnMarkAllow)
	if !accept {
		v = nfqueue.NfDrop
		mark = int(ConnMarkBlock)
	}
	if err := nf.SetVerdictWithConnMark(*a.PacketID, v, mark); err != nil {
		noteVerdictFail(err, *a.PacketID, accept)
		if err := nf.SetVerdict(*a.PacketID, v); err != nil {
			noteVerdictFail(err, *a.PacketID, accept)
		}
	}
}

func (d *daemon) handleDNS(nf *nfqueue.Nfqueue) nfqueue.HookFunc {
	return func(a nfqueue.Attribute) int {
		if d.isExempt(a) || a.Payload == nil {
			verdict(nf, a, true)
			return 0
		}
		pi, ok := parsePacket(*a.Payload)
		if !ok || pi.dstPort != 53 || len(pi.payload) == 0 {
			verdict(nf, a, true)
			return 0
		}
		msg := pi.payload
		if pi.tcp {
			msg = stripTCPFrame(msg)
		}
		names, ok := parseDNSQueryNames(msg)
		if ok {
			for _, name := range names {
				if d.cfg.DOHWatch && d.lists.MatchDoH(name) {
					d.dohLog.record(name, packetUID(a))
				}
				if d.lists.Blocked(name) || (d.cfg.DOHFilter && d.lists.BlockedDoH(name)) {
					d.blog.record(name, packetUID(a))
					if pi.tcp {
						// TCP DNS cannot be answered NXDOMAIN (that
						// needs seq/ack tracking); answer RST so the
						// resolver fails immediately instead of
						// waiting out a ~5s timeout, and fall back
						// to the old Drop when no RST can be built.
						d.noteTCPDNSBlocked(name)
						if a.PacketID != nil {
							if rst, ok := buildTCPReset(*a.Payload, pi); ok {
								if err := nf.SetVerdictModPacket(*a.PacketID, nfqueue.NfAccept, rst); err == nil {
									d.noteConn(a, pi, name, "RST", QueueDNS)
									return 0
								}
							}
						}
						d.noteConn(a, pi, name, "DROP", QueueDNS)
						verdict(nf, a, false)
						return 0
					}
					// Fast fail (v1.2.0): answer NXDOMAIN instead of
					// dropping, so the app fails instantly rather
					// than waiting out a ~5s resolver timeout.
					// If the response cannot be built, or the
					// kernel refuses the modified verdict, fall
					// back to the old Drop behaviour.
					if a.PacketID != nil {
						if resp, ok := buildNXDOMAINResponse(*a.Payload, pi); ok {
							if err := nf.SetVerdictModPacket(*a.PacketID, nfqueue.NfAccept, resp); err == nil {
								d.noteConn(a, pi, name, "NXDOMAIN", QueueDNS)
								return 0
							}
						}
					}
					d.noteConn(a, pi, name, "DROP", QueueDNS)
					verdict(nf, a, false)
					return 0
				}
			}
		}
		if ok {
			d.noteConn(a, pi, names[0], "ACCEPT", QueueDNS)
		}
		verdict(nf, a, true)
		return 0
	}
}

// sniBlocked decides one SNI/Host flow. The two lists are independent:
// the ad blocklist belongs to SNI_FILTER, while the DoH/DoT endpoint table
// belongs to DOH_FILTER (non-DoT ports) or DOT_FILTER (853 only). Every
// switch combination therefore has one defined answer:
//
//	SNI=0 DOH=0 DOT=0 -> 443 not queued, helper unreachable
//	SNI=1            -> Blocked() applies
//	DOH=1            -> BlockedDoH() applies on non-DoT ports
//	DOT=1            -> BlockedDoH() applies on 853 only
//
// BlockedDoH() already gives the user/safety whitelist priority.
func (d *daemon) sniBlocked(name string, dstPort uint16) bool {
	isDot := dstPort == dotPort
	blocked := false
	if d.cfg.SNIFilter {
		blocked = d.lists.Blocked(name)
	}
	if (isDot && d.cfg.DOTFilter) || (!isDot && d.cfg.DOHFilter) {
		if d.lists.BlockedDoH(name) {
			blocked = true
		}
	}
	return blocked
}

func (d *daemon) handleSNI(nf *nfqueue.Nfqueue) nfqueue.HookFunc {
	return func(a nfqueue.Attribute) int {
		if d.isExempt(a) || a.Payload == nil {
			verdict(nf, a, true)
			return 0
		}
		pi, ok := parsePacket(*a.Payload)
		if !ok || !pi.tcp || len(pi.payload) == 0 {
			verdict(nf, a, true)
			return 0
		}
		key := flowKey(pi)
		if blocked, found := d.flows.get(key); found {
			if blocked {
				d.noteConn(a, pi, "-", "DROP", QueueSNI)
			} else {
				d.noteConn(a, pi, "-", "ACCEPT", QueueSNI)
			}
			verdictDecided(nf, a, !blocked)
			return 0
		}
		var name string
		var got bool
		isDot := pi.dstPort == dotPort
		switch {
		case pi.dstPort == 80:
			name, got = parseHTTPHost(pi.payload)
		case isSNIPort(pi.dstPort) || (d.cfg.DOTFilter && isDot):
			// A ClientHello (or a DoT handshake) can be split across
			// packets: buffer per flow and decide once the SNI parses.
			buf, giveUp := d.probes.appendFlow(key, pi.seq, pi.payload, d.cfg.SNIReasm)
			if giveUp {
				// A gap or an over-long hello: never block on
				// uncertainty, and stop burning userspace round-trips.
				d.probes.drop(key)
				d.flows.put(key, false)
				d.noteConn(a, pi, "-", "ACCEPT", QueueSNI)
				verdictDecided(nf, a, true)
				return 0
			}
			name, got = parseTLSServerName(buf)
			if !got && len(buf) < probeMaxBytes {
				verdict(nf, a, true) // not enough bytes yet; wait for the next segment
				return 0
			}
		default:
			verdict(nf, a, true)
			return 0
		}
		if !got {
			// 2KB buffered and still no SNI (ECH / non-TLS / malformed):
			// never block on uncertainty.
			d.probes.drop(key)
			d.flows.put(key, false)
			d.noteConn(a, pi, "-", "ACCEPT", QueueSNI)
			verdictDecided(nf, a, true)
			return 0
		}
		d.probes.drop(key)
		if d.cfg.DOHWatch && d.lists.MatchDoH(name) {
			d.dohLog.record(name, packetUID(a))
		}
		blocked := d.sniBlocked(name, pi.dstPort)
		if blocked {
			d.flows.put(key, true)
			d.blog.record(name, packetUID(a))
			// DoT: plain DROP. A spoofed server->client RST injected on
			// the OUTPUT verdict keeps the original route (skb_dst), so
			// it travels toward the resolver's network instead of
			// reaching the local socket and does not shorten the
			// failure; it also costs one fake packet per handshake.
			d.noteConn(a, pi, name, "DROP", QueueSNI)
			verdictDecided(nf, a, false)
			return 0
		}
		d.flows.put(key, false)
		d.noteConn(a, pi, name, "ACCEPT", QueueSNI)
		verdictDecided(nf, a, true)
		return 0
	}
}

// handleQUIC 处理 QUIC_MODE=2 时送进 QueueQUIC 的 UDP/443 包。
// 判定依据是 Initial 包 CRYPTO 帧里 ClientHello 的 server_name。
//
// fail-open 是硬要求：QUIC 没有可靠的「重连到 TCP」信号，一旦这里
// 把包丢掉而没有 verdict，UDP/443 会整体不可用（部分 App 直接断网
// 而不是退回 TCP）。所以下列情况一律放行：
//   - 解析失败（不是 Initial / 不是 v1 / 解密失败 / 没有 SNI）
//   - 载荷为空、被豁免、flow 缓存里没有结论
// 只有明确匹配到黑名单才 DROP。
func (d *daemon) handleQUIC(nf *nfqueue.Nfqueue) nfqueue.HookFunc {
	return func(a nfqueue.Attribute) int {
		if d.isExempt(a) || a.Payload == nil {
			verdict(nf, a, true)
			return 0
		}
		pi, ok := parsePacket(*a.Payload)
		if !ok || pi.tcp || len(pi.payload) == 0 {
			verdict(nf, a, true)
			return 0
		}
		key := flowKey(pi)
		if blocked, found := d.flows.get(key); found {
			if blocked {
				d.noteConn(a, pi, "-", "DROP", QueueQUIC)
			} else {
				d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
			}
			verdictDecided(nf, a, !blocked)
			return 0
		}
		sni, err := ParseInitialSNI(pi.payload)
		if err != nil {
			// 解析不了就不判：缓存 ACCEPT，后续包直接走 connmark 快路。
			d.flows.put(key, false)
			d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
			verdictDecided(nf, a, true)
			return 0
		}
		blocked := d.sniBlocked(sni, pi.dstPort)
		if blocked {
			d.flows.put(key, true)
			d.blog.record(sni, packetUID(a))
			d.noteConn(a, pi, sni, "DROP", QueueQUIC)
			verdictDecided(nf, a, false)
			return 0
		}
		d.flows.put(key, false)
		d.noteConn(a, pi, sni, "ACCEPT", QueueQUIC)
		verdictDecided(nf, a, true)
		return 0
	}
}

// packetUID returns the packet owner's uid, or 0 when the queue did
// not report one (NFQUEUE usually does with NfQaCfgFlagUIDGid, but a
// nil dereference in a hot hook would kill the daemon).
func packetUID(a nfqueue.Attribute) uint32 {
	if a.UID == nil {
		return 0
	}
	return *a.UID
}

// noteConn records one connection decision for the N4 connection log
// (CONN_LOG=1 only; default off). The ring keeps the newest 200, so a
// busy phone never grows the file; the log is local-only and never
// uploaded. Nil-guard: test daemons are built without a connLogger.
func (d *daemon) noteConn(a nfqueue.Attribute, pi pktInfo, name, verdict string, queue uint16) {
	if d.connLog == nil {
		return
	}
	sni := name
	if sni == "" {
		sni = "-"
	}
	d.connLog.log(packetUID(a), pi.dst.String(), pi.dstPort, sni, verdict, int(queue))
}

// flowKey builds the flow-table key without fmt.Sprintf (this runs on
// every queued packet): "src:port>dst:port/family".
func flowKey(pi pktInfo) string {
	var b strings.Builder
	b.Grow(96)
	b.WriteString(pi.src.String())
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(int(pi.srcPort)))
	b.WriteByte('>')
	b.WriteString(pi.dst.String())
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(int(pi.dstPort)))
	b.WriteByte('/')
	b.WriteString(strconv.Itoa(pi.family))
	return b.String()
}

func openQueue(num uint16, handler func(*nfqueue.Nfqueue) nfqueue.HookFunc, ctx context.Context) (*nfqueue.Nfqueue, error) {
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      num,
		MaxQueueLen:  4096,
		MaxPacketLen: 0xFFFF,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen | nfqueue.NfQaCfgFlagUIDGid,
	})
	if err != nil {
		return nil, err
	}
	// The error handler is NOT a plain logger: go-nfqueue's receive
	// loop only stops when the ErrorFunc returns non-zero, so an
	// unconditional "log + return 0" spun 6443 identical EBADF lines
	// into daemon.log in one second when the fd died during a restart
	// (v1.1.1 and earlier). queueErrHandler classifies, rate-limits
	// and stops the loop on fatal errors — see queueerr.go. The hook
	// wrapper reports every delivered packet as a recovery, which
	// settles any pending repeat-suppression streak.
	qeh := newQueueErrHandler(num, ctx)
	hook := handler(nf)
	wrapped := func(a nfqueue.Attribute) int {
		qeh.recovered()
		return hook(a)
	}
	go func() {
		if err := nf.RegisterWithErrorFunc(ctx, wrapped, qeh.handle); err != nil {
			logf("queue %d register stopped: %v", num, err)
		}
	}()
	return nf, nil
}

// syncSwitches folds a freshly loaded config into the daemon's live
// switch state: LOGGING takes effect immediately, and the
// DNS/SNI/QUIC filter fields in d.cfg are updated. It reports whether
// the filter triple changed — the caller must then re-apply the
// iptables rules so the new switch positions take effect. Called only
// from the maintenance goroutine (and never concurrently with itself).
// DOH_WATCH / SNI_REASM are read live by the handlers, so they update
// d.cfg without counting as a filter change (no rule re-apply needed).
func (d *daemon) syncSwitches(nc Config) (filtersChanged bool) {
	if nc.Logging != loggingOn.Load() {
		loggingOn.Store(nc.Logging)
		if nc.Logging {
			logf("logging enabled")
		}
	}
	if nc.DOHWatch != d.cfg.DOHWatch || nc.SNIReasm != d.cfg.SNIReasm {
		d.cfg.DOHWatch = nc.DOHWatch
		d.cfg.SNIReasm = nc.SNIReasm
	}
	// Live-only switches (no rule re-apply): observe + connection log.
	if nc.BlockObserve != d.cfg.BlockObserve || nc.BlockObserveKeep != d.cfg.BlockObserveKeep || nc.BlockObserveUID != d.cfg.BlockObserveUID {
		d.cfg.BlockObserve = nc.BlockObserve
		d.cfg.BlockObserveKeep = nc.BlockObserveKeep
		d.cfg.BlockObserveUID = nc.BlockObserveUID
		d.blog.setObserve(d.cfg.BlockObserve, d.cfg.BlockObserveKeep, d.cfg.BlockObserveUID)
	}
	if nc.ConnLog != d.cfg.ConnLog || nc.ConnLogKeep != d.cfg.ConnLogKeep || nc.ConnLogMax != d.cfg.ConnLogMax {
		d.cfg.ConnLog = nc.ConnLog
		d.cfg.ConnLogKeep = nc.ConnLogKeep
		d.cfg.ConnLogMax = nc.ConnLogMax
		if d.connLog != nil {
			d.connLog.setConnLog(d.cfg.ConnLog, d.cfg.ConnLogKeep, d.cfg.ConnLogMax)
		}
	}
	if nc.DNSFilter != d.cfg.DNSFilter || nc.SNIFilter != d.cfg.SNIFilter || nc.QUICFilter != d.cfg.QUICFilter ||
		nc.DOTFilter != d.cfg.DOTFilter || nc.DOHFilter != d.cfg.DOHFilter ||
		nc.QUICMode != d.cfg.QUICMode || !equalStringSlices(nc.QUICExemptPkgs, d.cfg.QUICExemptPkgs) {
		d.cfg.DNSFilter = nc.DNSFilter
		d.cfg.SNIFilter = nc.SNIFilter
		d.cfg.QUICFilter = nc.QUICFilter
		d.cfg.DOTFilter = nc.DOTFilter
		d.cfg.DOHFilter = nc.DOHFilter
		d.cfg.QUICMode = nc.QUICMode
		d.cfg.QUICExemptPkgs = nc.QUICExemptPkgs
		return true
	}
	return false
}

// equalStringSlices reports whether two package lists are identical
// (order-insensitive enough for config values: both come from
// parseStringList, which preserves file order).
func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// enabledExitWanted is the pure decision behind the daemon's ENABLED
// self-stop: a daemon that was started enabled must shut down when the
// config now says disabled. A daemon never runs with startEnabled=false
// (run() refuses to start), so the first operand is a guard, not a
// second input source — it keeps the predicate honest in tests.
func enabledExitWanted(startEnabled, nowEnabled bool) bool {
	return startEnabled && !nowEnabled
}

// noteEnabled folds the ENABLED switch into a running daemon: when the
// freshly loaded config turns the module off, it asks run() to shut
// down through the normal exit path (flush stats, clear rules, remove
// pid file). It reports whether shutdown was requested, so the caller
// skips the rest of the tick. Before v1.1.0 the ONLY stop path was
// adblock.sh's --stop signal: if that timed out or failed, the config
// said 0 while the daemon kept filtering — "总开关关不掉拦截".
func (d *daemon) noteEnabled(nc Config) (exit bool) {
	if !enabledExitWanted(d.cfg.Enabled, nc.Enabled) {
		return false
	}
	logf("ENABLED=0 in config: daemon stopping itself")
	if d.requestStop != nil {
		d.requestStop()
	}
	return true
}

// currentExemptUIDs snapshots the exemption set last computed by
// refreshExempt, for rule re-application on the fast path (which must
// not re-read packages.list just to flip a filter switch).
func (d *daemon) currentExemptUIDs() []int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return sortedUIDs(d.exempt)
}

// fastTick is the ~2s maintenance beat: config-driven switches only.
// A filter change re-applies the rules with the current exemptions —
// applyRules rebuilds the whole chain from the new config, so turning
// QUIC off really removes the UDP 443 DROP rule (no stale leftovers),
// and turning a filter on starts routing its traffic to the (already
// open) queue.
func (d *daemon) fastTick(dir string) {
	nc := loadConfig(filepath.Join(dir, "config"))
	if d.noteEnabled(nc) {
		return
	}
	if d.syncSwitches(nc) {
		applyRules(d.cfg, d.currentExemptUIDs(), d.bpPresent.Load())
		logf("filter switches changed: dns=%v sni=%v quic=%v dot=%v doh=%v quic_mode=%d (rules re-applied)", d.cfg.DNSFilter, d.cfg.SNIFilter, d.cfg.QUICFilter, d.cfg.DOTFilter, d.cfg.DOHFilter, d.cfg.QUICMode)
	}
	// doh_nets.txt is read at rule-build time, not by the list
	// hot-reload: a changed mtime means the CIDR set changed, so
	// re-apply even when no switch flipped (manual edits and doh-check
	// saves both land here within ~2s). A script-side "set DOH_FILTER
	// to the same value" would NOT trigger this — syncSwitches only
	// compares values — so the mtime is the trigger, not the set.
	if m := dohNetsModTime(dir); !m.Equal(d.dohNetsMod) {
		d.dohNetsMod = m
		if d.cfg.DOHFilter {
			applyRules(d.cfg, d.currentExemptUIDs(), d.bpPresent.Load())
			logf("doh_nets.txt changed, rules re-applied")
		}
	}
}

// dohNetsModTime returns the mtime of doh_nets.txt (zero if absent).
func dohNetsModTime(dir string) time.Time {
	if st, err := os.Stat(filepath.Join(dir, "doh_nets.txt")); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}

// slowTick is the ~15s maintenance beat: the same switch sync as the
// fast tick, plus list hot-reload, BoxProxy presence following and
// stats flushing. Rule re-application is
// merged: at most one applyRules per tick, however many inputs changed.
func (d *daemon) slowTick(dir string) {
	nc := loadConfig(filepath.Join(dir, "config"))
	if d.noteEnabled(nc) {
		return
	}
	filtersChanged := d.syncSwitches(nc)
	if d.lists.ReloadIfChanged() {
		bc, wc, _, _, sc := d.lists.Counts()
		wb, ww := d.lists.WildCounts()
		logf("lists reloaded: rules=%d whitelist=%d safety=%d wild_block=%d wild_allow=%d", bc, wc, sc, wb, ww)
		d.lists.writeCounts(dir)
	}
	// follow BoxProxy start/stop while running
	presenceChanged := false
	// 1.4.0 滞回：出现立即生效，消失要连续 3 次（约 6s）才认。
	// 单次抖动不再把豁免打掉——这正是真机上 [0 10381] -> [0] 的成因。
	now, why := detectBoxProxyDetail()
	if now {
		d.bpAbsent = 0
		if !d.bpPresent.Load() {
			d.bpPresent.Store(true)
			writeBoxProxyState(dir, true)
			logf("boxproxy detection changed: present (exemptions on, reason=%s)", why)
			presenceChanged = true
		}
	} else if d.bpPresent.Load() {
		d.bpAbsent++
		if d.bpAbsent >= bpAbsentSamples {
			d.bpAbsent = 0
			d.bpPresent.Store(false)
			writeBoxProxyState(dir, false)
			logf("boxproxy detection changed: absent (exemptions off, reason=%s, confirmed over %d samples)", why, bpAbsentSamples)
			presenceChanged = true
		}
	}
	before := len(d.exempt)
	uids := d.refreshExempt()
	if filtersChanged || presenceChanged || len(uids) != before {
		applyRules(d.cfg, uids, d.bpPresent.Load())
		if filtersChanged {
			logf("filter switches changed: dns=%v sni=%v quic=%v dot=%v doh=%v quic_mode=%d (rules re-applied)", d.cfg.DNSFilter, d.cfg.SNIFilter, d.cfg.QUICFilter, d.cfg.DOTFilter, d.cfg.DOHFilter, d.cfg.QUICMode)
		} else if !presenceChanged {
			logf("proxy uid exemptions refreshed: %v", uids)
		}
	}
	d.flows.cleanupExpired()
	d.probes.sweep(time.Now())
	// Chain self-heal (§12): a daemon started by post-fs-data.sh may
	// have run before netfilter was ready, leaving it "running but
	// filtering nothing". If the OUTPUT jump is gone on any present
	// iptables binary, re-apply the rules. The log line is throttled
	// to one per 10 minutes so a permanently unhookable family does
	// not spam daemon.log.
	if !chainHooked() {
		applyRules(d.cfg, d.currentExemptUIDs(), d.bpPresent.Load())
		if time.Since(d.chainHealAt) > 10*time.Minute {
			d.chainHealAt = time.Now()
			logf("chain missing (early boot?), re-applying rules")
		}
	}
	bc, wc, _, _, _ := d.lists.Counts()
	d.blog.flush(bc, wc)
	d.blog.flushObserveIfDue()
	d.connLog.persist(dir)
}

// chainHooked reports whether the OUTPUT jump to our chain exists on
// every iptables binary present. Any missing family means "not
// hooked" so the slow tick re-applies the rules for that family too.
func chainHooked() bool {
	bins := iptablesBins()
	if len(bins) == 0 {
		return false
	}
	cfg := loadConfig(filepath.Join(dataDir(), "config"))
	for _, bin := range bins {
		if runCmd(bin, hookCheckCommand()) != nil {
			return false
		}
		if needReject(cfg) && runCmd(bin, rejectHookCheckCommand()) != nil {
			return false
		}
	}
	return true
}

func run() int {
	dir := dataDir()
	cfg := loadConfig(filepath.Join(dir, "config"))
	loggingOn.Store(cfg.Logging)
	if !cfg.Enabled {
		logf("ENABLED=0, not starting")
		return 0
	}
	_ = os.MkdirAll(dir, 0755)
	warnBadDoHNets() // startup warning even when DOH_FILTER=0
	// Version gate: a cover-install leaves the old process alive, and a
	// partial install (new binary + old module.prop, or the reverse) must
	// never mix handler versions. Refuse before writing the pid file so a
	// refused start cannot destroy the old pidfile. Debug override:
	// NORA_ADBLOCK_ALLOW_VERSION_MISMATCH=1.
	if mv := moduleVersion(); os.Getenv("NORA_ADBLOCK_ALLOW_VERSION_MISMATCH") != "1" && mv != "" && mv != daemonVersion {
		logf("version mismatch: daemon=%s module=%s — refusing to start (old binary or partial install)", daemonVersion, mv)
		return 3
	}
	// Stale counts from a previous run must not survive a restart:
	// the lists are reloaded below and writeCounts rebuilds the file.
	// Same for the verdict-fail count — it belongs to the previous
	// process's queue, not this one.
	_ = os.Remove(filepath.Join(dir, "counts.env"))
	_ = os.Remove(filepath.Join(dir, verdictFailFile))
	pidPath := filepath.Join(dir, "daemon.pid")
	// Three fields: pid + starttime (clock ticks since boot) + daemon
	// version. A stale pid file after a crash/reboot can name an
	// unrelated process that reused the PID; the starttime tells it
	// apart, and the version tells the shell whether the pid is the
	// current binary or a stale one.
	pidBody := pidFileBody(os.Getpid(), procStart(os.Getpid()), daemonVersion)
	_ = os.WriteFile(pidPath, []byte(pidBody), 0644)
	// Only remove the pid file if it still names THIS process: a slow-exiting
	// old daemon must not delete the pid file a freshly started daemon just
	// wrote (that made --status report "stopped" for a live daemon).
	defer func() {
		if b, err := os.ReadFile(pidPath); err == nil {
			f := strings.Fields(string(b))
			if len(f) >= 1 {
				var p int
				if _, err := fmt.Sscanf(f[0], "%d", &p); err == nil && p == os.Getpid() {
					os.Remove(pidPath)
				}
			}
		}
	}()

	// quit is closed (once) by a maintenance tick that sees ENABLED=0 in
	// the config — the daemon's self-stop path, parallel to signals.
	initTimezone()

	quit := make(chan struct{})
	var quitOnce sync.Once
	d := &daemon{
		lists:   NewListManager(dir),
		blog:    newBlockLog(dir),
		dohLog:  newDoHRecorder(dir),
		connLog: newConnLogger(cfg.ConnLog, cfg.ConnLogKeep, cfg.ConnLogMax),
		flows:   newFlowTable(),
		probes:  newProbeBuffer(),
		cfg:     cfg,
		dohNetsMod: dohNetsModTime(dir),
		requestStop: func() {
			quitOnce.Do(func() { close(quit) })
		},
	}
	d.lists.ReloadIfChanged()
	d.lists.writeCounts(dir)
	d.blog.setObserve(cfg.BlockObserve, cfg.BlockObserveKeep, cfg.BlockObserveUID)
	// BoxProxy exemptions are on-demand: re-check whether the core is
	// running on every daemon start (install-time result lives in
	// boxproxy.state). Starting or stopping BoxProxy later is picked up
	// without reflashing the module.
	// 1.4.0：开机时 BoxProxy 的核心进程往往比本守护晚几秒起来，
	// 单次采样会把「还没起」误判成「没在跑」，豁免就这么丢了。
	// 这里给最多 2.5s 的宽限（5 × 500ms），并记下判定原因。
	present, why := detectBoxProxyDetail()
	for i := 0; i < 5 && !present; i++ {
		time.Sleep(500 * time.Millisecond)
		present, why = detectBoxProxyDetail()
	}
	d.bpPresent.Store(present)
	if prev, ok := readBoxProxyState(dir); ok && prev != present {
		logf("boxproxy detection changed: %s -> %s (exemptions %s, reason=%s)", boxProxyWord(prev), boxProxyWord(present), exemptionsWord(present), why)
	} else if !present {
		logf("boxproxy not detected at startup (reason=%s) — uid 10381 exemptions are OFF until the core shows up", why)
	}
	writeBoxProxyState(dir, present)
	if bins := iptablesBins(); len(bins) < 2 {
		logf("warning: only %v iptables binary found — the missing address family is NOT filtered", bins)
	}
	uids := d.refreshExempt()
	applyRules(cfg, uids, present)
	defer clearRules()
	bc, wc, _, _, sc := d.lists.Counts()
	wb, ww := d.lists.WildCounts()
	logf("started: version=%s rules=%d whitelist=%d safety=%d wild_block=%d wild_allow=%d doh=%d exempt_uids=%v marks=%v dns=%v sni=%v quic=%v dot=%v doh_filter=%v doh_watch=%v sni_reasm=%v quic_mode=%d logging=%v cloud_rules=%v cloud_auto=%v cloud_interval_h=%d boxproxy=%s exemptions=%s", daemonVersion, bc, wc, sc, wb, ww, d.lists.DohCounts(), uids, cfg.ProxyMarks, cfg.DNSFilter, cfg.SNIFilter, cfg.QUICFilter, cfg.DOTFilter, cfg.DOHFilter, cfg.DOHWatch, cfg.SNIReasm, cfg.QUICMode, cfg.Logging, cfg.CloudRules, cfg.CloudAuto, cfg.CloudIntervalHours, boxProxyWord(present), exemptionsWord(present))

	ctx, cancel := context.WithCancel(context.Background())
	// Both queues are opened unconditionally: whether packets reach them
	// is decided solely by the iptables rules, which the maintenance loop
	// re-applies in place when the filter switches change. That is what
	// makes DNS/SNI/QUIC hot-swappable without a daemon restart (v1.0.7
	// restarted the daemon on every switch flip — seconds of panel lag,
	// and a slow old-daemon exit was misreported as a save failure).
	var queues []*nfqueue.Nfqueue
	for _, q := range []struct {
		num     uint16
		name    string
		handler func(*nfqueue.Nfqueue) nfqueue.HookFunc
	}{
		{QueueDNS, "DNS", d.handleDNS},
		{QueueSNI, "SNI", d.handleSNI},
		// QUIC 队列无条件打开：没有 NFQUEUE 规则指向它时收不到包，
		// 开销是一个空 fd；换来的是切到 QUIC_MODE=2 不用重启守护。
		{QueueQUIC, "QUIC", d.handleQUIC},
	} {
		nf, err := openQueue(q.num, q.handler, ctx)
		if err != nil {
			logf("open %s queue failed: %v", q.name, err)
			cancel()
			for _, q := range queues {
				q.Close()
			}
			return 1
		}
		queues = append(queues, nf)
	}
	// NOTE: no defer cancel() / defer queues.Close() here — the shutdown
	// sequence after the wait below runs them explicitly, in order.

	// maintenance: a fast tick (~2s) picks up config switch changes
	// (LOGGING state, and the DNS/SNI/QUIC filter triple — a
	// filter change re-applies the iptables rules in place, no restart);
	// a slow tick (~15s) does the heavier periodic work (list hot-reload,
	// BoxProxy re-detection, stats flush). Both run in one goroutine, so
	// the two paths never race each other.
	go func() {
		fast := time.NewTicker(2 * time.Second)
		slow := time.NewTicker(15 * time.Second)
		defer fast.Stop()
		defer slow.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-fast.C:
				d.fastTick(dir)
			case <-slow.C:
				d.slowTick(dir)
			}
		}
	}()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-sig:
		logf("stopping (signal)")
	case <-quit:
		logf("stopping (ENABLED=0 in config)")
	}
	// Shutdown order matters (v1.1.0): cancel the maintenance context
	// FIRST — that stops the tick goroutine and the queues' registration
	// loops — and only then close the queues. As defers this came out
	// backwards: the queue-close defer was registered after
	// defer cancel(), so LIFO closed the queues first, and a Close
	// blocked on a live registration loop could stall the whole exit —
	// one of the ways the total switch failed to stop the daemon.
	cancel()
	for _, q := range queues {
		q.Close()
	}
	bc, wc, _, _, _ = d.lists.Counts()
	d.blog.flush(bc, wc)
	return 0
}

// procStart reads /proc/<pid>/stat's starttime (clock ticks since
// boot). Written into the pid file next to the pid, it tells a live
// daemon apart from an unrelated process that reused the PID after a
// crash or reboot. The comm field may contain spaces and parens, so
// the fields are counted from the LAST ")".
func procStart(pid int) string {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return ""
	}
	i := strings.LastIndex(string(b), ")")
	if i < 0 {
		return ""
	}
	f := strings.Fields(string(b)[i+1:])
	if len(f) < 20 {
		return ""
	}
	return f[19]
}

// readPid returns the pid from the pid file (first field; the file
// carries "pid starttime" since 1.3.0, plain "pid" before). 0 means
// "no usable pid file".
func readPid() int {
	b, err := os.ReadFile(filepath.Join(dataDir(), "daemon.pid"))
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	pid, err := strconv.Atoi(f[0])
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

// ownedDaemon reports whether pid is really our daemon: its cmdline
// must contain nora-adblockd, and when the pid file carries a
// starttime it must match /proc/<pid>/stat (a reused PID fails the
// second check even if the new process happened to run our binary
// path — it cannot share our starttime).
func ownedDaemon(pid int) bool {
	if pid <= 0 {
		return false
	}
	cmd, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	if !strings.Contains(string(cmd), "nora-adblockd") {
		return false
	}
	if b, err := os.ReadFile(filepath.Join(dataDir(), "daemon.pid")); err == nil {
		if f := strings.Fields(string(b)); len(f) >= 2 {
			if procStart(pid) != f[1] {
				return false
			}
		}
	}
	return true
}

func stop() int {
	pid := readPid()
	if ownedDaemon(pid) {
		// Signal first, wait for the daemon to exit cleanly (it
		// flushes stats and clears the rules itself on SIGTERM);
		// only then clear the rules as a fallback. The old order
		// (clear first, signal after) left a window where the
		// daemon was still running with no chain — and its log
		// looked like a fresh start during troubleshooting.
		_ = syscall.Kill(pid, syscall.SIGTERM)
		for i := 0; i < 50; i++ { // up to 5s
			if syscall.Kill(pid, 0) != nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	} else if pid > 0 {
		// Stale pid file pointing at someone else's process: remove
		// the file, never signal the process.
		_ = os.Remove(filepath.Join(dataDir(), "daemon.pid"))
	}
	clearRules() // fallback: daemon dead or still not out, the chain must be clean
	fmt.Println("nora-adblockd: rules cleared, daemon signalled")
	return 0
}

func status() int {
	pid := readPid()
	if pid > 0 && ownedDaemon(pid) {
		fmt.Printf("running pid=%d\n", pid)
	} else {
		fmt.Println("stopped")
	}
	// service.sh greps '^running' above; this extra line is consumed
	// by adblock.sh status (panel warning when verdict_fail > 0).
	fmt.Printf("verdict_fail=%d\n", readVerdictFail())
	return 0
}

func main() {
	mode := "--start"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	switch mode {
	case "--version":
		fmt.Println(daemonVersion)
		os.Exit(0)
	case "--stop":
		os.Exit(stop())
	case "--status":
		os.Exit(status())
	case "parse-rules":
		// Batch rule parser for adblock.sh update-rules (v1.0.15). A pure
		// batch command: never touches the daemon state, pidfile or logs.
		os.Exit(parseRulesCmd(os.Args[2:]))
	default:
		os.Exit(run())
	}
}
