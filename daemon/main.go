package main

import (
	"context"
	"encoding/binary" // r49 TCP DNS reassembly
	"errors"          // fix54r3
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	nfqueue "github.com/florianl/go-nfqueue"
)

// bpAbsentSamples is how many consecutive "core absent" samples are
// required before the exemptions are dropped. 1.4.0 真机上 BoxProxy 的
// 核心每 20~40 秒会短暂消失一次（应用自身在重启核心），3 次采样约
// 45 秒仍会被抖动打中，每次都要拆链重装一遍规则。5 次（约 75 秒）
// 让「短暂重启」不再触发，真的停了才降级。
const bpAbsentSamples = 5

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
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid()) // fix54r3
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
const daemonVersion = "1.6.0"

const defaultDataDir = "/data/adb/modules/nora_adblock/data"

func dataDir() string {
	if d := os.Getenv("NORA_ADBLOCK_DIR"); d != "" {
		return d
	}
	if d := os.Getenv("NORA_DATA_DIR"); d != "" {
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

// fix54r9: early-boot clock may not be set yet (real device logged
// 1970-05-29 at service start, corrected seconds later). Never write
// a pre-2024 wall time into daemon.log; mark it clock-not-ready with
// process uptime so ordering stays readable.
var procStartTime = time.Now()

func formatLogTimestamp(t time.Time) string {
	if t.Year() < 2024 {
		return fmt.Sprintf("clock-not-ready(+%ds)", int(time.Since(procStartTime).Seconds()))
	}
	return t.Format("2006-01-02 15:04:05")
}

// fix54r37: identical-message log suppression. A stuck subsystem
// repeating one line (queue errors, rule failures) used to rotate
// daemon.log and evict everything useful. First occurrence logs,
// repeats within logSuppressWindow are counted and summarised on the
// next distinct line or window expiry. Map is hard-capped.
const logSuppressWindow = 60 * time.Second
const logSuppressMaxKeys = 256

type logSuppressEntry struct {
	at         time.Time
	suppressed int
}

var logSuppress = struct {
	mu sync.Mutex
	m  map[string]*logSuppressEntry
}{m: make(map[string]*logSuppressEntry)}

// logShouldEmit reports whether msg may log now, plus a summary line
// for a previously suppressed streak that just ended ("" if none).
func logShouldEmit(msg string, now time.Time) (bool, string) {
	logSuppress.mu.Lock()
	defer logSuppress.mu.Unlock()
	e := logSuppress.m[msg]
	if e != nil && now.Sub(e.at) < logSuppressWindow {
		e.suppressed++
		return false, ""
	}
	summary := ""
	if e != nil && e.suppressed > 0 {
		summary = fmt.Sprintf("(suppressed %d repeats of: %s)", e.suppressed, msg)
	}
	if e == nil {
		if len(logSuppress.m) >= logSuppressMaxKeys {
			// Evict expired entries; still full -> drop the table
			// (suppression is best-effort, never a memory sink).
			for k, v := range logSuppress.m {
				if now.Sub(v.at) >= logSuppressWindow {
					delete(logSuppress.m, k)
				}
			}
			if len(logSuppress.m) >= logSuppressMaxKeys {
				logSuppress.m = make(map[string]*logSuppressEntry)
			}
		}
		e = &logSuppressEntry{}
		logSuppress.m[msg] = e
	}
	e.at = now
	e.suppressed = 0
	return true, summary
}

func logf(format string, args ...interface{}) {
	// fix54r3: LOGGING=0 silences BOTH sinks. daemon-run.sh redirects
	// stdout into daemon.log and stderr into daemon.log.stderr, then
	// tails stderr back into daemon.log — writing stderr here while
	// LOGGING=0 still landed in daemon.log via that回灌.
	if !loggingOn.Load() {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if ok, summary := logShouldEmit(msg, time.Now()); !ok {
		return
	} else if summary != "" {
		msg = summary + " " + msg
	}
	fmt.Fprintf(os.Stderr, "nora-adblockd: %s\n", msg)
	// Serialise file writes + rotation: logf is called from the
	// maintenance goroutine, the queue error handlers and the packet
	// hooks concurrently, and an unlocked rotate could rename the
	// file under another writer and lose lines.
	logMu.Lock()
	defer logMu.Unlock()
	path := filepath.Join(dataDir(), "daemon.log")
	rotateIfLarge(path, maxLogBytes)
	if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644); err == nil {
		fmt.Fprintf(f, "%s %s\n", formatLogTimestamp(time.Now()), msg)
		f.Close()
	}
}

// ---------- iptables plumbing ----------

// fix54r3: every external command runs under a timeout. iptables -w
// waits for the xtables lock with no bound of its own, so one stuck
// holder used to hang applyRules/clearRules/stop forever — the panel
// then reported a stop that never finished. cmdTimeout is a var so
// tests can shrink it.
var cmdTimeout = 5 * time.Second

func execRun(bin string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	return exec.CommandContext(ctx, bin, args...).Run()
}

func execOutput(bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	return exec.CommandContext(ctx, bin, args...).Output()
}

func execCombined(bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	return exec.CommandContext(ctx, bin, args...).CombinedOutput()
}

func runCmd(bin string, args []string) error {
	return execRun(bin, args...)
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
		_ = execRun("modprobe", mod)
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
		out, err := execCombined(bin, args...)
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
//
// fix54r3: counting NFQUEUE/REJECT lines in -S output is not enough —
// a chain can hold the right NUMBER of queue rules for the wrong
// ports/queues (stale rules from a previous config) and still pass.
// Every key rule is now also checked individually with -C (exact
// argument match): DNS udp+tcp/53, each SNI port (or 443-only for
// DoH-only), DoT 853, QUIC mode1 REJECT / mode2 NFQUEUE, each DoH
// CIDR REJECT, plus both OUTPUT jumps. Each failed -C counts.
func verifyRules(bin string, cfg Config) (fail int) {
	check := func(table, chain string, rule ...string) {
		args := append([]string{"-w", "-t", table, "-C", chain}, rule...)
		if out, err := execCombined(bin, args...); err != nil {
			logf("iptables %s: missing rule -t %s -C %s %s (%v): %s",
				bin, table, chain, strings.Join(rule, " "), err, strings.TrimSpace(string(out)))
			fail++
		}
	}
	queueRule := func(proto string, port uint16, queue int) []string {
		return []string{"-p", proto, "--dport", strconv.Itoa(int(port)),
			"-j", "NFQUEUE", "--queue-num", strconv.Itoa(queue), "--queue-bypass"}
	}
	if cfg.DNSFilter || cfg.SNIFilter || cfg.DOTFilter || cfg.DOHFilter {
		want := 0
		if cfg.DNSFilter {
			want += 5 // r49: 53 + 5353 udp+tcp; r50: +5355 udp
			check("mangle", ChainName, queueRule("udp", 53, QueueDNS)...)
			check("mangle", ChainName, queueRule("tcp", 53, QueueDNS)...)
			if bin == "ip6tables" {
				check("mangle", ChainName, "-p", "udp", "!", "-d", "ff00::/8", "--dport", "5353", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
			} else {
				check("mangle", ChainName, "-p", "udp", "!", "-d", "224.0.0.0/4", "--dport", "5353", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
			}
			check("mangle", ChainName, queueRule("tcp", 5353, QueueDNS)...)
			if bin == "ip6tables" {
				check("mangle", ChainName, "-p", "udp", "!", "-d", "ff00::/8", "--dport", "5355", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
			} else {
				check("mangle", ChainName, "-p", "udp", "!", "-d", "224.0.0.0/4", "--dport", "5355", "-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueDNS), "--queue-bypass")
			}
		}
		switch {
		case cfg.SNIFilter:
			want += len(sniPorts)
			for _, port := range sniPorts {
				check("mangle", ChainName, queueRule("tcp", port, QueueSNI)...)
			}
		case cfg.DOHFilter:
			// SNI off + DoH on: setupCommandsFor queues every
			// SNI port (r50; was 443+8443 in r49).
			want += len(sniPorts)
			for _, port := range sniPorts {
				check("mangle", ChainName, queueRule("tcp", port, QueueSNI)...)
			}
		}
		if cfg.DOTFilter {
			want++ // 853 has its own rule, independent of SNI_FILTER
			check("mangle", ChainName, queueRule("tcp", dotPort, QueueSNI)...)
		}
		out, err := execOutput(bin, "-w", "-t", "mangle", "-S", ChainName)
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
		check("mangle", "OUTPUT", "-j", ChainName)
	}
	if needReject(cfg) {
		want := 0
		switch cfg.QUICMode {
		case 1:
			want += len(quicPorts) // r49 alt-HTTPS QUIC ports
			for _, port := range quicPorts {
				check("filter", RejectChainName, "-p", "udp", "--dport", strconv.Itoa(int(port)), "-j", "REJECT")
			}
		case 2:
			// QUIC_MODE=2: the QUIC ports must really be queued to
			// QueueQUIC in the filter-table chain, --queue-bypass
			// included (iptables -C is an exact argument match;
			// dropping a parameter reports a false "rule missing").
			for _, port := range quicPorts {
				check("filter", RejectChainName, queueRule("udp", port, QueueQUIC)...)
			}
			if cfg.DOTFilter {
				check("filter", RejectChainName, queueRule("udp", dotPort, QueueQUIC)...)
				check("filter", RejectChainName, queueRule("udp", doqAltPort, QueueQUIC)...) // r50
			}
		}
		if cfg.DOHFilter {
			nets := loadDoHNets(bin == "ip6tables")
			want += len(nets) * (len(dohCIDRTCPPorts) + len(dohCIDRUDPPorts)) // r50 port sets
			for _, cidr := range nets {
				check("filter", RejectChainName,
					"-p", "tcp", "--dport", "443", "-d", cidr, "-j", "REJECT")
			}
		}
		out, err := execOutput(bin, "-w", "-t", "filter", "-S", RejectChainName)
		if err != nil {
			logf("iptables %s: cannot list %s (filter): %v", bin, RejectChainName, err)
			fail++
		} else if got := strings.Count(string(out), "REJECT"); got < want {
			logf("iptables %s: %s has %d/%d REJECT rules — REJECT is illegal in mangle, see rejectCommands", bin, RejectChainName, got, want)
			fail++
		}
		check("filter", "OUTPUT", "-j", RejectChainName)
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
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid()) // fix54r3
	if err := os.WriteFile(tmp, []byte(body), 0644); err == nil {
		_ = os.Rename(tmp, path)
	}
}

// deleteJumpLoop deletes one OUTPUT jump repeatedly until the delete
// fails (no copy left) or max attempts are used. fix54r3: a jump can
// be inserted more than once (racing applies, manual -I); deleting
// once left a live jump into a flushed/deleted chain. The cap keeps a
// pathological always-succeeding delete from looping forever.
// Returns how many copies were deleted.
func deleteJumpLoop(del func() error, max int) int {
	n := 0
	for n < max {
		if del() != nil {
			break
		}
		n++
	}
	return n
}

const maxJumpDeletes = 16 // fix54r3

func clearRules() {
	for _, bin := range iptablesBins() {
		// fix54r3: delete EVERY copy of both OUTPUT jumps first —
		// -X on a still-referenced chain fails, and a surviving jump
		// keeps filtering after "stop".
		deleteJumpLoop(func() error {
			return runCmd(bin, []string{"-w", "-t", "mangle", "-D", "OUTPUT", "-j", ChainName})
		}, maxJumpDeletes)
		deleteJumpLoop(func() error {
			return runCmd(bin, []string{"-w", "-t", "filter", "-D", "OUTPUT", "-j", RejectChainName})
		}, maxJumpDeletes)
		_ = runCmd(bin, []string{"-w", "-t", "mangle", "-F", ChainName})
		_ = runCmd(bin, []string{"-w", "-t", "mangle", "-X", ChainName})
		_ = runCmd(bin, []string{"-w", "-t", "filter", "-F", RejectChainName})
		_ = runCmd(bin, []string{"-w", "-t", "filter", "-X", RejectChainName})
	}
}

// chainsGone reports whether both chains and both OUTPUT jumps are
// absent on every iptables binary present. fix54r3: stop() only
// returns 0 when this holds; no binary at all means "cannot verify",
// not "gone".
func chainsGone() bool {
	bins := iptablesBins()
	if len(bins) == 0 {
		return false
	}
	for _, bin := range bins {
		if runCmd(bin, hookCheckCommand()) == nil {
			return false
		}
		if runCmd(bin, rejectHookCheckCommand()) == nil {
			return false
		}
		if runCmd(bin, []string{"-w", "-t", "mangle", "-S", ChainName}) == nil {
			return false
		}
		if runCmd(bin, []string{"-w", "-t", "filter", "-S", RejectChainName}) == nil {
			return false
		}
	}
	return true
}

// ---------- flow table (SNI decisions) ----------

type flowEntry struct {
	blocked bool
	exp     time.Time
	// name is the single judged candidate that produced this
	// verdict ("" for undecided / multi-candidate / IP-fallback
	// decisions). r49: a fresh ClientHello/Initial/HTTP request
	// on a cached 5-tuple is re-judged instead of served from
	// cache; name lets an identical re-judgement (retransmitted
	// first flight) skip recounting.
	name string
}

type flowTable struct {
	mu sync.Mutex
	m  map[string]flowEntry
}

func newFlowTable() *flowTable { return &flowTable{m: make(map[string]flowEntry)} }

func (f *flowTable) get(key string) (blocked, found bool) {
	e, found := f.getEntry(key)
	return e.blocked, found
}

func (f *flowTable) getEntry(key string) (flowEntry, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.m[key]
	if !ok {
		return flowEntry{}, false
	}
	if time.Now().After(e.exp) {
		delete(f.m, key)
		return flowEntry{}, false
	}
	return e, true
}

// flowMaxEntries is a hard cap (fix54r37): the old table only
// cleaned expired entries past 20000, so 20000 live entries plus a
// burst of new flows grew without bound inside the 120s TTL.
const flowMaxEntries = 20000

func (f *flowTable) put(key string, blocked bool) {
	f.putTTL(key, blocked, 120*time.Second)
}

// putNamed is put with the judged candidate recorded (r49).
func (f *flowTable) putNamed(key string, blocked bool, name string) {
	f.putTTLNamed(key, blocked, 120*time.Second, name)
}

// putTTL caches a decision for ttl. Short TTLs are for undecided
// QUIC flows (parse failure / CRYPTO fragment pending): they must
// not pin an allow verdict for the full 120s (fix54r37).
func (f *flowTable) putTTL(key string, blocked bool, ttl time.Duration) {
	f.putTTLNamed(key, blocked, ttl, "")
}

func (f *flowTable) putTTLNamed(key string, blocked bool, ttl time.Duration, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.m[key]; !exists && len(f.m) >= flowMaxEntries {
		f.cleanupLocked(time.Now())
	}
	if _, exists := f.m[key]; !exists && len(f.m) >= flowMaxEntries {
		f.evictOldestLocked(flowMaxEntries / 8)
	}
	f.m[key] = flowEntry{blocked: blocked, exp: time.Now().Add(ttl), name: name}
}

// evictOldestLocked drops the n entries expiring soonest.
// r47: was O(n*table) — evicting 2500 of 20000 rescanned the whole
// map 2500 times (50M iterations) under f.mu, stalling every
// SNI/QUIC packet behind it exactly when the table filled (burst).
// One collect + sort of the expiry list is ~20000 log 20000.
func (f *flowTable) evictOldestLocked(n int) {
	if n <= 0 || len(f.m) == 0 {
		return
	}
	type kv struct {
		k   string
		exp time.Time
	}
	all := make([]kv, 0, len(f.m))
	for k, e := range f.m {
		all = append(all, kv{k, e.exp})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].exp.Before(all[j].exp) })
	if n > len(all) {
		n = len(all)
	}
	for _, e := range all[:n] {
		delete(f.m, e.k)
	}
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
// clear drops every cached decision (fix54r10): a list reload
// (allow/safety/cloud change) must take effect immediately, not
// after the 120s flow TTL — a just-whitelisted video CDN flow
// kept being dropped from cache.
func (f *flowTable) clear() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m = make(map[string]flowEntry)
}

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
	probeMaxBytes = 8192 // fix54r33: PQ/ECH 大 ClientHello 超 2KB 旧上限直接 fail-open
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

// clear drops every buffered partial hello (fix54r37: filter switch
// change must not let a hello buffered under the old switches be
// judged — or completed — under the new ones).
func (p *probeBuffer) clear() {
	p.mu.Lock()
	p.m = make(map[string]*probeEntry)
	p.mu.Unlock()
}

// has reports a pending partial hello/request for key (r50: a
// cached flow with a probe in flight must keep feeding the probe
// instead of serving the cached verdict to the completing segment).
func (p *probeBuffer) has(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.m[key]
	return e != nil && time.Now().Before(e.exp)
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

// ---------- QUIC CRYPTO probe (cross-packet reassembly) ----------

// quicProbeBuffer holds CRYPTO segments from Initial packets whose
// ClientHello is split across packets (fix54r37). Bounded like the
// SNI probe: 512 flows, 16KB assembled per flow, 10s TTL — a hello
// that has not completed by then never will (handshake timeouts are
// shorter), and the flow falls back to short-TTL allow.
const (
	quicProbeMaxFlows = 512
	quicProbeMaxBytes = 16384
	quicProbeTTL      = 10 * time.Second
)

type quicProbeEntry struct {
	segs  map[uint64][]byte
	exp   time.Time
	first time.Time
}

type quicProbeBuffer struct {
	mu sync.Mutex
	m  map[string]*quicProbeEntry
}

func newQUICProbeBuffer() *quicProbeBuffer {
	return &quicProbeBuffer{m: make(map[string]*quicProbeEntry)}
}

// add merges segs into the flow's buffer and returns the assembled
// contiguous ClientHello prefix.
func (q *quicProbeBuffer) add(key string, segs map[uint64][]byte) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	e := q.m[key]
	if e == nil || now.After(e.exp) {
		if len(q.m) >= quicProbeMaxFlows {
			q.evictLocked(now)
		}
		e = &quicProbeEntry{segs: make(map[uint64][]byte), exp: now.Add(quicProbeTTL), first: now}
		q.m[key] = e
	}
	// r50: first-received bytes win on overlap (mergeCryptoSegs),
	// so a later Initial cannot repaint an already-seen SNI.
	filtered := make(map[uint64][]byte, len(segs))
	for off, seg := range segs {
		if off > quicProbeMaxBytes || uint64(len(seg)) > quicProbeMaxBytes {
			continue
		}
		filtered[off] = seg
	}
	mergeCryptoSegs(e.segs, filtered)
	return assembleCrypto(e.segs, cryptoMaxEnd(e.segs))
}

func (q *quicProbeBuffer) has(key string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	e := q.m[key]
	return e != nil && time.Now().Before(e.exp)
}

func (q *quicProbeBuffer) drop(key string) {
	q.mu.Lock()
	delete(q.m, key)
	q.mu.Unlock()
}

func (q *quicProbeBuffer) clear() {
	q.mu.Lock()
	q.m = make(map[string]*quicProbeEntry)
	q.mu.Unlock()
}

func (q *quicProbeBuffer) sweep(now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for k, v := range q.m {
		if now.After(v.exp) {
			delete(q.m, k)
		}
	}
}

func (q *quicProbeBuffer) evictLocked(now time.Time) {
	for k, v := range q.m {
		if now.After(v.exp) {
			delete(q.m, k)
		}
	}
	var oldest string
	var oldestAt time.Time
	for k, v := range q.m {
		if oldest == "" || v.first.Before(oldestAt) {
			oldest, oldestAt = k, v.first
		}
	}
	if oldest != "" {
		delete(q.m, oldest)
	}
}

// ---------- TCP DNS stream reassembly (r49) ----------
//
// DNS-over-TCP frames are length-prefixed, but a frame may be split
// across TCP segments (small MSS, deliberate 1-byte writes). The old
// handler judged only complete frames inside one packet and, when
// none completed, parsed the raw segment (length prefix included)
// as a DNS message — a blocked query split across segments was
// never judged at all, in either segment. This buffer reassembles
// the byte stream per flow (sequence-aware, like the SNI probe),
// hands each completed frame to the judge exactly once, and keeps
// the partial tail. Dropping the segment that completes a blocked
// frame prevents the query from ever reaching the resolver whole.
// Bounds mirror the SNI probe: 512 flows, 30s TTL; a single frame
// over dnsTCPMaxFrame is skipped byte-counted (never buffered) so
// later pipelined frames on the same connection still get judged.
const (
	dnsTCPMaxFlows = 512
	dnsTCPMaxFrame = 16384
	dnsTCPTTL      = 30 * time.Second
)

type dnsTCPEntry struct {
	seq   uint32 // next expected sequence number
	buf   []byte // partial frame bytes (length prefix included)
	skip  int    // bytes of an over-cap frame still to discard
	exp   time.Time
	first time.Time
}

type dnsTCPBuffer struct {
	mu sync.Mutex
	m  map[string]*dnsTCPEntry
}

func newDNSTCPBuffer() *dnsTCPBuffer {
	return &dnsTCPBuffer{m: make(map[string]*dnsTCPEntry)}
}

// append adds one segment and returns the frames it completed.
// giveUp=true means the stream cannot be resynchronised (sequence
// gap, expired entry): the caller accepts the packet unjudged and
// the next segment starts a fresh entry — fail-open, as before.
func (b *dnsTCPBuffer) append(key string, seq uint32, payload []byte) (frames [][]byte, giveUp bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	e := b.m[key]
	if e == nil {
		if len(b.m) >= dnsTCPMaxFlows {
			b.evictLocked(now)
		}
		e = &dnsTCPEntry{seq: seq, exp: now.Add(dnsTCPTTL), first: now}
		b.m[key] = e
	} else if now.After(e.exp) {
		delete(b.m, key)
		return nil, true
	}
	diff := int32(seq - e.seq)
	switch {
	case diff == 0:
	case diff > 0:
		delete(b.m, key) // gap: missing bytes will not be judged around
		return nil, true
	case int(-diff) >= len(payload):
		return nil, false // pure retransmit: already judged/buffered
	default:
		payload = payload[-diff:] // overlap: only the new tail
	}
	e.seq += uint32(len(payload))
	e.exp = now.Add(dnsTCPTTL)
	for len(payload) > 0 {
		if e.skip > 0 {
			n := e.skip
			if n > len(payload) {
				n = len(payload)
			}
			e.skip -= n
			payload = payload[n:]
			continue
		}
		// Buffer only up to the end of the current frame.
		want := 2 - len(e.buf)
		if len(e.buf) >= 2 {
			want = 2 + int(binary.BigEndian.Uint16(e.buf[0:2])) - len(e.buf)
		}
		if want > len(payload) {
			want = len(payload)
		}
		e.buf = append(e.buf, payload[:want]...)
		payload = payload[want:]
		if len(e.buf) >= 2 {
			frameLen := int(binary.BigEndian.Uint16(e.buf[0:2]))
			if frameLen == 0 {
				delete(b.m, key) // invalid framing: cannot resync
				return frames, true
			}
			if frameLen > dnsTCPMaxFrame {
				e.skip = 2 + frameLen - len(e.buf)
				e.buf = e.buf[:0]
				continue
			}
			if len(e.buf) == 2+frameLen {
				frame := make([]byte, frameLen)
				copy(frame, e.buf[2:])
				frames = append(frames, frame)
				e.buf = e.buf[:0]
			}
		}
	}
	return frames, false
}

func (b *dnsTCPBuffer) evictLocked(now time.Time) {
	for k, v := range b.m {
		if now.After(v.exp) {
			delete(b.m, k)
		}
	}
	var oldest string
	var oldestAt time.Time
	for k, v := range b.m {
		if oldest == "" || v.first.Before(oldestAt) {
			oldest, oldestAt = k, v.first
		}
	}
	if oldest != "" {
		delete(b.m, oldest)
	}
}

// drop forgets a flow (r49): after a blocked frame's segment is
// RST/dropped, a retransmit of that segment must be re-judged, not
// waved through as an already-consumed retransmission.
func (b *dnsTCPBuffer) drop(key string) {
	b.mu.Lock()
	delete(b.m, key)
	b.mu.Unlock()
}

func (b *dnsTCPBuffer) clear() {
	b.mu.Lock()
	b.m = make(map[string]*dnsTCPEntry)
	b.mu.Unlock()
}

func (b *dnsTCPBuffer) sweep(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range b.m {
		if now.After(v.exp) {
			delete(b.m, k)
		}
	}
}

// ---------- daemon core ----------

type daemon struct {
	// fix54r3: cfg is an atomic.Pointer — packet hooks read it on
	// queue goroutines while the maintenance tick rewrites switches;
	// the old plain Config field was a data race (and torn slice
	// headers). Read via d.config() (a copy), write via d.setConfig.
	cfg    atomic.Pointer[Config]
	lists  *ListManager
	blog   *blockLog
	dohLog *dohRecorder
	// connLog (1.3.4 N4) is nil in tests; noteConn guards it.
	connLog    *connLogger
	flows      *flowTable
	probes     *probeBuffer
	quicProbes *quicProbeBuffer // fix54r37, lazily via quicProbeBuf()
	dnsProbes  *dnsTCPBuffer    // r49 TCP DNS reassembly, lazily via dnsProbeBuf()
	mu         sync.RWMutex
	exempt     map[int]bool
	// fix54r3: dohNetsSig is the mtime+size of doh_nets.txt last
	// applied by fastTick. The CIDR list is read at rule-build time
	// (not by the list hot-reload), so a changed signature is the
	// trigger to re-apply. dohNetsSeen/warned implement
	// "file disappeared: keep the old rules, warn once".
	dohNetsSig    fileSig
	dohNetsSeen   bool
	dohNetsWarned bool
	// fix54r3: config-file signature last folded in by a tick, so
	// hot reload keys on mtime+size, re-stats after load, and a
	// vanished config keeps the running switches instead of
	// silently reverting to defaults. Maintenance goroutine only.
	cfgSig     fileSig
	cfgSigInit bool
	cfgWarned  bool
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
	// ebpf is the fix54r4 eBPF IP-block backend manager, created
	// lazily by ebpfSync (maintenance goroutine only).
	ebpf *ebpfManager
	// ipVerdict is the fix55-taskB ECH fallback cache (dst IP ->
	// judged ad domain, from ipcache.tsv + live SNI/QUIC learning).
	// Lazily created via ipVerdicts() so bare test daemons work.
	ipVerdictMu sync.Mutex
	ipVerdict   *ipVerdictCache
	// r41: DNS repeat dedupe (name+uid -> last counted unixnano)
	dnsSeenMu sync.Mutex
	dnsSeen   map[dnsSeenKey]int64
	// r42: DNS verdict cache (name -> decision, 15s TTL). Repeat
	// queries (resolver retries, Box relay storms) skip the triple
	// list scan; clearDecisionCaches drops it on any list/switch
	// change, TTL bounds temp_allow expiry lag.
	dnsCacheMu sync.RWMutex
	dnsCache   map[string]dnsVerdict
}

type dnsVerdict struct {
	blocked, dohOnly, dohMatch bool
	dohFilter, dohWatch        bool
	exp                        int64
}

// dnsDecide returns the cached or freshly computed DNS decision.
func (d *daemon) dnsDecide(name string, cfg Config) (blocked, dohOnly, dohMatch bool) {
	now := time.Now().UnixNano()
	d.dnsCacheMu.RLock()
	if v, ok := d.dnsCache[name]; ok && now < v.exp && v.dohFilter == cfg.DOHFilter && v.dohWatch == cfg.DOHWatch {
		d.dnsCacheMu.RUnlock()
		return v.blocked, v.dohOnly, v.dohMatch
	}
	d.dnsCacheMu.RUnlock()
	// r50: one lock + one normalisation for the triple.
	blocked, dohOnly, dohMatch = d.lists.DecideDNS(name, cfg.DOHFilter, cfg.DOHWatch)
	d.dnsCacheMu.Lock()
	if d.dnsCache == nil {
		d.dnsCache = make(map[string]dnsVerdict)
	}
	if len(d.dnsCache) >= 8192 {
		for k, v := range d.dnsCache {
			if now >= v.exp {
				delete(d.dnsCache, k)
			}
		}
		if len(d.dnsCache) >= 8192 {
			d.dnsCache = make(map[string]dnsVerdict)
		}
	}
	d.dnsCache[name] = dnsVerdict{blocked, dohOnly, dohMatch, cfg.DOHFilter, cfg.DOHWatch, now + int64(60*time.Second)}
	d.dnsCacheMu.Unlock()
	return blocked, dohOnly, dohMatch
}

// config returns a copy of the live config. fix54r3: slices are
// cloned on store (setConfig), so the copy is safe to read while a
// tick swaps in a new config.
func (d *daemon) config() Config {
	if p := d.cfg.Load(); p != nil {
		return *p
	}
	return DefaultConfig()
}

// setConfig atomically replaces the live config (fix54r3), cloning
// slices so later mutation of the caller's Config cannot race hooks.
func (d *daemon) setConfig(c Config) {
	c.ProxyUIDs = append([]int(nil), c.ProxyUIDs...)
	c.ProxyPkgs = append([]string(nil), c.ProxyPkgs...)
	c.ProxyMarks = append([]uint32(nil), c.ProxyMarks...)
	c.QUICExemptPkgs = append([]string(nil), c.QUICExemptPkgs...)
	d.cfg.Store(&c)
}

// quicProbeBuf lazily creates the QUIC probe buffer so bare test
// daemons work.
func (d *daemon) quicProbeBuf() *quicProbeBuffer {
	d.ipVerdictMu.Lock()
	defer d.ipVerdictMu.Unlock()
	if d.quicProbes == nil {
		d.quicProbes = newQUICProbeBuffer()
	}
	return d.quicProbes
}

// dnsProbeBuf lazily creates the TCP DNS reassembly buffer (r49).
func (d *daemon) dnsProbeBuf() *dnsTCPBuffer {
	d.ipVerdictMu.Lock()
	defer d.ipVerdictMu.Unlock()
	if d.dnsProbes == nil {
		d.dnsProbes = newDNSTCPBuffer()
	}
	return d.dnsProbes
}

// clearDecisionCaches drops every cached decision (fix54r37): flow
// table, SNI/QUIC probe buffers and kernel connmarks. A filter
// switch flip used to re-apply rules but leave all three alive, so
// a flow decided under the old switches kept its verdict (connmark
// RETURN/DROP in kernel, flow hit in daemon) until TTL/conntrack
// expiry — turning a filter on/off appeared to do nothing for
// existing connections. Called after applyRules on any switch,
// presence or list change.
func (d *daemon) clearDecisionCaches() {
	if d.flows != nil {
		d.flows.clear()
	}
	if d.probes != nil {
		d.probes.clear()
	}
	d.quicProbeBuf().clear()
	d.dnsProbeBuf().clear() // r49
	d.dnsCacheMu.Lock()
	d.dnsCache = nil
	d.dnsCacheMu.Unlock()
	d.flushConnmarkCache()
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
		set = exemptUIDSet(d.config())
	} else {
		set = map[int]bool{0: true}
	}
	d.mu.Lock()
	d.exempt = set
	d.mu.Unlock()
	return sortedUIDs(set)
}

// isMarkExempt reports only the proxy fwmark exemption (fix54r27):
// marked BoxProxy core traffic is exempt on every queue including DNS
// capture, so its upstream resolution never loops through the module.
func (d *daemon) isMarkExempt(a nfqueue.Attribute) bool {
	return d.isMarkExemptCfg(a, d.config())
}

// isMarkExemptCfg is isMarkExempt on a caller-held config snapshot
// (r47): handlers take one snapshot per packet instead of copying
// Config at every exemption/config check, and the old
// append([]uint32{SelfMark}, ...) allocated a slice per packet.
func (d *daemon) isMarkExemptCfg(a nfqueue.Attribute, cfg Config) bool {
	// fix54r45: unconditional (incl. SelfMark) — detection flicker must
	// not reopen the DNS loop; see rules.go.
	if a.Mark == nil {
		return false
	}
	mark := *a.Mark
	if mark&SelfMark == SelfMark {
		return true
	}
	for _, m := range cfg.ProxyMarks {
		if m != 0 && mark&m == m {
			return true
		}
	}
	return false
}

// isUIDExempt reports only the uid exemption (root always; BoxProxy
// app uid while its core is present).
func (d *daemon) isUIDExempt(a nfqueue.Attribute) bool {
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

func (d *daemon) isExempt(a nfqueue.Attribute) bool {
	return d.isExemptCfg(a, d.config())
}

func (d *daemon) isExemptCfg(a nfqueue.Attribute, cfg Config) bool {
	return d.isMarkExemptCfg(a, cfg) || d.isUIDExempt(a)
}

// isQUICExempt is the exemption for QueueQUIC only. A proxy fwmark
// alone must NOT exempt: Box marks app packets in mangle OUTPUT for
// policy routing (tun_route/fwmark), so marked app UDP/443 is exactly
// the traffic mode 2 exists to judge — exempting on mark made
// layer_quic_judged stay 0 on device. The core's own egress is exempt
// by uid (root / Box app uid, also RETURNed in the filter chain
// before the queue rule). Mark counts only when the queue reported
// no uid at all, as a no-loop fallback for core traffic.
func (d *daemon) isQUICExempt(a nfqueue.Attribute) bool {
	return d.isQUICExemptCfg(a, d.config())
}

func (d *daemon) isQUICExemptCfg(a nfqueue.Attribute, cfg Config) bool {
	if d.isUIDExempt(a) {
		return true
	}
	return a.UID == nil && d.isMarkExemptCfg(a, cfg)
}

// verdictFail counts SetVerdict failures (queue closed, stale packet
// id, netlink buffer full). It used to be swallowed by `_ =`, leaving
// packets stuck in the queue with no trace in the log. The count is
// persisted to verdict_fail in the data dir (a separate --status
// process cannot see this process's memory) and exposed by --status;
// the log line is rate-limited to one per second.
var (
	verdictFail     atomic.Uint64
	verdictLogMu    sync.Mutex
	verdictLogAt    time.Time
	verdictFailFile = "verdict_fail"
)

func noteVerdictFail(err error, id uint32, accept bool) {
	n := verdictFail.Add(1)
	// fix54r37: reserve the log slot under the lock, do the IO
	// (logf + file write) outside it — packet hooks call this.
	verdictLogMu.Lock()
	due := time.Since(verdictLogAt) > time.Second
	if due {
		verdictLogAt = time.Now()
	}
	verdictLogMu.Unlock()
	if due {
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

// lastVerdictID is the most recent packet id any verdict helper
// completed (r47). guardPacket uses it to avoid sending a second
// verdict when a handler panics after already verdictting its
// packet. Best-effort under concurrency (another worker may
// overwrite it between verdict and panic); a duplicate verdict is
// harmless anyway — the kernel rejects the stale id and
// noteVerdictFail counts it — this just keeps that count honest.
var lastVerdictID atomic.Uint64

// panicGuard counts recovered handler panics; the log line is
// rate-limited like verdict failures (a panic per packet must not
// rotate daemon.log).
var (
	panicCount atomic.Uint64
	panicLogMu sync.Mutex
	panicLogAt time.Time
)

func notePanic(where string, r interface{}) {
	n := panicCount.Add(1)
	panicLogMu.Lock()
	due := time.Since(panicLogAt) > time.Second
	if due {
		panicLogAt = time.Now()
	}
	panicLogMu.Unlock()
	if due {
		logf("recovered panic in %s (count=%d): %v — packet failed open, daemon continues", where, n, r)
	}
}

// guardPacket runs one packet handler with panic recovery (r47):
// a single malformed packet must never kill the daemon (before
// this, any panic in a hook/worker goroutine took the whole
// process — and with --queue-bypass all filtering — down until
// the watchdog restarted it). On panic the packet is failed open
// (plain ACCEPT, no connmark: an undecided flow must not be
// stamped allow in the kernel).
func guardPacket(nf *nfqueue.Nfqueue, a nfqueue.Attribute, where string, fn func(nfqueue.Attribute) int) (rc int) {
	defer func() {
		if r := recover(); r != nil {
			notePanic(where, r)
			if nf != nil && a.PacketID != nil && lastVerdictID.Load() != uint64(*a.PacketID) {
				verdict(nf, a, true)
			}
			rc = 0
		}
	}()
	return fn(a)
}

// guardTick is guardPacket for maintenance ticks (r47): a panic in
// one tick (list reload, rule apply, eBPF reconcile) must not
// kill the maintenance goroutine — that would silently stop
// hot-reload and the chain self-heal while queues kept judging
// with stale state.
func guardTick(where string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			notePanic(where, r)
		}
	}()
	fn()
}

func verdict(nf *nfqueue.Nfqueue, a nfqueue.Attribute, accept bool) {
	if a.PacketID == nil {
		return
	}
	defer lastVerdictID.Store(uint64(*a.PacketID))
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
	defer lastVerdictID.Store(uint64(*a.PacketID))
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

// quicConnMark decides the connmark for a QUIC verdict. fix54r3:
// only BLOCK is stamped, never ACCEPT — the same principle as DNS
// (see verdictDecided): UDP "flows" are 5-tuple buckets that later,
// unrelated QUIC connections (new connection IDs, reused source
// port) can share, and a ConnMarkAllow stamp would let those skip
// SNI judgement entirely in the kernel. Accepted QUIC keeps coming
// through the queue and is decided by the in-daemon flow table.
func quicConnMark(accept bool) (mark int, use bool) {
	if accept {
		return 0, false
	}
	return int(ConnMarkBlock), true
}

// verdictQUIC is verdict() for QUIC: plain accept, connmark block.
func verdictQUIC(nf *nfqueue.Nfqueue, a nfqueue.Attribute, accept bool) {
	if a.PacketID == nil {
		return
	}
	defer lastVerdictID.Store(uint64(*a.PacketID))
	if mark, use := quicConnMark(accept); use {
		if err := nf.SetVerdictWithConnMark(*a.PacketID, nfqueue.NfDrop, mark); err != nil {
			noteVerdictFail(err, *a.PacketID, accept)
			if err := nf.SetVerdict(*a.PacketID, nfqueue.NfDrop); err != nil {
				noteVerdictFail(err, *a.PacketID, accept)
			}
		}
		return
	}
	verdict(nf, a, true)
}

type dnsSeenKey struct {
	name string
	uid  uint32
}

// dnsCountOnce reports whether this name+uid may be counted now
// (r41: at most once per second; map hard-capped, stale swept).
func (d *daemon) dnsCountOnce(name string, uid uint32) bool {
	now := time.Now().UnixNano()
	key := dnsSeenKey{name, uid} // r43: no string alloc per query
	d.dnsSeenMu.Lock()
	defer d.dnsSeenMu.Unlock()
	if d.dnsSeen == nil {
		d.dnsSeen = make(map[dnsSeenKey]int64)
	}
	if last, ok := d.dnsSeen[key]; ok && now-last < int64(time.Second) {
		return false
	}
	if len(d.dnsSeen) >= 8192 {
		for k, v := range d.dnsSeen {
			if now-v >= int64(time.Second) {
				delete(d.dnsSeen, k)
			}
		}
		if len(d.dnsSeen) >= 8192 {
			return true // full of fresh keys: count, don't grow
		}
	}
	d.dnsSeen[key] = now
	return true
}

func (d *daemon) handleDNS(nf *nfqueue.Nfqueue) nfqueue.HookFunc {
	return func(a nfqueue.Attribute) int {
		_t0 := time.Now() // fix54r37: unified timing start at handler entry (all layers)
		// fix54r27: DNS_CAPTURE_ROOT=1 (default) captures port 53 after
		// the mark exemptions but before the uid exemptions in rules.go;
		// mirror that here: marked proxy-core packets stay exempt (no
		// loop), root/netd-sent app DNS is judged. With capture off the
		// full exemption set applies as before.
		cfg := d.config() // r47: one snapshot per packet
		if d.isMarkExemptCfg(a, cfg) || (!cfg.DNSCaptureRoot && d.isExemptCfg(a, cfg)) || a.Payload == nil {
			verdict(nf, a, true)
			return 0
		}
		pi, ok := parsePacket(*a.Payload)
		// r49: 5353 is the documented unicast alt DNS port;
		// r50: +5355 unicast LLMNR. Multicast mDNS/LLMNR is
		// excluded by rule and again here.
		if !ok || (pi.dstPort != 53 && pi.dstPort != 5353 && pi.dstPort != 5355) || len(pi.payload) == 0 || pi.dst.IsMulticast() {
			verdict(nf, a, true)
			return 0
		}
		// r41: loopback / Box relay (sport 1053) never judged again.
		if pi.dst.IsLoopback() || pi.src.IsLoopback() || (pi.srcPort == 1053 && packetUID(a) == 0) { // r48: 1053 relay is root; apps binding 1053 get judged
			verdict(nf, a, true)
			return 0
		}
		// fix54r37: judge every frame and every question. TCP may
		// pipeline several length-prefixed queries in one packet;
		// a multi-question message is judged per question, and an
		// illegal question no longer lets the rest through.
		// r49: TCP frames are reassembled across segments — a
		// query split over two segments used to be judged in
		// neither. Segments completing no frame are accepted
		// (the completing segment is judged, and dropped/RST if
		// blocked, so the query never arrives whole).
		var frames [][]byte
		if pi.tcp {
			var giveUp bool
			frames, giveUp = d.dnsProbeBuf().append(flowKey(pi), pi.seq, pi.payload)
			if giveUp {
				verdict(nf, a, true) // stream desync: fail open
				return 0
			}
			if len(frames) == 0 {
				verdict(nf, a, true) // frame still arriving
				return 0
			}
		}
		// r50: callback parsing — no names slice, no frames slice
		// on the UDP hot path. judgeMsg reports whether it already
		// verdicted the packet (blocked name).
		firstName := ""
		judgeMsg := func(msg []byte) bool {
			done := false
			parseDNSQueryNamesEach(msg, func(name string) bool {
				if firstName == "" {
					firstName = name
				}
				_dnsBlocked, _dohOnly, _dohMatch := d.dnsDecide(name, cfg)
				if _dohMatch {
					d.dohLog.record(name, packetUID(a))
				}
				_layer := "dns"
				if _dohOnly {
					_layer = "doh"
				} // r41 单独口径
				// r41 flood guard: same name+uid counted at most 1/s;
				// verdict logic unchanged, only counting deduped.
				_countIt := d.dnsCountOnce(name, packetUID(a))
				if _countIt {
					d.blog.recordJudgedLayerTimed(_layer, _dnsBlocked, time.Since(_t0).Microseconds())
				}
				if !_dnsBlocked {
					return true // next question
				}
				if _countIt && !_dohOnly {
					d.blog.record(name, packetUID(a))
				}
				if pi.tcp {
					d.dnsProbeBuf().drop(flowKey(pi)) // r49: retransmit re-judges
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
								done = true
								return false
							}
						}
					}
					d.noteConn(a, pi, name, "DROP", QueueDNS)
					verdict(nf, a, false)
					done = true
					return false
				}
				// Fast fail (v1.2.0): answer NXDOMAIN instead of
				// dropping, so the app fails instantly rather
				// than waiting out a ~5s resolver timeout.
				if a.PacketID != nil {
					if resp, ok := buildNXDOMAINResponse(*a.Payload, pi); ok {
						if err := nf.SetVerdictModPacket(*a.PacketID, nfqueue.NfAccept, resp); err == nil {
							d.noteConn(a, pi, name, "NXDOMAIN", QueueDNS)
							done = true
							return false
						}
					}
				}
				d.noteConn(a, pi, name, "DROP", QueueDNS)
				verdict(nf, a, false)
				done = true
				return false
			})
			return done
		}
		if pi.tcp {
			for _, msg := range frames {
				if judgeMsg(msg) {
					return 0
				}
			}
		} else if judgeMsg(pi.payload) {
			return 0
		}
		if firstName != "" {
			d.noteConn(a, pi, firstName, "ACCEPT", QueueDNS)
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
//	SNI=1            -> Blocked() applies on non-DoT ports
//	DOH=1            -> BlockedDoH() applies on non-DoT ports
//	DOT=1            -> BlockedDoH() applies on 853 only
//
// fix54r46: 853 is judged by the DoH/DoT endpoint table ONLY. The ad
// blocklist no longer stacks on 853 (a resolver whose name happens to
// be in the ad list is a DOT_FILTER decision, not an SNI one), and
// neither the ECH IP fallback nor IP learning runs on 853.
//
// BlockedDoH() already gives the user/safety whitelist priority.
func (d *daemon) sniBlocked(name string, dstPort uint16) bool {
	blocked, _ := d.sniBlockedDetail(name, dstPort)
	return blocked
}

// sniBlockedDetail also reports dohOnly so callers do not rescan both
// lists to classify the block (r43: first-packet path did 3 scans).
func (d *daemon) sniBlockedDetail(name string, dstPort uint16) (blocked, dohOnly bool) {
	return d.sniBlockedDetailCfg(name, dstPort, d.config())
}

func (d *daemon) sniBlockedDetailCfg(name string, dstPort uint16, cfg Config) (blocked, dohOnly bool) {
	if isDoTPort(dstPort) { // fix54r46: 853 只判 DoH 表; r50: +784 DoQ
		doh := cfg.DOTFilter && d.lists.BlockedDoH(name)
		return doh, doh
	}
	// r50: one lock + one normalisation for the pair.
	rule, doh := d.lists.BlockedAndDoH(name, cfg.SNIFilter, cfg.DOHFilter)
	return rule || doh, doh && !rule
}

// r48: known ECH public names — block-only judging must never kill
// every ECH site behind a shared public name.
var echPublicNames = map[string]bool{"cloudflare-ech.com": true}

// echOuterBlocked judges an ECH outer name block-only (GREASE ECH
// carries the real name; true ECH carries a public name). Unblocked
// never allows/learns — callers still run the IP fallback.
func (d *daemon) echOuterBlocked(name string, dstPort uint16, cfg Config) bool {
	if name == "" || echPublicNames[name] {
		return false
	}
	blocked, _ := d.sniBlockedDetailCfg(name, dstPort, cfg)
	return blocked
}

// judgeCandidates judges every distinct candidate name from one
// handshake/request (r49): blocked when ANY candidate is blocked
// (each candidate individually honours safety/whitelist priority
// inside Blocked/BlockedDoH). dohOnly is true only when every
// blocked candidate is a DoH-table block, preserving the r41
// separate counting. blockedName is the first blocked candidate.
func (d *daemon) judgeCandidates(first string, extra []string, dstPort uint16, cfg Config) (blocked, dohOnly bool, blockedName string) {
	dohOnly = true
	judge := func(name string) {
		b, doh := d.sniBlockedDetailCfg(name, dstPort, cfg)
		if !b {
			return
		}
		if !blocked {
			blockedName = name
		}
		blocked = true
		if !doh {
			dohOnly = false
		}
	}
	if first != "" {
		judge(first)
	}
	for _, name := range extra {
		judge(name)
	}
	return blocked, blocked && dohOnly, blockedName
}

// echOuterBlockedName is echOuterBlocked over all outer candidates.
func (d *daemon) echOuterBlockedName(first string, extra []string, dstPort uint16, cfg Config) (string, bool) {
	if d.echOuterBlocked(first, dstPort, cfg) {
		return first, true
	}
	for _, name := range extra {
		if d.echOuterBlocked(name, dstPort, cfg) {
			return name, true
		}
	}
	return "", false
}

// freshCandidates extracts a complete ClientHello SNI / HTTP host
// candidate set from a single packet payload (r49). Used to
// re-judge a cached 5-tuple when a new connection reuses it: only
// a definitively complete hello/request in this packet counts —
// needMore/no-name falls back to the cached verdict, so mid-stream
// packets (encrypted Finished, upload bodies) are never mistaken
// for a new handshake. ech=true means the candidates are ECH outer
// names (block-only judging).
func freshCandidates(pi pktInfo) (first string, extra []string, ech, got bool) {
	if len(pi.payload) == 0 {
		return "", nil, false, false
	}
	if pi.payload[0] == 0x16 {
		name, ex, st := parseTLSServerNamesState(pi.payload)
		switch st {
		case sniFound:
			return name, ex, false, name != ""
		case sniECH:
			return name, ex, true, name != "" || len(ex) > 0
		}
		return "", nil, false, false
	}
	if isDoTPort(pi.dstPort) {
		return "", nil, false, false // plain HTTP on 853/784 is not judged
	}
	name, ex, st := parseHTTPHostsState(pi.payload)
	if st == httpFound {
		return name, ex, false, name != ""
	}
	return "", nil, false, false
}

// freshIncompleteStart reports whether a packet on a cached tuple
// begins a new ClientHello / HTTP request that is split across
// segments (r50). r49 re-judged only a hello/request complete in
// one packet; a split one was served the pinned verdict — and
// stamped ConnMarkAllow — on its first segment, so the completing
// segment never reached the judge. Such packets now fall through
// to the probe buffer like a cache miss. Encrypted mid-stream
// records (Finished/app-data) are not ClientHello-shaped and
// keep the cache fast path.
func freshIncompleteStart(pi pktInfo) bool {
	p := pi.payload
	if len(p) == 0 {
		return false
	}
	if p[0] == 0x16 {
		if len(p) < 6 {
			return true // record header itself split
		}
		if p[5] != 0x01 {
			return false // not a ClientHello handshake
		}
		_, _, st := parseTLSServerNamesState(p)
		return st == sniNeedMore
	}
	if isDoTPort(pi.dstPort) {
		return false
	}
	_, _, st := parseHTTPHostsState(p)
	return st == httpNeedMore
}

func (d *daemon) handleSNI(nf *nfqueue.Nfqueue) nfqueue.HookFunc {
	return func(a nfqueue.Attribute) int {
		_t0 := time.Now() // fix54r35 分层均时（含解析）
		cfg := d.config() // r47: one snapshot per packet
		if d.isExemptCfg(a, cfg) || a.Payload == nil {
			verdict(nf, a, true)
			return 0
		}
		pi, ok := parsePacket(*a.Payload)
		if !ok || !pi.tcp || len(pi.payload) == 0 {
			verdict(nf, a, true)
			return 0
		}
		isDot := isDoTPort(pi.dstPort) // r50: 853 + 784
		if !isSNIPort(pi.dstPort) && !(cfg.DOTFilter && isDot) {
			verdict(nf, a, true)
			return 0
		}
		key := flowKey(pi)
		cached, cacheFound := d.flows.getEntry(key)

		// judgeNames decides a candidate set (got) or an
		// ECH/no-name flow and stamps the verdict. Shared by the
		// normal probe path and the r49 cache re-judgement path.
		judgeNames := func(first string, extra []string, ech bool) int {
			d.probes.drop(key)
			if first != "" && !ech {
				blocked, dohOnly, blockedName := d.judgeCandidates(first, extra, pi.dstPort, cfg)
				// r49 dedupe: identical single-candidate
				// re-judgement of a retransmitted first flight
				// refreshes the verdict without recounting.
				if cacheFound && len(extra) == 0 && cached.name == first && cached.blocked == blocked {
					d.flows.putNamed(key, blocked, first)
					d.noteConn(a, pi, first, map[bool]string{true: "DROP", false: "ACCEPT"}[blocked], QueueSNI)
					verdictDecided(nf, a, !blocked)
					return 0
				}
				if cfg.DOHWatch && d.lists != nil {
					if d.lists.MatchDoH(first) {
						d.dohLog.record(first, packetUID(a))
					}
					for _, name := range extra {
						if d.lists.MatchDoH(name) {
							d.dohLog.record(name, packetUID(a))
						}
					}
				}
				if !isDot {
					// Learn only an unambiguous attribution:
					// the single candidate, or the blocked one.
					// 853 不 learn (r46).
					if len(extra) == 0 {
						d.learnIPVerdict(pi, first, blocked)
					} else if blocked {
						d.learnIPVerdict(pi, blockedName, true)
					}
				}
				layer := "sni"
				if dohOnly {
					layer = "doh"
				}
				if d.blog != nil {
					d.blog.recordJudgedLayerTimed(layer, blocked, time.Since(_t0).Microseconds())
				}
				storeName := ""
				if len(extra) == 0 {
					storeName = first
				}
				d.flows.putNamed(key, blocked, storeName)
				if blocked {
					if d.blog != nil && !dohOnly {
						d.blog.record(blockedName, packetUID(a))
					}
					d.noteConn(a, pi, blockedName, "DROP", QueueSNI)
					verdictDecided(nf, a, false)
					return 0
				}
				d.noteConn(a, pi, first, "ACCEPT", QueueSNI)
				verdictDecided(nf, a, true)
				return 0
			}
			// ECH outer names (block-only) / no usable name:
			// ECH IP fallback, else fail open.
			if ech {
				if blockedName, hit := d.echOuterBlockedName(first, extra, pi.dstPort, cfg); hit {
					d.flows.put(key, true)
					if d.blog != nil {
						d.blog.recordJudgedLayerTimed("sni", true, time.Since(_t0).Microseconds())
						d.blog.record(blockedName, packetUID(a))
					}
					d.noteConn(a, pi, blockedName, "DROP", QueueSNI)
					verdictDecided(nf, a, false)
					return 0
				}
			}
			if domain, hit := d.echFallbackBlocked(pi); hit {
				d.flows.put(key, true)
				if d.blog != nil {
					d.blog.recordJudgedLayerTimed("sni", true, time.Since(_t0).Microseconds())
					d.blog.record(domain, packetUID(a))
				}
				d.noteConn(a, pi, domain, "DROP", QueueSNI)
				verdictDecided(nf, a, false)
				return 0
			}
			if pi.frag {
				// r49: fragmented flow, hello unreassemblable
				// here. Accept this packet but pin nothing and
				// stamp no connmark: later segments keep
				// reaching the judge (IP fallback / a Host in
				// hand) instead of inheriting an allow verdict
				// for the whole connection. Not counted as
				// judged — no decision was made.
				d.noteConn(a, pi, "-", "ACCEPT", QueueSNI)
				verdict(nf, a, true)
				return 0
			}
			d.flows.put(key, false)
			// Plain-HTTP ports with no host are not counted
			// (r47 port-80 rule, extended to 8080/8888 in r49);
			// an ECH/no-SNI TLS decision counts.
			if d.blog != nil && (ech || !isPlainHTTPPort(pi.dstPort)) {
				d.blog.recordJudgedLayerTimed("sni", false, time.Since(_t0).Microseconds())
			}
			d.noteConn(a, pi, "-", "ACCEPT", QueueSNI)
			verdictDecided(nf, a, true)
			return 0
		}

		if cacheFound {
			// r49: a complete fresh ClientHello / HTTP request
			// on a cached 5-tuple is a new connection reusing
			// the tuple (or a renegotiation) — judge it on its
			// own name instead of serving the pinned verdict
			// for up to 120s. r50: the same for a split fresh
			// hello/request (first segment incomplete, later
			// segments feeding the probe) — fall through to
			// the probe path below instead of stamping the
			// pinned verdict on segment one. Anything else
			// uses the cache.
			_, _, _, got := freshCandidates(pi)
			if !got && !freshIncompleteStart(pi) && !d.probes.has(key) {
				if cached.blocked {
					d.noteConn(a, pi, "-", "DROP", QueueSNI)
				} else {
					d.noteConn(a, pi, "-", "ACCEPT", QueueSNI)
				}
				verdictDecided(nf, a, !cached.blocked)
				return 0
			}
		}

		// Buffer per flow: a ClientHello / HTTP header block can
		// be split across segments (r47). Dispatch is by payload
		// (r49), not port: TLS on 80/8080 and plain HTTP on
		// 443/8443/alt ports are both judged, and split HTTP
		// headers on alt ports buffer like port 80 always did.
		buf, giveUp := d.probes.appendFlow(key, pi.seq, pi.payload, cfg.SNIReasm)
		if giveUp {
			d.probes.drop(key)
			// The segment in hand may itself carry a complete
			// hello/Host; otherwise ECH IP fallback / fail open
			// (judgeNames with no candidates), with the r49
			// fragment no-pin rule inside.
			if first, extra, ech, got := freshCandidates(pi); got {
				return judgeNames(first, extra, ech)
			}
			return judgeNames("", nil, false)
		}
		if len(buf) > 0 && buf[0] == 0x16 {
			name, extra, st := parseTLSServerNamesState(buf)
			switch st {
			case sniNeedMore:
				if len(buf) < probeMaxBytes {
					verdict(nf, a, true) // wait for the next segment
					return 0
				}
				return judgeNames("", nil, false)
			case sniFound:
				return judgeNames(name, extra, false)
			case sniECH:
				return judgeNames(name, extra, true)
			default: // sniNone: complete hello, no SNI
				return judgeNames("", nil, false)
			}
		}
		if looksHTTPPrefix(buf) {
			name, extra, st := parseHTTPHostsState(buf)
			switch st {
			case httpNeedMore:
				if len(buf) < probeMaxBytes {
					verdict(nf, a, true) // headers incomplete; wait
					return 0
				}
				if name != "" {
					return judgeNames(name, extra, false)
				}
				return judgeNames("", nil, false)
			case httpFound:
				if isDot {
					return judgeNames("", nil, false)
				}
				return judgeNames(name, extra, false)
			default: // httpNone
				return judgeNames("", nil, false)
			}
		}
		// Neither TLS nor HTTP: no name to judge.
		return judgeNames("", nil, false)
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
//
// 只有明确匹配到黑名单才 DROP。
// quicUndecidedTTL bounds how long an undecided QUIC flow (parse
// failure, CRYPTO fragment still pending) is cached allow. The old
// code cached parse failures for the full 120s flow TTL, so one
// undecodable Initial pinned the 5-tuple allow even after a later
// Initial with a blocked SNI arrived on it (fix54r37).
const quicUndecidedTTL = 5 * time.Second

func (d *daemon) handleQUIC(nf *nfqueue.Nfqueue) nfqueue.HookFunc {
	return func(a nfqueue.Attribute) int {
		_t0 := time.Now() // unified timing start at handler entry
		// isQUICExempt, not isExempt: a Box fwmark on an app packet
		// is policy routing, not core egress (see isQUICExempt).
		cfg := d.config() // r47: one snapshot per packet
		if d.isQUICExemptCfg(a, cfg) || a.Payload == nil {
			verdict(nf, a, true)
			return 0
		}
		pi, ok := parsePacket(*a.Payload)
		if !ok || pi.tcp || len(pi.payload) == 0 {
			verdict(nf, a, true)
			return 0
		}
		key := flowKey(pi)
		cached, cacheFound := d.flows.getEntry(key)
		// r49: an Initial is never served from the flow cache.
		// UDP 5-tuples are reused across connections (same socket,
		// same CDN IP, different SNI) and the old cache hit pinned
		// the previous connection's verdict — allow or block —
		// onto the new one for up to 120s. Initials are few per
		// connection, so re-parsing them is bounded; identical
		// retransmits dedupe on the stored name without recount.
		isInitial, isZeroRTT := quicDatagramKinds(pi.payload)
		// r50: standalone 0-RTT is never served from the flow
		// cache either. r49 dropped it only on a cache miss, so
		// early data of a NEW connection reusing an allowed
		// tuple executed unjudged. 0-RTT only exists at
		// connection start; dropping the packet just makes the
		// client retransmit its Initial and resend in 1-RTT on
		// a judged flow. Coalesced Initial+0-RTT is judged by
		// the Initial below.
		if isZeroRTT && !isInitial {
			d.noteConn(a, pi, "-", "DROP", QueueQUIC)
			verdictQUIC(nf, a, false)
			return 0
		}
		if cacheFound && !isInitial {
			if cached.blocked {
				d.noteConn(a, pi, "-", "DROP", QueueQUIC)
			} else {
				d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
			}
			verdictQUIC(nf, a, !cached.blocked)
			return 0
		}
		judge := func(first string, extra []string) int {
			blocked, _, blockedName := d.judgeCandidates(first, extra, pi.dstPort, cfg)
			if cacheFound && len(extra) == 0 && cached.name == first && cached.blocked == blocked {
				d.quicProbeBuf().drop(key)
				d.flows.putNamed(key, blocked, first)
				d.noteConn(a, pi, first, map[bool]string{true: "DROP", false: "ACCEPT"}[blocked], QueueQUIC)
				verdictQUIC(nf, a, !blocked)
				return 0
			}
			if len(extra) == 0 {
				d.learnIPVerdict(pi, first, blocked)
			} else if blocked {
				d.learnIPVerdict(pi, blockedName, true)
			}
			if d.blog != nil {
				d.blog.recordJudgedLayerTimed("quic", blocked, time.Since(_t0).Microseconds())
			}
			d.quicProbeBuf().drop(key)
			storeName := ""
			if len(extra) == 0 {
				storeName = first
			}
			d.flows.putNamed(key, blocked, storeName)
			if blocked {
				if d.blog != nil {
					d.blog.record(blockedName, packetUID(a))
				}
				d.noteConn(a, pi, blockedName, "DROP", QueueQUIC)
				verdictQUIC(nf, a, false)
				return 0
			}
			d.noteConn(a, pi, first, "ACCEPT", QueueQUIC)
			verdictQUIC(nf, a, true)
			return 0
		}
		// echOrAllow: definitive no-SNI (complete hello) — ECH IP
		// fallback, else cache the allow decision for the full TTL.
		echOrAllow := func() int {
			if domain, hit := d.echFallbackBlocked(pi); hit {
				d.quicProbeBuf().drop(key)
				d.flows.put(key, true)
				if d.blog != nil {
					d.blog.recordJudgedLayerTimed("quic", true, time.Since(_t0).Microseconds())
					d.blog.record(domain, packetUID(a))
				}
				d.noteConn(a, pi, domain, "DROP", QueueQUIC)
				verdictQUIC(nf, a, false)
				return 0
			}
			if d.blog != nil {
				d.blog.recordJudgedLayerTimed("quic", false, time.Since(_t0).Microseconds())
			}
			d.quicProbeBuf().drop(key)
			d.flows.put(key, false)
			d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
			verdictQUIC(nf, a, true)
			return 0
		}
		echBlockOnly := func(first string, extra []string) (int, bool) {
			blockedName, hit := d.echOuterBlockedName(first, extra, pi.dstPort, cfg)
			if !hit {
				return 0, false
			}
			d.quicProbeBuf().drop(key)
			d.flows.put(key, true)
			if d.blog != nil {
				d.blog.recordJudgedLayerTimed("quic", true, time.Since(_t0).Microseconds())
				d.blog.record(blockedName, packetUID(a))
			}
			d.noteConn(a, pi, blockedName, "DROP", QueueQUIC)
			verdictQUIC(nf, a, false)
			return 0, true
		}
		sni, extra, segs, err := ParseInitialCryptoAll(pi.payload)
		if err == nil {
			return judge(sni, extra)
		}
		if errors.Is(err, ErrECH) { // r48: outer name block-only, no learn
			if rc, hit := echBlockOnly(sni, extra); hit {
				return rc
			}
			return echOrAllow()
		}
		if len(segs) > 0 {
			// Initial decrypted but hello incomplete or SNI-less:
			// merge CRYPTO segments across packets (fix54r37).
			hello := d.quicProbeBuf().add(key, segs)
			if sni2, extra2, err2 := sniCandidatesFromClientHello(hello); err2 == nil {
				return judge(sni2, extra2)
			} else if errors.Is(err2, ErrECH) { // r48 block-only
				if rc, hit := echBlockOnly(sni2, extra2); hit {
					return rc
				}
				return echOrAllow()
			}
			if clientHelloComplete(hello) {
				return echOrAllow() // complete, definitively no SNI
			}
			// Fragment pending: accept this packet, cache nothing
			// long — the next Initial may complete the hello.
			d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
			verdictQUIC(nf, a, true)
			return 0
		}
		// No Initial decoded (short header / decrypt fail / not
		// QUIC). If a CRYPTO probe is pending for this flow, the
		// handshake is still in flight: accept without caching so
		// the completing Initial still gets judged.
		if d.quicProbeBuf().has(key) {
			d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
			verdictQUIC(nf, a, true)
			return 0
		}
		if domain, hit := d.echFallbackBlocked(pi); hit {
			d.flows.put(key, true)
			if d.blog != nil {
				d.blog.recordJudgedLayerTimed("quic", true, time.Since(_t0).Microseconds())
				d.blog.record(domain, packetUID(a))
			}
			d.noteConn(a, pi, domain, "DROP", QueueQUIC)
			verdictQUIC(nf, a, false)
			return 0
		}
		// r47: a long-header packet is handshake-phase (Initial /
		// Retry / Handshake / 0-RTT, incl. unknown-version and
		// decrypt-failed Initials). Pinning the flow allow for
		// quicUndecidedTTL here let the completing Initial — e.g.
		// the post-Retry Initial with a fresh DCID, or a
		// retransmit after a coalesced packet we could not read —
		// sail through on the flow cache unjudged. Handshake
		// packets are few and bounded, so accept this one with no
		// cache and no judged count (like SNI needMore: not a
		// decision yet, counting it would dilute the denominator
		// per retransmit). The ECH IP fallback above already had
		// its chance to block. Short-header packets are the
		// established-flow flood risk and keep the r37 behaviour:
		// counted once, short-TTL cached.
		if len(pi.payload) > 0 && pi.payload[0]&0x80 != 0 {
			d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
			verdictQUIC(nf, a, true)
			return 0
		}
		// Parse failure is still a judged fail-open decision (panel
		// denominator), but only short-TTL cached (fix54r37).
		if d.blog != nil {
			d.blog.recordJudgedLayerTimed("quic", false, time.Since(_t0).Microseconds())
		}
		d.flows.putTTL(key, false, quicUndecidedTTL)
		d.noteConn(a, pi, "-", "ACCEPT", QueueQUIC)
		verdictQUIC(nf, a, true)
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
	// r43: CONN_LOG off (default) must cost nothing on the packet
	// path — previously pi.dst.String() allocated per packet anyway.
	if d.connLog == nil || !d.connLog.enabledFast.Load() {
		return
	}
	sni := name
	if sni == "" {
		sni = "-"
	}
	d.connLog.log(packetUID(a), pi.dst.String(), pi.dstPort, sni, verdict, int(queue))
}

// flowKey builds the flow-table key: raw address bytes + ports +
// "/family/proto" suffix. r47: the old version formatted both IPs
// with net.IP.String, three strconv.Itoa and a strings.Builder —
// 5 allocs / ~270ns (v6 ~390ns) on every SNI/QUIC packet. The key
// is internal only (flow/probe maps), so binary form is fine; the
// readable suffix stays for tests/log greps. Address bytes are
// normalised to 4 (v4) or 16 (v6) so a 16-byte v4 representation
// keys identically to the 4-byte form parsePacket produces.
func flowKey(pi pktInfo) string {
	var buf [16 + 2 + 16 + 2 + 8]byte
	n := 0
	n += copy(buf[n:], ipKeyBytes(pi.src))
	buf[n] = byte(pi.srcPort >> 8)
	buf[n+1] = byte(pi.srcPort)
	n += 2
	n += copy(buf[n:], ipKeyBytes(pi.dst))
	buf[n] = byte(pi.dstPort >> 8)
	buf[n+1] = byte(pi.dstPort)
	n += 2
	proto := int(pi.proto)
	if proto == 0 { // fix54r3: defensive fallback if parse left it unset
		if pi.tcp {
			proto = 6
		} else {
			proto = 17
		}
	}
	// "/4/6" | "/4/17" | "/6/6" | "/6/17"
	buf[n] = '/'
	buf[n+1] = byte('0' + pi.family)
	buf[n+2] = '/'
	n += 3
	if proto >= 10 {
		buf[n] = byte('0' + proto/10)
		n++
	}
	buf[n] = byte('0' + proto%10)
	n++
	return string(buf[:n])
}

func ipKeyBytes(ip net.IP) []byte {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

// packetShard hashes a queued packet to its worker shard (r47,
// see openQueue). FNV-1a over the flow tuple; DNS/UDP also mixes
// the DNS header+qname so queries from one socket spread out.
// Unparseable packets shard to 0 — handlers fail them open anyway.
func packetShard(a nfqueue.Attribute, queue uint16) uint32 {
	if a.Payload == nil {
		return 0
	}
	pi, ok := parsePacket(*a.Payload)
	if !ok {
		return 0
	}
	h := uint32(2166136261)
	mix := func(b []byte) {
		for _, c := range b {
			h ^= uint32(c)
			h *= 16777619
		}
	}
	mix(pi.src)
	mix(pi.dst)
	var pb [5]byte
	pb[0] = pi.proto
	pb[1] = byte(pi.srcPort >> 8)
	pb[2] = byte(pi.srcPort)
	pb[3] = byte(pi.dstPort >> 8)
	pb[4] = byte(pi.dstPort)
	mix(pb[:])
	if queue == QueueDNS && !pi.tcp && len(pi.payload) > 12 {
		n := len(pi.payload)
		if n > 76 {
			n = 76 // id + flags + qname head: retransmits hash alike
		}
		mix(pi.payload[:n])
	}
	return h
}

// openQueue opens one NFQUEUE socket and registers the hook.
// fix54r3: registration is SYNCHRONOUS — RegisterWithErrorFunc binds
// the queue before returning (only the receive loop is spawned), so
// a bind failure is returned to run(), which exits non-zero and
// clears its rules instead of假活 with rules pointing at a dead
// queue. onFatal is invoked if the receive loop later dies on a
// fatal error, for the same reason.
func openQueue(num uint16, handler func(*nfqueue.Nfqueue) nfqueue.HookFunc, ctx context.Context, onFatal func()) (*nfqueue.Nfqueue, error) {
	// r43: copy only what judgement needs per queue — DNS query and
	// QUIC Initial are small; only SNI may carry a large ClientHello.
	// Less netlink copy = less first-packet latency under burst.
	maxPkt := uint32(16384)
	switch num {
	case QueueDNS:
		maxPkt = 4096
	case QueueQUIC:
		maxPkt = 8192
	}
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      num,
		MaxQueueLen:  8192, // r41: burst headroom, fail-open on overflow
		MaxPacketLen: maxPkt,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen | nfqueue.NfQaCfgFlagUIDGid,
	})
	if err != nil {
		return nil, err
	}
	// fix54r3: enlarge the netlink receive buffer so bursts do not
	// turn into ENOBUFS packet loss. go-nfqueue v1.3.2's Config has
	// no rcvbuf field, but Nfqueue.Con is exported and
	// netlink.Conn.SetReadBuffer sets SO_RCVBUF. Best-effort: the
	// kernel caps it at net.core.rmem_max; failure only logs.
	if nf.Con != nil {
		if err := nf.Con.SetReadBuffer(4 << 20); err != nil {
			logf("queue %d: set rcvbuf failed (continuing): %v", num, err)
		}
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
	qeh.onFatal = onFatal // fix54r3
	judge := handler(nf)
	// Worker pools (r42 DNS, r47 SNI/QUIC): go-nfqueue calls the
	// hook sequentially from its receive loop, so judging inline
	// head-of-line blocks every queued packet behind one slow
	// verdict (QUIC Initial decrypt ~8us, wildcard-heavy Blocked,
	// counting-lock contention) — first-packet latency under a
	// connection burst is exactly that queue. Workers verdict
	// concurrently (netlink Send is goroutine-safe).
	//
	// Sharding is what makes SNI/QUIC parallelisation safe: the
	// shard key is the flow tuple, enqueue happens on the single
	// receive goroutine, so packets of one flow are judged in
	// arrival order by one worker — probe-buffer reassembly,
	// flow-cache and connmark ordering per flow are unchanged.
	// Different flows reorder freely; verdicts are per-packet.
	// DNS/UDP additionally mixes the transaction id + qname into
	// the shard so one resolver socket's queries still spread
	// across workers (retransmits of one query stay together);
	// DNS/TCP shards by tuple alone, preserving stream order.
	//
	// A full shard fails open immediately (plain ACCEPT, no
	// connmark) instead of adding queueing delay; the kernel side
	// is likewise --queue-bypass + NfQaCfgFlagFailOpen. Payloads
	// are copied into pooled buffers (the attribute slice is only
	// valid for the hook call); handlers use them synchronously,
	// so the buffer recycles as soon as judging returns.
	workers, shardCap := 2, 512
	if num == QueueDNS {
		workers, shardCap = 4, 512 // r42 total headroom 2048 kept
	}
	type job struct {
		a   nfqueue.Attribute
		buf *[]byte
	}
	shards := make([]chan job, workers)
	for i := range shards {
		shards[i] = make(chan job, shardCap)
	}
	bufPool := &sync.Pool{New: func() interface{} {
		b := make([]byte, 0, maxPkt)
		return &b
	}}
	where := fmt.Sprintf("queue %d handler", num)
	for i := range shards {
		go func(jobs chan job) {
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-jobs:
					guardPacket(nf, j.a, where, judge)
					if j.buf != nil {
						*j.buf = (*j.buf)[:0]
						bufPool.Put(j.buf)
					}
				}
			}
		}(shards[i])
	}
	hook := func(a nfqueue.Attribute) int {
		var buf *[]byte
		if a.Payload != nil {
			buf = bufPool.Get().(*[]byte)
			*buf = append((*buf)[:0], (*a.Payload)...)
			a.Payload = buf
		}
		shard := shards[packetShard(a, num)%uint32(workers)]
		select {
		case shard <- job{a: a, buf: buf}:
		default:
			if buf != nil {
				*buf = (*buf)[:0]
				bufPool.Put(buf)
			}
			// Pool full: fail open, no added lag. Identical-message
			// suppression keeps this to one line a minute.
			logf("queue %d worker pool full: packet failed open", num)
			verdict(nf, a, true)
		}
		return 0
	}
	wrapped := func(a nfqueue.Attribute) int {
		qeh.recovered()
		return guardPacket(nf, a, where, hook)
	}
	if err := nf.RegisterWithErrorFunc(ctx, wrapped, qeh.handle); err != nil {
		_ = nf.Close()
		return nil, err
	}
	return nf, nil
}

// syncSwitches folds a freshly loaded config into the daemon's live
// switch state: LOGGING takes effect immediately, and the filter
// fields are swapped in atomically (fix54r3). It reports whether
// anything rule-relevant changed — the caller must then re-apply
// the iptables rules (and refresh exemptions) so the new positions
// take effect. Called only from the maintenance goroutine.
// DOH_WATCH / SNI_REASM / observe / conn-log are read live by the
// handlers, so they update without counting as a filter change.
// fix54r3: DNSCaptureRoot (DNS_CAPTURE_ROOT, config.go) counts as a
// filter change, and ProxyUIDs/ProxyPkgs/ProxyMarks hot-reload too —
// previously editing PROXY_* in the config did nothing until a
// daemon restart, while the panel implied it had applied.
func (d *daemon) syncSwitches(nc Config) (filtersChanged bool) {
	if nc.Logging != loggingOn.Load() {
		if nc.Logging {
			loggingOn.Store(true)
			logf("logging enabled")
		} else {
			logf("logging disabled") // fix54r3: last line before silence
			loggingOn.Store(false)
		}
	}
	old := d.config()
	next := old
	next.Logging = nc.Logging
	next.DOHWatch = nc.DOHWatch
	next.SNIReasm = nc.SNIReasm
	observeChanged := nc.BlockObserve != old.BlockObserve ||
		nc.BlockObserveKeep != old.BlockObserveKeep ||
		nc.BlockObserveUID != old.BlockObserveUID
	next.BlockObserve = nc.BlockObserve
	next.BlockObserveKeep = nc.BlockObserveKeep
	next.BlockObserveUID = nc.BlockObserveUID
	connChanged := nc.ConnLog != old.ConnLog ||
		nc.ConnLogKeep != old.ConnLogKeep ||
		nc.ConnLogMax != old.ConnLogMax
	next.ConnLog = nc.ConnLog
	next.ConnLogKeep = nc.ConnLogKeep
	next.ConnLogMax = nc.ConnLogMax
	filtersChanged = nc.DNSFilter != old.DNSFilter ||
		nc.SNIFilter != old.SNIFilter ||
		nc.QUICFilter != old.QUICFilter ||
		nc.DOTFilter != old.DOTFilter ||
		nc.DOHFilter != old.DOHFilter ||
		nc.QUICMode != old.QUICMode ||
		nc.DNSCaptureRoot != old.DNSCaptureRoot || // fix54r3
		!equalStringSlices(nc.QUICExemptPkgs, old.QUICExemptPkgs) ||
		!equalIntSlices(nc.ProxyUIDs, old.ProxyUIDs) || // fix54r3
		!equalStringSlices(nc.ProxyPkgs, old.ProxyPkgs) || // fix54r3
		!equalUint32Slices(nc.ProxyMarks, old.ProxyMarks) // fix54r3
	next.DNSFilter = nc.DNSFilter
	next.SNIFilter = nc.SNIFilter
	next.QUICFilter = nc.QUICFilter
	next.DOTFilter = nc.DOTFilter
	next.DOHFilter = nc.DOHFilter
	next.QUICMode = nc.QUICMode
	next.DNSCaptureRoot = nc.DNSCaptureRoot // fix54r3
	next.QUICExemptPkgs = nc.QUICExemptPkgs
	next.ProxyUIDs = nc.ProxyUIDs   // fix54r3
	next.ProxyPkgs = nc.ProxyPkgs   // fix54r3
	next.ProxyMarks = nc.ProxyMarks // fix54r3
	next.IPBLKMode = nc.IPBLKMode   // fix54r4: eBPF backend gate
	d.setConfig(next)
	if observeChanged && d.blog != nil {
		d.blog.setObserve(next.BlockObserve, next.BlockObserveKeep, next.BlockObserveUID)
	}
	if connChanged && d.connLog != nil {
		d.connLog.setConnLog(next.ConnLog, next.ConnLogKeep, next.ConnLogMax)
	}
	return filtersChanged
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

// fix54r3: ProxyUIDs/ProxyMarks comparison for syncSwitches.
func equalIntSlices(a, b []int) bool {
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

func equalUint32Slices(a, b []uint32) bool {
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

// fileSig is the mtime+size signature hot reload keys on (fix54r3).
// mtime alone misses same-timestamp rewrites on coarse filesystems;
// size alone misses same-size edits; together they catch both.
type fileSig struct {
	exists bool
	mod    time.Time
	size   int64
}

func statSig(path string) fileSig {
	if st, err := os.Stat(path); err == nil {
		return fileSig{exists: true, mod: st.ModTime(), size: st.Size()}
	}
	return fileSig{}
}

func (a fileSig) equal(b fileSig) bool {
	return a.exists == b.exists && a.size == b.size && a.mod.Equal(b.mod)
}

// loadConfigHot returns the config a maintenance tick should fold
// in. fix54r3:
//   - unchanged mtime+size: return the live config (no re-read);
//   - file disappeared after being seen: keep the running switches
//     and warn once — loadConfig's defaults would silently flip
//     filters/logging back on;
//   - changed: load, then re-stat; if the file moved under the load
//     (torn write), keep the old config and retry next tick instead
//     of folding in a half-written file.
func (d *daemon) loadConfigHot(dir string) Config {
	path := filepath.Join(dir, "config")
	sig := statSig(path)
	if d.cfgSigInit && sig.equal(d.cfgSig) {
		return d.config()
	}
	if !sig.exists {
		if d.cfgSigInit && d.cfgSig.exists && !d.cfgWarned {
			d.cfgWarned = true
			logf("warning: config file disappeared — keeping running switches")
		}
		if d.cfgSigInit {
			return d.config()
		}
		// Never seen (fresh/test daemon, no config file): defaults,
		// matching loadConfig's absent-file behaviour.
		d.cfgSig, d.cfgSigInit = sig, true
		return loadConfig(path)
	}
	for attempt := 0; attempt < 3; attempt++ {
		nc := loadConfig(path)
		after := statSig(path)
		if after.equal(sig) {
			d.cfgSig, d.cfgSigInit, d.cfgWarned = sig, true, false
			return nc
		}
		sig = after
		if !sig.exists {
			return d.config()
		}
	}
	// Still moving: do not update cfgSig, next tick retries.
	logf("warning: config file changing under load — keeping running switches this tick")
	return d.config()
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
	if !enabledExitWanted(d.config().Enabled, nc.Enabled) { // fix54r3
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

// fastTick is the ~2s maintenance beat: config-driven switches, plus
// (fix54r7) small-list hot-reload so allow/block edits land in ~2s.
// A filter change re-applies the rules with the current exemptions —
// applyRules rebuilds the whole chain from the new config, so turning
// QUIC off really removes the UDP 443 DROP rule (no stale leftovers),
// and turning a filter on starts routing its traffic to the (already
// open) queue.
func (d *daemon) logFilterChange(cfg Config) {
	logf("filter switches changed: dns=%v sni=%v quic=%v dot=%v doh=%v quic_mode=%d dns_capture_root=%v proxy_uids=%v proxy_pkgs=%v proxy_marks=%v (rules re-applied)", // fix54r3
		cfg.DNSFilter, cfg.SNIFilter, cfg.QUICFilter, cfg.DOTFilter, cfg.DOHFilter, cfg.QUICMode, cfg.DNSCaptureRoot, cfg.ProxyUIDs, cfg.ProxyPkgs, cfg.ProxyMarks)
}

// flushConnmarkCache drops conntrack entries stamped with our verdict
// marks so a list reload (new safety/allow) takes effect on existing
// connections immediately instead of waiting for conntrack expiry
// (fix54r13). Best-effort: no conntrack tool -> log once, flow table
// clear still applies to new decisions.
func (d *daemon) flushConnmarkCache() {
	for _, m := range []uint32{ConnMarkAllow, ConnMarkBlock} {
		_ = execRun("conntrack", "-D", "--mark", strconv.FormatUint(uint64(m), 10)+"/4294967295")
	}
}

func (d *daemon) fastTick(dir string) {
	nc := d.loadConfigHot(dir) // fix54r3: mtime+size, re-stat, keep-on-vanish
	if d.noteEnabled(nc) {
		return
	}
	// fix54r7: small lists (user white/block, safety, doh hosts,
	// temp_allow) reload on the fast tick; a reload.trigger written
	// by adblock.sh allow/temp-allow/save forces the re-read. The
	// big cloud lists stay on slowTick and are not re-parsed here.
	if d.lists != nil && d.lists.ReloadSmallIfChanged(d.lists.ConsumeReloadTrigger()) {
		d.clearDecisionCaches() // fix54r37: flows+probes+connmark
		_, _, ub, uw, sc := d.lists.Counts()
		logf("small lists reloaded: user_block=%d user_white=%d safety=%d safety_wild=%d", ub, uw, sc, d.lists.SafetyWildCount())
		writeCountsAtomic(dir, d.lists)
	}
	if d.syncSwitches(nc) {
		cfg := d.config()
		// fix54r3: refresh exemptions too — a ProxyUIDs/ProxyPkgs
		// change must reach the rules, not just the stored config.
		applyRules(cfg, d.refreshExempt(), d.bpPresent.Load())
		// fix54r37: decisions made under the old switches (flow
		// table, probe buffers, kernel connmarks) must not revive.
		d.clearDecisionCaches()
		d.logFilterChange(cfg)
	}
	// doh_nets.txt is read at rule-build time, not by the list
	// hot-reload: a changed signature means the CIDR set changed, so
	// re-apply even when no switch flipped (manual edits and doh-check
	// saves both land here within ~2s). fix54r3: signature is
	// mtime+size; a vanished file keeps the old CIDR rules and warns
	// once instead of silently dropping them; after applying, the
	// file is re-stat'ed and a mid-apply change retries next tick.
	sig := statSig(filepath.Join(dir, "doh_nets.txt"))
	switch {
	case !sig.exists && d.dohNetsSeen:
		if !d.dohNetsWarned {
			d.dohNetsWarned = true
			logf("warning: doh_nets.txt disappeared — keeping previous DoH CIDR rules")
		}
	case sig.exists && !sig.equal(d.dohNetsSig):
		d.dohNetsSeen, d.dohNetsWarned = true, false
		if d.config().DOHFilter {
			applyRules(d.config(), d.currentExemptUIDs(), d.bpPresent.Load())
			d.clearDecisionCaches() // fix54r37
			logf("doh_nets.txt changed, rules re-applied")
			if after := statSig(filepath.Join(dir, "doh_nets.txt")); after.equal(sig) {
				d.dohNetsSig = sig
			}
		} else {
			d.dohNetsSig = sig
		}
	case sig.exists:
		d.dohNetsSeen = true
	}
}

// writeCountsAtomic persists list sizes to counts.env atomically
// (tmp+rename, tmp name carries the pid). fix54r3: ListManager.
// writeCounts (list.go) wrote the file in place, so a panel read
// mid-write could see a torn counts.env; main-side callers use this
// instead. Same body format as list.go.
func writeCountsAtomic(dir string, lm *ListManager) {
	bc, wc, ub, uw, sc := lm.Counts()
	wb, wa := lm.WildCounts()
	body := fmt.Sprintf("block=%d\nallow=%d\nuser_block=%d\nuser_white=%d\nsafety=%d\nwild_block=%d\nwild_allow=%d\ndoh=%d\nupdated=%d\n",
		bc, wc, ub, uw, sc, wb, wa, lm.DohCounts(), time.Now().Unix())
	path := filepath.Join(dir, "counts.env")
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, []byte(body), 0644); err == nil {
		_ = os.Rename(tmp, path)
	}
}

// slowTick is the ~15s maintenance beat: the same switch sync as the
// fast tick, plus list hot-reload, BoxProxy presence following and
// stats flushing. Rule re-application is
// merged: at most one applyRules per tick, however many inputs changed.
func (d *daemon) slowTick(dir string) {
	nc := d.loadConfigHot(dir) // fix54r3
	if d.noteEnabled(nc) {
		return
	}
	filtersChanged := d.syncSwitches(nc)
	d.ebpfSync(dir, nc) // fix54r4: eBPF IP-block backend reconcile
	if d.lists.ReloadIfChanged() {
		d.clearDecisionCaches() // fix54r37
		bc, wc, _, _, sc := d.lists.Counts()
		wb, ww := d.lists.WildCounts()
		logf("lists reloaded: rules=%d whitelist=%d safety=%d safety_wild=%d wild_block=%d wild_allow=%d", bc, wc, sc, d.lists.SafetyWildCount(), wb, ww)
		writeCountsAtomic(dir, d.lists) // fix54r3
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
	before := len(d.currentExemptUIDs()) // fix54r3: locked snapshot
	uids := d.refreshExempt()
	if filtersChanged || presenceChanged || len(uids) != before {
		cfg := d.config()
		applyRules(cfg, uids, d.bpPresent.Load())
		d.clearDecisionCaches() // fix54r37: switch/presence/exemption change
		if filtersChanged {
			d.logFilterChange(cfg)
		} else if !presenceChanged {
			logf("proxy uid exemptions refreshed: %v", uids)
		}
	}
	d.flows.cleanupExpired()
	d.probes.sweep(time.Now())
	d.quicProbeBuf().sweep(time.Now())                   // fix54r37
	d.dnsProbeBuf().sweep(time.Now())                    // r49
	if d.ipVerdicts().reloadIfChanged(dir, time.Now()) { // fix55-taskB
		b, a := d.ipVerdicts().counts()
		logf("ip verdict cache reloaded: block_ips=%d allow_ips=%d", b, a)
	}
	// Chain self-heal (§12): a daemon started by post-fs-data.sh may
	// have run before netfilter was ready, leaving it "running but
	// filtering nothing". If the OUTPUT jump is gone on any present
	// iptables binary, re-apply the rules. The log line is throttled
	// to one per 10 minutes so a permanently unhookable family does
	// not spam daemon.log.
	if !d.chainHooked() {
		applyRules(d.config(), d.currentExemptUIDs(), d.bpPresent.Load())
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
func (d *daemon) chainHooked() bool { // fix54r3: live config, not a re-read
	bins := iptablesBins()
	if len(bins) == 0 {
		return false
	}
	cfg := d.config()
	// r47: the OUTPUT jumps alone do not prove filtering — a chain
	// flushed externally (another module, a vendor netd reset)
	// keeps its jump and silently passes everything, and the old
	// check called that healthy forever. Also probe one NFQUEUE
	// rule per enabled layer; any miss re-applies the full rules.
	// Cost is a few iptables -C execs per slow tick.
	queueRule := func(proto string, port uint16, queue int) []string {
		return []string{"-w", "-t", "mangle", "-C", ChainName,
			"-p", proto, "--dport", strconv.Itoa(int(port)),
			"-j", "NFQUEUE", "--queue-num", strconv.Itoa(queue), "--queue-bypass"}
	}
	for _, bin := range bins {
		if runCmd(bin, hookCheckCommand()) != nil {
			return false
		}
		if cfg.DNSFilter && runCmd(bin, queueRule("udp", 53, QueueDNS)) != nil {
			return false
		}
		if cfg.SNIFilter && runCmd(bin, queueRule("tcp", 443, QueueSNI)) != nil {
			return false
		}
		if cfg.DOTFilter && runCmd(bin, queueRule("tcp", dotPort, QueueSNI)) != nil {
			return false
		}
		if needReject(cfg) && runCmd(bin, rejectHookCheckCommand()) != nil {
			return false
		}
		if cfg.QUICMode == 2 {
			rule := []string{"-w", "-t", "filter", "-C", RejectChainName,
				"-p", "udp", "--dport", "443",
				"-j", "NFQUEUE", "--queue-num", strconv.Itoa(QueueQUIC), "--queue-bypass"}
			if runCmd(bin, rule) != nil {
				return false
			}
		}
		if cfg.QUICMode == 1 {
			rule := []string{"-w", "-t", "filter", "-C", RejectChainName,
				"-p", "udp", "--dport", "443", "-j", "REJECT"}
			if runCmd(bin, rule) != nil {
				return false
			}
		}
	}
	return true
}

// acquireDaemonLock takes the singleton flock in the data dir.
// fix54r3: held for the process lifetime (closing the file releases
// it, including on SIGKILL). A second instance fails here BEFORE
// touching rules or the pidfile, so it can never clear the first
// instance's chains or delete its pidfile on the way out.
func acquireDaemonLock(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "daemon.lock"), os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	// Diagnostic only; identity is the flock, not this content.
	_ = f.Truncate(0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	return f, nil
}

func run() int {
	// Before loadConfig: its warnings are logf lines, and every
	// daemon.log timestamp must be phone-local from the first
	// line (see timezone.go — the old late call mixed UTC and
	// local lines in one segment).
	initTimezone()
	dir := dataDir()
	cfg := loadConfig(filepath.Join(dir, "config"))
	loggingOn.Store(cfg.Logging)
	if !cfg.Enabled {
		logf("ENABLED=0, not starting")
		return 0
	}
	// fix54r3: singleton first — before version gate, pidfile, rules.
	lockFile, err := acquireDaemonLock(dir)
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			logf("another nora-adblockd instance holds the lock in %s — refusing to start (not touching its rules/pidfile)", dir)
		} else {
			logf("cannot acquire daemon lock in %s: %v — refusing to start", dir, err)
		}
		return 4
	}
	defer lockFile.Close() // fix54r3: releases the flock on exit
	warnBadDoHNets()       // startup warning even when DOH_FILTER=0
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
	// fix54r3: no placeholder starttime — if /proc will not tell us
	// who we are, stop/status could never verify identity, so fail
	// the start instead of writing an unverifiable pidfile. A failed
	// pidfile write likewise exits non-zero (panel would otherwise
	// report "stopped" for a filtering daemon it cannot stop).
	start := procStart(os.Getpid())
	if !validStarttime(start) {
		logf("cannot read own starttime from /proc — refusing to start with an unverifiable pidfile")
		return 5
	}
	pidBody := pidFileBody(os.Getpid(), start, daemonVersion)
	pidTmp := fmt.Sprintf("%s.tmp.%d", pidPath, os.Getpid())
	if err := os.WriteFile(pidTmp, []byte(pidBody), 0644); err != nil {
		logf("write pidfile failed: %v — refusing to start", err)
		return 5
	}
	if err := os.Rename(pidTmp, pidPath); err != nil {
		_ = os.Remove(pidTmp)
		logf("write pidfile failed: %v — refusing to start", err)
		return 5
	}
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
	quit := make(chan struct{})
	var quitOnce sync.Once
	d := &daemon{
		lists:      NewListManager(dir),
		blog:       newBlockLog(dir),
		dohLog:     newDoHRecorder(dir),
		connLog:    newConnLogger(cfg.ConnLog, cfg.ConnLogKeep, cfg.ConnLogMax),
		flows:      newFlowTable(),
		probes:     newProbeBuffer(),
		quicProbes: newQUICProbeBuffer(),
		dnsProbes:  newDNSTCPBuffer(), // r49
		// fix54r3: seed hot-reload signatures from startup state.
		cfgSig:     statSig(filepath.Join(dir, "config")),
		cfgSigInit: true,
		dohNetsSig: statSig(filepath.Join(dir, "doh_nets.txt")),
		requestStop: func() {
			quitOnce.Do(func() { close(quit) })
		},
	}
	d.setConfig(cfg) // fix54r3
	d.dohNetsSeen = d.dohNetsSig.exists
	d.lists.ReloadIfChanged()
	d.ipVerdicts().reloadIfChanged(dir, time.Now()) // fix55-taskB
	writeCountsAtomic(dir, d.lists)                 // fix54r3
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
	logf("started: version=%s rules=%d whitelist=%d safety=%d safety_wild=%d wild_block=%d wild_allow=%d doh=%d exempt_uids=%v marks=%v dns=%v sni=%v quic=%v dot=%v doh_filter=%v doh_watch=%v sni_reasm=%v quic_mode=%d dns_capture_root=%v logging=%v cloud_rules=%v cloud_auto=%v cloud_interval_h=%d boxproxy=%s exemptions=%s", daemonVersion, bc, wc, sc, d.lists.SafetyWildCount(), wb, ww, d.lists.DohCounts(), uids, cfg.ProxyMarks, cfg.DNSFilter, cfg.SNIFilter, cfg.QUICFilter, cfg.DOTFilter, cfg.DOHFilter, cfg.DOHWatch, cfg.SNIReasm, cfg.QUICMode, cfg.DNSCaptureRoot, cfg.Logging, cfg.CloudRules, cfg.CloudAuto, cfg.CloudIntervalHours, boxProxyWord(present), exemptionsWord(present))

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
		nf, err := openQueue(q.num, q.handler, ctx, func() {
			// fix54r3: a queue receive loop died fatally — exit
			// through the normal shutdown (clear rules) instead
			// of假活 with rules pointing at a dead queue.
			logf("queue %d receive loop died — daemon stopping", q.num)
			d.requestStop()
		})
		if err != nil {
			// fix54r3: registration failure exits non-zero and
			// clears the rules this process installed.
			logf("open %s queue failed: %v — exiting, clearing rules", q.name, err)
			cancel()
			for _, q := range queues {
				q.Close()
			}
			clearRules()
			return 1
		}
		queues = append(queues, nf)
	}
	// NOTE: no defer cancel() / defer queues.Close() here — the shutdown
	// sequence after the wait below runs them explicitly, in order.

	// fix54r4: reconcile the eBPF IP-block backend once at startup
	// (slowTick keeps it reconciled after that), so a daemon restart
	// does not leave a 15s window with backend=ebpf unattached.
	d.ebpfSync(dir, cfg)

	// maintenance: a fast tick (~2s) picks up config switch changes
	// (LOGGING state, and the DNS/SNI/QUIC filter triple — a
	// filter change re-applies the iptables rules in place, no restart)
	// and small-list edits (fix54r7); a slow tick (~15s) does the
	// heavier periodic work (big cloud list hot-reload, BoxProxy
	// re-detection, stats flush). Both run in one goroutine, so
	// the two paths never race each other.
	maintDone := make(chan struct{})
	go func() {
		defer close(maintDone)
		fast := time.NewTicker(2 * time.Second)
		slow := time.NewTicker(15 * time.Second)
		defer fast.Stop()
		defer slow.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-fast.C:
				guardTick("fastTick", func() { d.fastTick(dir) }) // r47
			case <-slow.C:
				guardTick("slowTick", func() { d.slowTick(dir) }) // r47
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
	// fix54r37: also WAIT for a tick already in flight to finish
	// before clearing rules (deferred clearRules at return): a tick
	// mid-applyRules used to re-install chains after the clear,
	// resurrecting filtering under a stopped daemon. Bounded wait:
	// a wedged tick must not hang the total switch forever.
	cancel()
	if !waitMaintenance(maintDone, 30*time.Second) {
		logf("maintenance tick did not exit within 30s — clearing rules anyway")
	}
	for _, q := range queues {
		q.Close()
	}
	d.ebpfShutdown(dir) // fix54r4: explicit detach (fd close alone would not)
	bc, wc, _, _, _ = d.lists.Counts()
	d.blog.flush(bc, wc)
	return 0
}

// waitMaintenance waits for the maintenance goroutine to exit
// (fix54r37), bounded by timeout.
func waitMaintenance(done <-chan struct{}, timeout time.Duration) bool {
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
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

// validStarttime reports whether a pidfile starttime is a real
// /proc starttime, not a placeholder. fix54r3: "" and "0" (and any
// non-numeric junk) never verify identity.
func validStarttime(s string) bool {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return err == nil && n > 0
}

// argv0IsDaemon reports whether a /proc cmdline's argv[0] basename is
// exactly nora-adblockd. fix54r3: the old substring check matched
// any process merely MENTIONING the name (an editor with the log
// open, a shell running a script path containing it).
func argv0IsDaemon(cmdline []byte) bool {
	argv0 := string(cmdline)
	if i := strings.IndexByte(argv0, 0); i >= 0 {
		argv0 = argv0[:i]
	}
	return filepath.Base(strings.TrimSpace(argv0)) == "nora-adblockd"
}

// ownedDaemonFields is the pure identity check (fix54r3): argv0 must
// be our binary, the pidfile must name this pid, and its starttime
// must be a real (non-placeholder) value equal to the process's
// actual starttime — a reused PID cannot share it.
func ownedDaemonFields(pid int, cmdline []byte, pidFields []string, actualStart string) bool {
	if pid <= 0 || !argv0IsDaemon(cmdline) {
		return false
	}
	if len(pidFields) < 2 || pidFields[0] != strconv.Itoa(pid) {
		return false
	}
	return validStarttime(pidFields[1]) && pidFields[1] == actualStart
}

// ownedDaemon reports whether pid is really our daemon (see
// ownedDaemonFields). fix54r3: a missing/unreadable pidfile no
// longer verifies on cmdline alone.
func ownedDaemon(pid int) bool {
	if pid <= 0 {
		return false
	}
	cmd, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dataDir(), "daemon.pid"))
	if err != nil {
		return false
	}
	return ownedDaemonFields(pid, cmd, strings.Fields(string(b)), procStart(pid))
}

// pidLooksLikeDaemon reports whether pid's argv0 is our binary even
// though full identity (starttime) could not be verified. fix54r3:
// stop() must not delete such a pidfile or clear rules under a
// possibly-live daemon and then claim success.
func pidLooksLikeDaemon(pid int) bool {
	if pid <= 0 {
		return false
	}
	cmd, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	return err == nil && argv0IsDaemon(cmd)
}

// processAlive reports whether pid is a live (non-zombie) process.
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat")); err == nil {
		if i := strings.LastIndex(string(b), ")"); i >= 0 {
			if f := strings.Fields(string(b)[i+1:]); len(f) >= 1 {
				return f[0] != "Z" && f[0] != "X"
			}
		}
		return true
	}
	return syscall.Kill(pid, 0) == nil
}

// waitProcessGone polls until pid disappears or timeout elapses.
func waitProcessGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !processAlive(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return !processAlive(pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// stop guarantees the daemon is stopped. fix54r3: SIGTERM, wait,
// SIGKILL on timeout, then verify BOTH the process is gone and the
// chains/jumps are gone; anything unverified returns non-zero
// instead of the old unconditional success.
func stop() int {
	pid := readPid()
	if ownedDaemon(pid) {
		// Signal first, wait for the daemon to exit cleanly (it
		// flushes stats and clears the rules itself on SIGTERM);
		// only then clear the rules as a fallback.
		_ = syscall.Kill(pid, syscall.SIGTERM)
		if !waitProcessGone(pid, 5*time.Second) {
			fmt.Printf("nora-adblockd: pid %d ignored SIGTERM, sending SIGKILL\n", pid)
			_ = syscall.Kill(pid, syscall.SIGKILL)
			if !waitProcessGone(pid, 3*time.Second) {
				fmt.Printf("nora-adblockd: pid %d still alive after SIGKILL — NOT stopped\n", pid)
				return 1
			}
		}
	} else if pid > 0 && pidLooksLikeDaemon(pid) {
		// fix54r3: looks like our daemon but identity unverifiable
		// (placeholder/mismatched starttime): do not signal it, do
		// not delete its pidfile, do not clear rules under it.
		fmt.Printf("nora-adblockd: pid %d looks like the daemon but identity cannot be verified (pidfile starttime) — NOT stopped\n", pid)
		return 1
	} else if pid > 0 {
		// Stale pid file pointing at someone else's process: remove
		// the file, never signal the process.
		_ = os.Remove(filepath.Join(dataDir(), "daemon.pid"))
	}
	clearRules() // fallback: daemon dead, the chain must be clean
	if !chainsGone() {
		fmt.Println("nora-adblockd: chains/jumps still present after clear — NOT stopped")
		return 1
	}
	fmt.Println("nora-adblockd: rules cleared, daemon stopped")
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
	// Every mode that can logf (--stop's clearRules, parse-rules)
	// gets phone-local timestamps; run() re-asserts it before its
	// first log line in case it is ever entered directly.
	initTimezone()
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
	case "--ebpf-probe":
		// fix54r4: really create maps + load + attach + detach the
		// eBPF IP-block program. Pure subcommand like parse-rules:
		// no pidfile, log file or version gate.
		os.Exit(ebpfProbeCmd())
	case "fetch":
		// 1.5.1: 内置 HTTPS 下载器（无 curl/wget 时云端下载兜底）。
		os.Exit(fetchCmd(os.Args[2:]))
	case "app-label":
		// fix54r55: APK 应用名解析（拦截名单显示应用名）。纯子命令。
		os.Exit(appLabelCmd(os.Args[2:]))
	case "--ebpf-detach":
		// fix54r4: detach a stale nora_ebpf program left on the
		// cgroup root by a crashed daemon.
		os.Exit(ebpfDetachCmd())
	default:
		os.Exit(run())
	}
}
