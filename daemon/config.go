package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// Config mirrors /data/adb/nora_adblock/config (KEY=VALUE).
type Config struct {
	Enabled   bool
	DNSFilter bool
	// DNSCaptureRoot (fix54r3, P1-8; fix54r27 default on): DNS_CAPTURE_ROOT=1
	// moves the udp/tcp 53 NFQUEUE rules ahead of the uid exemption RETURNs
	// in rules.go (but AFTER the proxy fwmark exemptions), so DNS sent by
	// root/netd on behalf of apps is judged instead of bypassing the
	// filter, while marked BoxProxy core traffic stays exempt (no loop).
	// Default true since r27 for WiFi-AGH-like DNS coverage; explicit
	// DNS_CAPTURE_ROOT=0 in config still turns it off.
	DNSCaptureRoot bool
	SNIFilter      bool
	Logging        bool // LOGGING: gates daemon.log + blocked.log writes; counts are independent
	QUICFilter     bool // DEPRECATED: kept so QUIC_FILTER=0 from 1.2.x still maps to QUIC_MODE=0
	// DoT / DoH / QUIC / reassembly switches (1.3.1). All default to
	// the conservative side: DoT and DoH off, watch mode on, QUIC keeps
	// the 1.3.0 behaviour (reject UDP/443 once), SNI reassembly on.
	DOTFilter      bool     // DOT_FILTER: also queue TCP 853 and decide DoT resolvers by SNI
	DOHFilter      bool     // DOH_FILTER: block known DoH/HTTPDNS endpoints (doh_hosts.txt + doh_nets.txt)
	DOHWatch       bool     // DOH_WATCH: log DoH endpoint hits, never block (diagnostics page)
	SNIReasm       bool     // SNI_REASM: seq-aware ClientHello reassembly (0 = first packet only)
	QUICMode       int      // QUIC_MODE: 0 off, 1 reject UDP/443, 2 parse QUIC Initial for SNI (1.4.0)
	QUICExemptPkgs []string // QUIC_EXEMPT_PACKAGES: apps that legitimately speak UDP/443 only
	// Cloud rules (v1.0.6): the daemon itself never downloads anything —
	// adblock.sh update-rules fetches the https sources in rule_sources.txt
	// into blocklist.txt / whitelist.txt, and the daemon only hot-reloads
	// those files like any other list. CLOUD_RULES gates update-rules
	// (manual + automatic); CLOUD_AUTO / CLOUD_INTERVAL_HOURS are
	// consumed by service.sh. Parsed here so the config stays whole and
	// the startup log can prove which cloud posture is live.
	CloudRules         bool     // CLOUD_RULES: allow update-rules to refresh blocklist/whitelist
	CloudAuto          bool     // CLOUD_AUTO: service.sh auto-runs update-rules
	CloudIntervalHours int      // CLOUD_INTERVAL_HOURS: auto-update interval, hours
	ProxyUIDs          []int    // static uids from PROXY_UIDS (0 = root, the proxy core)
	ProxyPkgs          []string // packages whose uid is resolved at runtime (BoxProxy app)
	ProxyMarks         []uint32 // fwmarks used by the proxy core (coexistence exemptions)
	// 1.3.4 N1 observe (live, no rule re-apply): hourly domain+uid
	// aggregation into block_observe.tsv, flushed every 5 minutes.
	BlockObserve     bool // BLOCK_OBSERVE: write the observe file (default on)
	BlockObserveKeep int  // BLOCK_OBSERVE_KEEP: days retained, default 7
	BlockObserveUID  bool // BLOCK_OBSERVE_UID: record uid (else 0, default on)
	// 1.3.4 N3/N4 (script side unless noted): TEMP_ALLOW_MIN is the
	// panel temp-allow default (minutes); APPEAL_ENABLE gates the
	// appeals log. CONN_LOG is daemon side (N4 ring, default off).
	TempAllowMin int  // TEMP_ALLOW_MIN: default temp-allow minutes, 0 disables
	AppealEnable bool // APPEAL_ENABLE: record appeals locally (never uploaded)
	ConnLog      bool // CONN_LOG: record per-connection decisions (default off)
	ConnLogKeep  int  // CONN_LOG_KEEP: seconds retained in conn.log, default 3600
	ConnLogMax   int  // CONN_LOG_MAX: ring entries, default 200
	// IPBLKMode (fix54r4): IPBLK_MODE 0 off / 1 reject (default) /
	// 2 parse Initial + IP block. Single source of truth for the tier:
	// when the key is present, loadConfig derives QUICMode from it
	// (a stale derived QUIC_MODE must not keep tier 2 on REJECT).
	IPBLKMode int
}

// DefaultConfig carries the BoxProxy coexistence defaults: the proxy core
// runs as root (uid 0); its traffic marks are 16777216 (0x1000000),
// 33554432 (0x2000000), 50331648 (0x3000000).
func DefaultConfig() Config {
	return Config{
		Enabled:            true,
		DNSFilter:          true,
		DNSCaptureRoot:     true, // fix54r27: default on (mark-exempt, uid-captured)
		SNIFilter:          true,
		Logging:            true,
		QUICFilter:         true,
		CloudRules:         true,
		CloudAuto:          true,
		CloudIntervalHours: 24,
		DOHWatch:           true,
		SNIReasm:           true,
		QUICMode:           1,
		BlockObserve:       true,
		BlockObserveKeep:   7,
		BlockObserveUID:    true,
		TempAllowMin:       10,
		AppealEnable:       true,
		ConnLog:            false,
		ConnLogKeep:        3600,
		ConnLogMax:         200,
		IPBLKMode:          1, // fix54r4: matches script ipblk_mode default
		QUICExemptPkgs:     nil,
		ProxyUIDs:          []int{0},
		ProxyPkgs:          []string{"com.boxproxy.box"},
		ProxyMarks:         []uint32{16777216, 33554432, 50331648},
	}
}

func loadConfig(path string) Config {
	cfg := DefaultConfig()
	f, err := os.Open(path)
	if err != nil {
		return cfg
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	// fix54r3 (P1-9): the default Scanner cap (64K/line) silently
	// stopped parsing at the first over-long line and every key after
	// it fell back to defaults with no trace. Raise the cap like
	// resolvePackageUIDs does, and check sc.Err() below.
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	seenQUICMode := false
	seenIPBLKMode := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			// fix54r3 (P1-9): a malformed line used to vanish
			// silently; say so, so a typo'd key is findable.
			logf("config: ignoring malformed line %q (want KEY=VALUE)", line)
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		// fix54r3 (P1-9): every value goes through a strict parser.
		// Empty/illegal values keep the current (default) value and
		// log a warning instead of silently turning the switch off
		// (the old `v == "1"` made ENABLED= / ENABLED=yes mean off).
		switch k {
		case "ENABLED":
			cfg.Enabled = parseBoolValue(k, v, cfg.Enabled)
		case "DNS_FILTER":
			cfg.DNSFilter = parseBoolValue(k, v, cfg.DNSFilter)
		case "DNS_CAPTURE_ROOT":
			// fix54r3 (P1-8): see Config.DNSCaptureRoot.
			cfg.DNSCaptureRoot = parseBoolValue(k, v, cfg.DNSCaptureRoot)
		case "SNI_FILTER":
			cfg.SNIFilter = parseBoolValue(k, v, cfg.SNIFilter)
		case "LOGGING":
			cfg.Logging = parseBoolValue(k, v, cfg.Logging)
		case "QUIC_FILTER":
			cfg.QUICFilter = parseBoolValue(k, v, cfg.QUICFilter)
		case "DOT_FILTER":
			cfg.DOTFilter = parseBoolValue(k, v, cfg.DOTFilter)
		case "DOH_FILTER":
			cfg.DOHFilter = parseBoolValue(k, v, cfg.DOHFilter)
		case "DOH_WATCH":
			cfg.DOHWatch = parseBoolValue(k, v, cfg.DOHWatch)
		case "SNI_REASM":
			cfg.SNIReasm = parseBoolValue(k, v, cfg.SNIReasm)
		case "QUIC_MODE":
			// 1.4.0 起模式 2 有完整数据面（QueueQUIC +
			// handleQUIC + rules.go 的 NFQUEUE 规则），不再
			// 钳回 1。fix54r3: only a valid value marks the key
			// seen; an illegal one keeps the default (and warns)
			// and still lets the QUIC_FILTER legacy mapping run.
			if n, ok := parseIntValue(k, v, cfg.QUICMode, 0, 2); ok {
				cfg.QUICMode = n
				seenQUICMode = true
			}
		case "QUIC_EXEMPT_PACKAGES":
			cfg.QUICExemptPkgs = parseStringListValue(k, v, cfg.QUICExemptPkgs)
		case "CLOUD_RULES":
			cfg.CloudRules = parseBoolValue(k, v, cfg.CloudRules)
		case "CLOUD_AUTO":
			cfg.CloudAuto = parseBoolValue(k, v, cfg.CloudAuto)
		case "CLOUD_INTERVAL_HOURS":
			cfg.CloudIntervalHours, _ = parseIntValue(k, v, cfg.CloudIntervalHours, 1, 720)
		case "PROXY_UIDS":
			cfg.ProxyUIDs = parseIntListValue(k, v, cfg.ProxyUIDs)
		case "PROXY_PACKAGES":
			cfg.ProxyPkgs = parseStringListValue(k, v, cfg.ProxyPkgs)
		case "PROXY_MARKS":
			cfg.ProxyMarks = parseMarkListValue(k, v, cfg.ProxyMarks)
		case "BLOCK_OBSERVE":
			cfg.BlockObserve = parseBoolValue(k, v, cfg.BlockObserve)
		case "BLOCK_OBSERVE_KEEP":
			cfg.BlockObserveKeep, _ = parseIntValue(k, v, cfg.BlockObserveKeep, 1, 90)
		case "BLOCK_OBSERVE_UID":
			cfg.BlockObserveUID = parseBoolValue(k, v, cfg.BlockObserveUID)
		case "TEMP_ALLOW_MIN":
			cfg.TempAllowMin, _ = parseIntValue(k, v, cfg.TempAllowMin, 0, 1440)
		case "APPEAL_ENABLE":
			cfg.AppealEnable = parseBoolValue(k, v, cfg.AppealEnable)
		case "CONN_LOG":
			cfg.ConnLog = parseBoolValue(k, v, cfg.ConnLog)
		case "CONN_LOG_KEEP":
			cfg.ConnLogKeep, _ = parseIntValue(k, v, cfg.ConnLogKeep, 60, 86400)
		case "CONN_LOG_MAX":
			cfg.ConnLogMax, _ = parseIntValue(k, v, cfg.ConnLogMax, 10, 2000)
		case "IPBLK_MODE": // fix54r4
			if n, ok := parseIntValue(k, v, cfg.IPBLKMode, 0, 2); ok {
				cfg.IPBLKMode = n
				seenIPBLKMode = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		// fix54r3 (P1-9): keys after the error were not applied;
		// defaults stand for them, but never silently.
		logf("config: reading %s failed partway (%v) — keys after the error were NOT applied, defaults kept for them", path, err)
	}
	// 1.2.x compatibility: QUIC_FILTER was a boolean "drop UDP/443".
	// Only apply it when the file has no QUIC_MODE at all, so a user who
	// sets both keeps the newer key authoritative.
	if !seenQUICMode && !cfg.QUICFilter {
		cfg.QUICMode = 0
	}
	// IPBLK_MODE is the single source of truth for the tier
	// (0 off / 1 reject / 2 parse Initial + IP block); QUIC_MODE is a
	// derived key the script syncs. When IPBLK_MODE is present in the
	// file, derive from it here too: a stale QUIC_MODE=1 left beside
	// IPBLK_MODE=2 (upgrade merge only fills missing keys) otherwise
	// keeps the daemon REJECTing UDP/443 wholesale and the QUIC queue
	// never sees a packet (layer_quic_judged=0 at tier 2).
	if seenIPBLKMode && cfg.QUICMode != cfg.IPBLKMode {
		logf("config: IPBLK_MODE=%d overrides stale QUIC_MODE=%d (tier is the single source)", cfg.IPBLKMode, cfg.QUICMode)
		cfg.QUICMode = cfg.IPBLKMode
	}
	return cfg
}

// fix54r3 (P1-9): strict value parsers. Only "1"/"0" are booleans;
// anything else (empty, "yes", "2", a stray space already trimmed)
// keeps the current value — the default, unless an earlier duplicate
// key set a valid one — and warns. The old `v == "1"` turned every
// typo into "off", including ENABLED and DNS_FILTER.
func parseBoolValue(key, v string, cur bool) bool {
	switch v {
	case "1":
		return true
	case "0":
		return false
	}
	logf("config: %s=%q is not 1/0 — keeping current value %v", key, v, cur)
	return cur
}

// fix54r3 (P1-9): illegal/out-of-range ints keep the current value
// and warn (previously they were silently ignored, which at least
// kept the default but left no trace of the typo).
func parseIntValue(key, v string, cur, min, max int) (int, bool) {
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		logf("config: %s=%q is not an integer in [%d,%d] — keeping current value %d", key, v, min, max, cur)
		return cur, false
	}
	return n, true
}

// fix54r3 (P1-9): an empty list value (KEY= or KEY=,,) keeps the
// current/default list and warns instead of clearing it — clearing
// PROXY_PACKAGES/PROXY_UIDS by accident would drop the BoxProxy
// exemptions and filter the proxy core's own traffic.
func parseStringListValue(key, v string, cur []string) []string {
	out := parseStringList(v)
	if len(out) == 0 {
		logf("config: %s=%q is an empty list — keeping current value %v", key, v, cur)
		return cur
	}
	return out
}

// fix54r3 (P1-9): like parseStringListValue for int lists; individual
// non-integer entries are dropped with a warning, and if nothing valid
// remains the current/default list stands.
func parseIntListValue(key, v string, cur []int) []int {
	var out []int
	var bad []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
		} else {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		logf("config: %s: ignoring non-integer entries %v", key, bad)
	}
	if len(out) == 0 {
		logf("config: %s=%q has no valid entries — keeping current value %v", key, v, cur)
		return cur
	}
	return out
}

// fix54r3 (P1-9): PROXY_MARKS gets the same treatment; 0 and negative
// marks are invalid entries (a 0 mark would match every packet, and
// rules.go refuses to emit it), so a list of only those keeps the
// default marks instead of silently dropping all mark exemptions.
func parseMarkListValue(key, v string, cur []uint32) []uint32 {
	var out []uint32
	var bad []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			out = append(out, uint32(n))
		} else {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		logf("config: %s: ignoring invalid mark entries %v", key, bad)
	}
	if len(out) == 0 {
		logf("config: %s=%q has no valid entries — keeping current value %v", key, v, cur)
		return cur
	}
	return out
}

func parseIntList(v string) []int {
	var out []int
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func parseStringList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// packagesListPath is Android's package->uid registry.
var packagesListPath = "/data/system/packages.list"

// resolvePackageUIDs reads packages.list and returns uids for the wanted packages.
func resolvePackageUIDs(pkgs []string) []int {
	if len(pkgs) == 0 {
		return nil
	}
	want := make(map[string]bool, len(pkgs))
	for _, p := range pkgs {
		want[p] = true
	}
	f, err := os.Open(packagesListPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && want[fields[0]] {
			if uid, err := strconv.Atoi(fields[1]); err == nil {
				out = append(out, uid)
			}
		}
	}
	return out
}

// exemptUIDSet merges static proxy uids with runtime-resolved package uids.
func exemptUIDSet(cfg Config) map[int]bool {
	set := map[int]bool{0: true} // root is a hard safety exemption; never let an empty/malformed PROXY_UIDS remove it
	for _, uid := range cfg.ProxyUIDs {
		if uid < 0 {
			continue
		}
		set[uid] = true
	}
	for _, uid := range resolvePackageUIDs(cfg.ProxyPkgs) {
		set[uid] = true
	}
	return set
}

func sortedUIDs(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for uid := range set {
		out = append(out, uid)
	}
	// small N; simple insertion sort keeps imports light
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
