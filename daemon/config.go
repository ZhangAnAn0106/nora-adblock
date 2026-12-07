package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// Config mirrors /data/adb/nora_adblock/config (KEY=VALUE).
type Config struct {
	Enabled    bool
	DNSFilter  bool
	SNIFilter  bool
	Logging    bool // LOGGING: gates daemon.log + blocked.log writes; counts are independent
	QUICFilter bool // DEPRECATED: kept so QUIC_FILTER=0 from 1.2.x still maps to QUIC_MODE=0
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
}

// DefaultConfig carries the BoxProxy coexistence defaults: the proxy core
// runs as root (uid 0); its traffic marks are 16777216 (0x1000000),
// 33554432 (0x2000000), 50331648 (0x3000000).
func DefaultConfig() Config {
	return Config{
		Enabled:            true,
		DNSFilter:          true,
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
	seenQUICMode := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "ENABLED":
			cfg.Enabled = v == "1"
		case "DNS_FILTER":
			cfg.DNSFilter = v == "1"
		case "SNI_FILTER":
			cfg.SNIFilter = v == "1"
		case "LOGGING":
			cfg.Logging = v == "1"
		case "QUIC_FILTER":
			cfg.QUICFilter = v == "1"
		case "DOT_FILTER":
			cfg.DOTFilter = v == "1"
		case "DOH_FILTER":
			cfg.DOHFilter = v == "1"
		case "DOH_WATCH":
			cfg.DOHWatch = v == "1"
		case "SNI_REASM":
			cfg.SNIReasm = v == "1"
		case "QUIC_MODE":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 2 {
				// 1.4.0 起模式 2 有完整数据面（QueueQUIC +
				// handleQUIC + rules.go 的 NFQUEUE 规则），不再
				// 钳回 1；非法值仍走下面的 default 分支。
				cfg.QUICMode = n
				seenQUICMode = true
			}
		case "QUIC_EXEMPT_PACKAGES":
			cfg.QUICExemptPkgs = parseStringList(v)
		case "CLOUD_RULES":
			cfg.CloudRules = v == "1"
		case "CLOUD_AUTO":
			cfg.CloudAuto = v == "1"
		case "CLOUD_INTERVAL_HOURS":
			if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 720 {
				cfg.CloudIntervalHours = n
			}
		case "PROXY_UIDS":
			cfg.ProxyUIDs = parseIntList(v)
		case "PROXY_PACKAGES":
			cfg.ProxyPkgs = parseStringList(v)
		case "PROXY_MARKS":
			var marks []uint32
			for _, n := range parseIntList(v) {
				if n >= 0 {
					marks = append(marks, uint32(n))
				}
			}
			cfg.ProxyMarks = marks
		case "BLOCK_OBSERVE":
			cfg.BlockObserve = v == "1"
		case "BLOCK_OBSERVE_KEEP":
			if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 90 {
				cfg.BlockObserveKeep = n
			}
		case "BLOCK_OBSERVE_UID":
			cfg.BlockObserveUID = v == "1"
		case "TEMP_ALLOW_MIN":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 1440 {
				cfg.TempAllowMin = n
			}
		case "APPEAL_ENABLE":
			cfg.AppealEnable = v == "1"
		case "CONN_LOG":
			cfg.ConnLog = v == "1"
		case "CONN_LOG_KEEP":
			if n, err := strconv.Atoi(v); err == nil && n >= 60 && n <= 86400 {
				cfg.ConnLogKeep = n
			}
		case "CONN_LOG_MAX":
			if n, err := strconv.Atoi(v); err == nil && n >= 10 && n <= 2000 {
				cfg.ConnLogMax = n
			}
		}
	}
	// 1.2.x compatibility: QUIC_FILTER was a boolean "drop UDP/443".
	// Only apply it when the file has no QUIC_MODE at all, so a user who
	// sets both keeps the newer key authoritative.
	if !seenQUICMode && !cfg.QUICFilter {
		cfg.QUICMode = 0
	}
	return cfg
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
