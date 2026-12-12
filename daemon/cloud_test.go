package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.0.6: built-in rules are all cloud now. The 110k anti-AD snapshot is
// gone from the repo; blocklist.txt / whitelist.txt start as empty
// placeholders and are filled by adblock.sh update-rules from the https
// sources in rule_sources.txt. The only local list left is the tiny
// safety_whitelist.txt fuse (payments / system / Peace Elite login),
// which the daemon loads as a 5th list. These tests pin that design:
// the AdGuard parser, the 5-level priority ladder, the default sources,
// the panel ids and the backend commands.

// --- AdGuard syntax parsing ---

func TestParseAdGuardDomain(t *testing.T) {
	cases := []struct {
		line string
		want string
		ok   bool
	}{
		{"||example.com^", "example.com", true},
		{"@@||example.com^", "example.com", true},
		{"||sub.example.com^$third-party", "sub.example.com", true},
		{"@@||weixin.qq.com^", "weixin.qq.com", true},
		{"example.com", "example.com", true},
		{"EXAMPLE.COM", "example.com", true},
		{"*.wild.org", "wild.org", true},
		{"example.com.", "example.com", true},
		{"0.0.0.0 ads.example.com", "ads.example.com", true},
		{"127.0.0.1 ads.example.com", "ads.example.com", true},
		{"! Title: commented out rule", "", false},
		{"!||disabled.example.com^", "", false},
		{"# comment", "", false},
		{"", "", false},
		{"||no-dot^", "", false},
		{"||bad..domain^", "", false},
		{"||-bad.example.com^", "", false},
		{"||has space.example.com^", "", false},
		{"||example.com^ extra words here", "example.com", true}, // ^ 后全部丢弃
		{"just some words", "", false},
	}
	for _, tc := range cases {
		got, ok := parseAdGuardDomain(tc.line)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseAdGuardDomain(%q) = (%q, %v), want (%q, %v)", tc.line, got, ok, tc.want, tc.ok)
		}
	}
}

// A list file that still contains raw AdGuard lines (e.g. a half-written
// update) must load the domains, not the rule syntax.
func TestLoadDomainFileAdGuardLines(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "||ads.example.com^\n@@||should-not-block.example.com^\n!||disabled.example.com^\nplain.example.net\n")
	lm := NewListManager(dir)
	if !lm.ReloadIfChanged() {
		t.Fatal("initial load not reported as change")
	}
	if !lm.Blocked("ads.example.com") {
		t.Error("||ads.example.com^ should block")
	}
	// @@|| inside a block file is file-semantics: the domain lands in the
	// block set (the allow/block split is decided by which file and which
	// rule_sources kind produced it, not by the @@ marker).
	if !lm.Blocked("should-not-block.example.com") {
		t.Error("@@|| line in blocklist.txt should still load as a domain")
	}
	if lm.Blocked("disabled.example.com") {
		t.Error("commented-out ! rule must not block")
	}
	if !lm.Blocked("plain.example.net") {
		t.Error("plain domain line should block")
	}
}

// --- 5-level priority ladder with the safety fuse ---

func TestSafetyWhitelistPriority(t *testing.T) {
	dir := t.TempDir()
	// fix54r7: bare qq.com is dropped by the guard; use qqcdn.com.
	writeList(t, dir, "blocklist.txt", "qqcdn.com\nads.example.com\n")
	writeList(t, dir, "whitelist.txt", "cloud-allowed.example.com\n")
	writeList(t, dir, "user_blocklist.txt", "weixin.qq.com\nuserblocked.net\n")
	writeList(t, dir, "user_whitelist.txt", "ads.example.com\n")
	writeList(t, dir, "safety_whitelist.txt", "weixin.qq.com\ntmgp.qqcdn.com\n")

	lm := NewListManager(dir)
	if !lm.ReloadIfChanged() {
		t.Fatal("initial load not reported as change")
	}
	checks := map[string]bool{
		// safety fuse beats the user blocklist AND the cloud blocklist:
		// a payment/login domain can never be false-blocked by the cloud.
		"weixin.qq.com":       false,
		"login.weixin.qq.com": false,
		// safety fuse beats the cloud blocklist (qqcdn.com is blocked, but
		// tmgp.qqcdn.com is a game-login domain under it).
		"tmgp.qqcdn.com":       false,
		"login.tmgp.qqcdn.com": false,
		// user whitelist still beats everything, safety included.
		"ads.example.com": false,
		// cloud whitelist beats the user blocklist? No: user block is
		// above cloud white in the ladder, so a domain in both stays
		// blocked only if it is in the USER blocklist. Here
		// cloud-allowed.example.com is only in the cloud whitelist.
		"cloud-allowed.example.com": false,
		// user blocklist blocks on its own.
		"userblocked.net": true,
		// cloud blocklist blocks.
		"other.qqcdn.com": true,
		// untouched.
		"unrelated.org": false,
	}
	for name, want := range checks {
		if got := lm.Blocked(name); got != want {
			t.Errorf("Blocked(%q)=%v want %v", name, got, want)
		}
	}

	// user whitelist beats the safety fuse itself (explicit user choice
	// always wins): put a safety domain in the user blocklist AND the
	// user whitelist and it must stay allowed.
	writeList(t, dir, "user_whitelist.txt", "ads.example.com\ntmgp.qqcdn.com\n")
	bumpMtime(t, dir, "user_whitelist.txt")
	if !lm.ReloadIfChanged() {
		t.Fatal("reload after edit not detected")
	}
	if lm.Blocked("tmgp.qqcdn.com") {
		t.Error("user whitelist must beat the safety fuse")
	}

	// Counts reports all five lists, safety last.
	bc, wc, ub, uw, sc := lm.Counts()
	if bc != 2 || wc != 1 || ub != 2 || uw != 2 || sc != 2 {
		t.Errorf("Counts() = (%d, %d, %d, %d, %d), want (2, 1, 2, 2, 2)", bc, wc, ub, uw, sc)
	}
}

// Empty cloud placeholders block nothing: a fresh install that has not
// pulled rules yet must not block and must not false-block (the safety
// fuse still protects payments/login even then).
func TestEmptyCloudPlaceholderBlocksNothing(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "# 云端管理，由 update-rules 写入，勿手动改\n")
	writeList(t, dir, "whitelist.txt", "# 云端管理，由 update-rules 写入，勿手动改\n")
	writeList(t, dir, "safety_whitelist.txt", "weixin.qq.com\nalipay.com\n")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	for _, name := range []string{"ads.example.com", "doubleclick.net", "weixin.qq.com", "alipay.com"} {
		if lm.Blocked(name) {
			t.Errorf("empty cloud lists must not block %q", name)
		}
	}
}

// --- config: cloud keys ---

func TestCloudConfigParsing(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	write := func(content string) Config {
		if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return loadConfig(cfgPath)
	}

	// defaults: cloud on, auto on, 24h.
	d := write("ENABLED=1\n")
	if !d.CloudRules || !d.CloudAuto || d.CloudIntervalHours != 24 {
		t.Errorf("defaults = rules=%v auto=%v interval=%d, want true/true/24", d.CloudRules, d.CloudAuto, d.CloudIntervalHours)
	}
	// explicit off + custom interval.
	d = write("CLOUD_RULES=0\nCLOUD_AUTO=0\nCLOUD_INTERVAL_HOURS=6\n")
	if d.CloudRules || d.CloudAuto || d.CloudIntervalHours != 6 {
		t.Errorf("explicit = rules=%v auto=%v interval=%d, want false/false/6", d.CloudRules, d.CloudAuto, d.CloudIntervalHours)
	}
	// out-of-range / garbage interval keeps the default, never 0.
	for _, bad := range []string{"0", "-5", "99999", "abc", ""} {
		d = write("CLOUD_INTERVAL_HOURS=" + bad + "\n")
		if d.CloudIntervalHours != 24 {
			t.Errorf("CLOUD_INTERVAL_HOURS=%q gave %d, want 24 (default)", bad, d.CloudIntervalHours)
		}
	}
}

// --- shipped defaults: rule sources, placeholders, safety fuse ---

func TestDefaultRuleSources(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "module", "data", "rule_sources.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var block, allow []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, url, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("rule_sources line not in '<kind> <url>' form: %q", line)
		}
		if !strings.HasPrefix(url, "https://") {
			t.Errorf("rule_sources URL must be https, got %q", url)
		}
		switch kind {
		case "block":
			block = append(block, url)
		case "allow":
			allow = append(allow, url)
		default:
			t.Errorf("rule_sources kind must be block/allow, got %q", kind)
		}
	}
	wantBlock := []string{
		"https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/blacklist.txt",
	}
	wantAllow := []string{
		"https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-rules@main/whitelist.txt",
	}
	if len(block) != len(wantBlock) || len(allow) != len(wantAllow) {
		t.Fatalf("default sources block=%v allow=%v, want block=%v allow=%v", block, allow, wantBlock, wantAllow)
	}
	for i, u := range wantBlock {
		if block[i] != u {
			t.Errorf("block source %d = %q, want %q", i, block[i], u)
		}
	}
	if allow[0] != wantAllow[0] {
		t.Errorf("allow source = %q, want %q", allow[0], wantAllow[0])
	}
}

// The shipped blocklist/whitelist must be empty placeholders: 0 rules.
// (The 110k anti-AD snapshot was removed from the repo in v1.0.6.)
// v1.0.13: the wildcard placeholders are empty too (0 wildcard rules).
func TestShippedListsAreEmptyPlaceholders(t *testing.T) {
	for _, name := range []string{"blocklist.txt", "whitelist.txt", "block_wildcard.txt", "allow_wildcard.txt"} {
		b, err := os.ReadFile(filepath.Join("..", "module", "data", name))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				n++
			}
		}
		if n != 0 {
			t.Errorf("%s ships %d rules, want 0 (empty cloud placeholder)", name, n)
		}
		if !strings.Contains(string(b), "云端") {
			t.Errorf("%s placeholder must say the list is cloud-managed", name)
		}
	}
}

// The safety fuse is tiny and local: only the key payment/system/game
// domains, never a rule set.
func TestSafetyWhitelistIsTiny(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "module", "data", "safety_whitelist.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var domains []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			domains = append(domains, line)
		}
	}
	if len(domains) == 0 || len(domains) > 30 {
		t.Errorf("safety_whitelist.txt has %d domains, want 1..30", len(domains))
	}
	// §2（1.3.0）：安全白名单只写具体服务主机，不写整域。旧断言里的
	// pool.ntp.org / oneplus.com 已分别由 time1.google.com /
	// ota.oneplus.com 替代；整域条目出现在这里即测试失败。
	for _, must := range []string{"weixin.qq.com", "alipay.com", "tmgp.qq.com", "time1.google.com", "ota.oneplus.com"} {
		found := false
		for _, d := range domains {
			if d == must {
				found = true
			}
		}
		if !found {
			t.Errorf("safety_whitelist.txt must contain %q", must)
		}
	}
}

// The shipped default config enables cloud update.
func TestShippedConfigEnablesCloud(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "module", "data", "config"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CLOUD_RULES=1", "CLOUD_AUTO=1", "CLOUD_INTERVAL_HOURS=24"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("module/data/config must contain %q", want)
		}
	}
}

// --- panel + backend must expose the cloud feature ---

func TestCloudPanelAndBackendPresent(t *testing.T) {
	panel, err := os.ReadFile(filepath.Join("..", "module", "webroot", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"云端规则",
		`id="swCloud"`, `id="swCloudAuto"`,
		`id="btnUpdateRules"`,
		`id="btnClearCloud"`, `id="cloudList"`, `id="cloudSummary"`, `id="stCloud"`,
		// v1.2.11: 云端规则栏的说明文字（含“订阅源已固定”那段）已拿掉，
		// 面板不再用文字说明源是固定的——源仍固定，只是没这行字了。
		"sources-status",
		"备路", // v1.0.7: 分源状态须标出哪条是走 fallback 拉到的
	} {
		if !strings.Contains(string(panel), want) {
			t.Errorf("panel missing cloud element %q", want)
		}
	}

	backend, err := os.ReadFile(filepath.Join("..", "module", "adblock.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"get-sources", "save-sources", "update-rules", "sources-status",
		"clear-cloud", "CLOUD_RULES", "CLOUD_AUTO", "cloud_status",
		"rule_sources",
		// v1.0.7 fallback: jsDelivr 主路失败时换算成 raw 再试, 状态里分主备记。
		"fallback_url", "primary+fallback", "src_${i}_via",
	} {
		if !strings.Contains(string(backend), want) {
			t.Errorf("adblock.sh missing cloud command/key %q", want)
		}
	}
	for _, gone := range []string{"cloud_blocklist.txt", "cloud_whitelist.txt"} {
		if strings.Contains(string(backend), gone) {
			t.Errorf("adblock.sh must not use separate %q files in v1.0.6 (cloud writes blocklist/whitelist directly)", gone)
		}
	}

	customize, err := os.ReadFile(filepath.Join("..", "module", "customize.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// The old cleanup deleted the subscription files and stripped the
	// CLOUD_* keys from the config; neither may come back.
	if strings.Contains(string(customize), "cloud_blocklist") ||
		strings.Contains(string(customize), "grep -v -e '^CLOUD_RULES='") {
		t.Error("customize.sh must not contain the old cloud-cleanup block anymore")
	}
	// The installer must never overwrite a downloaded cloud list: no
	// bare `cp ... blocklist.txt $DATA/blocklist.txt` refresh line.
	if strings.Contains(string(customize), `cp "$MODPATH/data/blocklist.txt" "$DATA/blocklist.txt"`) {
		t.Error("customize.sh must not overwrite $DATA/blocklist.txt on install/upgrade")
	}
}
