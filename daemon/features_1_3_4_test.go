package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 1.3.4 F2: no iptables/ip6tables at all must not report rules_ok=1.
// "Loop zero times" used to be read as "zero failures".
func TestApplyRulesNoIptables(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	emptyBin := filepath.Join(dir, "emptybin")
	if err := os.MkdirAll(emptyBin, 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", emptyBin)
	applyRules(DefaultConfig(), nil, false)
	env := readRulesEnv(t, dir)
	if env["ok"] != "0" || env["failed"] != "1" || env["reason"] != "missing_iptables" {
		t.Fatalf("rules.env with no iptables = %v, want ok=0 failed=1 reason=missing_iptables", env)
	}
	meta, err := os.ReadFile(filepath.Join(dir, "rules.meta"))
	if err != nil {
		t.Fatalf("rules.meta not written: %v", err)
	}
	if !strings.Contains(string(meta), "rules_failed=1") {
		t.Fatalf("rules.meta should record rules_failed=1, got %q", string(meta))
	}
}

// 1.3.4 F2: only one address family present must fail overall, with the
// missing family named — a v4-only device must not show a green rules_ok.
func TestApplyRulesMissingFamily(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	fake := fakeIPTables(t, 19) // r50: 5 DNS (53+5353+5355) + 14 SNI NFQUEUE
	t.Setenv("PATH", fake+":/usr/bin:/bin")
	if _, err := os.Stat(filepath.Join(fake, "ip6tables")); err == nil {
		t.Fatal("test setup: fake dir must not contain ip6tables")
	}
	applyRules(DefaultConfig(), nil, false)
	env := readRulesEnv(t, dir)
	if env["ok"] != "0" || env["failed"] != "1" || env["reason"] != "missing_ip6tables" {
		t.Fatalf("rules.env with iptables only = %v, want ok=0 failed=1 reason=missing_ip6tables", env)
	}
}

func readRulesEnv(t *testing.T, dir string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "rules.env"))
	if err != nil {
		t.Fatalf("rules.env not written: %v", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

// 1.3.4 M3: validCIDR now uses netip.ParsePrefix, so the shell doh-check
// and Go agree: 7 groups and a trailing colon are rejected, "::" is
// accepted, and IPv4 leading zeros are rejected.
func TestValidCIDRNetipParity(t *testing.T) {
	cases := []struct {
		s    string
		v6   bool
		want bool
	}{
		{"1:2:3:4:5:6:7/64", true, false},  // 7 groups, no "::"
		{"1:2:3:4:5:6:7:/64", true, false}, // trailing colon
		{"::/64", true, false},             // fix54r3: unspecified range rejected as DoH net
		{"01.2.3.4/32", false, false},      // IPv4 leading zero
		{"10.0.0.1/24", false, true},       // host bits set still parses
		{"2001:db8::1/64", true, true},
		{"1::2::3/64", true, false}, // two compressions
	}
	for _, tc := range cases {
		if got := validCIDR(tc.s, tc.v6); got != tc.want {
			t.Errorf("validCIDR(%q, v6=%v)=%v, want %v", tc.s, tc.v6, got, tc.want)
		}
	}
}

// 1.3.4 N1: observe aggregation — domain + hour + uid counts land in
// block_observe.tsv on flush, nothing is written while observe is off.
func TestBlockObserveAggregation(t *testing.T) {
	dir := t.TempDir()
	b := newBlockLog(dir)
	b.record("ads.example.com", 10381)
	b.record("ads.example.com", 10381)
	b.record("tracker.example.net", 0)
	b.flushObserve()
	if _, err := os.Stat(filepath.Join(dir, "block_observe.tsv")); err == nil {
		t.Fatal("observe file written while observe is off")
	}
	b.setObserve(true, 7, true)
	b.record("ads.example.com", 10381)
	b.record("ads.example.com", 10381)
	b.record("tracker.example.net", 0)
	b.flushObserve()
	data, err := os.ReadFile(filepath.Join(dir, "block_observe.tsv"))
	if err != nil {
		t.Fatalf("block_observe.tsv not written: %v", err)
	}
	// 1.4.0: rows carry an absolute epoch hour first (TZ-independent),
	// then the human-readable hour for logs.
	hour := time.Now().Format("2006-01-02 15")
	epoch := strconv.FormatInt(time.Now().Unix()/3600, 10)
	lines := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		lines[l] = true
	}
	if !lines[epoch+"\t"+hour+"\tads.example.com\t10381\t2"] {
		t.Fatalf("missing ads row, got:\n%s", string(data))
	}
	if !lines[epoch+"\t"+hour+"\ttracker.example.net\t0\t1"] {
		t.Fatalf("missing tracker row, got:\n%s", string(data))
	}
	// Second flush with no new records must not duplicate rows.
	b.flushObserve()
	data2, _ := os.ReadFile(filepath.Join(dir, "block_observe.tsv"))
	if string(data) != string(data2) {
		t.Fatalf("second flush changed the file:\n%s\nvs\n%s", string(data), string(data2))
	}
}

// 1.3.4 N3: temp allow — a domain in temp_allow.tsv with a future
// expiry is allowed (suffix match like the user whitelist); an expired
// entry stops applying after reload.
func TestTempAllowExpiry(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blocklist.txt"), []byte("ads.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	writeTemp := func(domain string, expire int64) {
		if err := os.WriteFile(filepath.Join(dir, "temp_allow.tsv"),
			[]byte(domain+"\t"+strconv.FormatInt(expire, 10)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	if !lm.Blocked("ads.example.com") {
		t.Fatal("ads.example.com should be blocked before any temp allow")
	}
	future := time.Now().Add(10 * time.Minute).Unix()
	writeTemp("example.com", future)
	lm.ReloadIfChanged()
	if lm.Blocked("ads.example.com") {
		t.Fatal("temp allow on example.com should allow ads.example.com (suffix)")
	}
	writeTemp("example.com", time.Now().Add(-time.Minute).Unix())
	lm.ReloadIfChanged()
	if !lm.Blocked("ads.example.com") {
		t.Fatal("expired temp allow must stop applying")
	}
}

// 1.3.6 §3.1：同秒改写 + 强制相同 mtime 时，过期条目也必须失效。
// 旧的 mtime 早退会在这一步漏掉（map 里仍是未来过期时间，sweep 删
// 不掉，early return 又跳过重读）。os.Chtimes 让两次写入的 mtime
// 完全相同，确定性复现，不靠墙钟跨秒。
func TestTempAllowExpirySameSecondMtime(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blocklist.txt"), []byte("ads.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "temp_allow.tsv")
	writeTemp := func(expire int64) {
		if err := os.WriteFile(p, []byte("example.com\t"+strconv.FormatInt(expire, 10)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	lm := NewListManager(dir)
	writeTemp(time.Now().Add(10 * time.Minute).Unix())
	lm.ReloadIfChanged()
	if lm.Blocked("ads.example.com") {
		t.Fatal("temp allow on example.com should allow ads.example.com (suffix)")
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	mt := st.ModTime()
	writeTemp(time.Now().Add(-time.Minute).Unix())
	// 强制把第二次写入的 mtime 改回第一次的值，模拟 tmpfs/ext4 秒级
	// 精度下同秒改写 mtime 不变的情况。
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
	if st2, err := os.Stat(p); err != nil || !st2.ModTime().Equal(mt) {
		t.Fatalf("Chtimes did not pin mtime: %v / %v", st2.ModTime(), mt)
	}
	lm.ReloadIfChanged()
	if !lm.Blocked("ads.example.com") {
		t.Fatal("expired temp allow with identical mtime must stop applying")
	}
}

// 1.3.4 N4: connection log ring — capped at max entries, oldest first
// out; disabled logger records nothing.
func TestConnLogRing(t *testing.T) {
	cl := newConnLogger(true, 3600, 200)
	for i := 0; i < 250; i++ {
		cl.log(10381, "1.2.3.4", 443, "example.com", "ACCEPT", 1)
	}
	snap := cl.snapshot()
	if len(snap) != 200 {
		t.Fatalf("ring len=%d, want 200", len(snap))
	}
	if snap[0].dst != "1.2.3.4:443" || snap[0].sni != "example.com" {
		t.Fatalf("first entry wrong: %+v", snap[0])
	}
	if snap[0].verdict != "ACCEPT" || snap[0].queue != 1 || snap[0].uid != 10381 {
		t.Fatalf("first entry fields wrong: %+v", snap[0])
	}
	off := newConnLogger(false, 3600, 200)
	off.log(10381, "1.2.3.4", 443, "example.com", "DROP", 1)
	if len(off.snapshot()) != 0 {
		t.Fatal("disabled conn logger must record nothing")
	}
}
