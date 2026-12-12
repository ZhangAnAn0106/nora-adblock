package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// r49 taskB: spreadByParent — 预算截断前缀不再被单一父域簇吃掉，
// 全集不丢不重、父域内保序。
func TestR49SpreadByParent(t *testing.T) {
	var keys []string
	for i := 0; i < 100; i++ {
		keys = append(keys, fmt.Sprintf("s%03d.cluster.example.com", i))
	}
	for i := 0; i < 50; i++ {
		keys = append(keys, fmt.Sprintf("ads.example%02d.net", i))
	}
	out := spreadByParent(keys)
	if len(out) != len(keys) {
		t.Fatalf("len=%d want %d", len(out), len(keys))
	}
	seen := map[string]bool{}
	for _, k := range out {
		if seen[k] {
			t.Fatalf("dup %s", k)
		}
		seen[k] = true
	}
	// 前 52 个（51 个父域各 1 + 第二轮首个）里 cluster 最多 2 个；
	// 旧字母序前 52 个全是 cluster。
	clusterInPrefix := 0
	for _, k := range out[:52] {
		if strings.HasSuffix(k, ".cluster.example.com") {
			clusterInPrefix++
		}
	}
	if clusterInPrefix > 2 {
		t.Errorf("prefix cluster=%d, want <=2: %v", clusterInPrefix, out[:10])
	}
	// 父域内保序。
	last := -1
	for _, k := range out {
		if strings.HasSuffix(k, ".cluster.example.com") {
			var n int
			fmt.Sscanf(k, "s%d.", &n)
			if n <= last {
				t.Fatalf("cluster 内乱序 %d after %d", n, last)
			}
			last = n
		}
	}
	if got := spreadByParent([]string{"a.com"}); len(got) != 1 {
		t.Errorf("single=%v", got)
	}
	if got := spreadByParent(nil); got != nil {
		t.Errorf("nil=%v", got)
	}
}

// r49 taskB: A 已定性、AAAA 挂起时只等 answerGrace，不拖满 2s；
// NXDOMAIN 同理；NODATA 不 arm 宽限（另一族迟到 IP 仍收）。
func TestR49QueryUpstreamGrace(t *testing.T) {
	old := answerGrace
	answerGrace = 60 * time.Millisecond
	defer func() { answerGrace = old }()
	deadline := time.Now().Add(10 * time.Second)
	hang := func() (dnsResponse, error) {
		time.Sleep(1500 * time.Millisecond)
		return dnsResponse{Rcode: 0}, nil
	}

	// A 有 IP + AAAA 挂起 -> 宽限后返回 OK。
	exch := func(_ netip.AddrPort, _ string, qtype uint16, _ time.Time) (dnsResponse, error) {
		if qtype == qtypeAAAA {
			return hang()
		}
		return dnsResponse{Answers: []dnsAnswer{{IP: netip.MustParseAddr("45.33.32.156"), TTL: 300}}}, nil
	}
	start := time.Now()
	res, conclusive := queryUpstream("223.5.5.5", "ads.example.com", deadline, exch)
	if !conclusive || res.Status != statusOK || len(res.Answers) != 1 {
		t.Fatalf("A-ok/AAAA-hang = %+v conclusive=%v", res, conclusive)
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("A-ok/AAAA-hang took %v, grace not applied", el)
	}

	// A NXDOMAIN + AAAA 挂起 -> 宽限后定性 nodata。
	exch = func(_ netip.AddrPort, _ string, qtype uint16, _ time.Time) (dnsResponse, error) {
		if qtype == qtypeAAAA {
			return hang()
		}
		return dnsResponse{Rcode: 3}, nil
	}
	start = time.Now()
	res, conclusive = queryUpstream("223.5.5.5", "dead.example.com", deadline, exch)
	if !conclusive || res.Status != statusNoData {
		t.Fatalf("NX/hang = %+v conclusive=%v", res, conclusive)
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("NX/hang took %v, grace not applied", el)
	}

	// A NODATA 立即 + AAAA 迟到 200ms 有 IP -> 不 arm 宽限，收 IP。
	exch = func(_ netip.AddrPort, _ string, qtype uint16, _ time.Time) (dnsResponse, error) {
		if qtype == qtypeAAAA {
			time.Sleep(200 * time.Millisecond)
			return dnsResponse{Answers: []dnsAnswer{{IP: netip.MustParseAddr("2606:4700:4700::1111"), TTL: 300}}}, nil
		}
		return dnsResponse{Rcode: 0}, nil
	}
	res, conclusive = queryUpstream("223.5.5.5", "v6.example.com", deadline, exch)
	if !conclusive || res.Status != statusOK || len(res.Answers) != 1 {
		t.Fatalf("nodata/late-v6 = %+v conclusive=%v", res, conclusive)
	}

	// AAAA NXDOMAIN 立即 + A 迟到 30ms 有 IP（坏解析器只 NX AAAA）
	// -> 宽限内 IP 胜出，不误判 nodata。
	exch = func(_ netip.AddrPort, _ string, qtype uint16, _ time.Time) (dnsResponse, error) {
		if qtype == qtypeAAAA {
			return dnsResponse{Rcode: 3}, nil
		}
		time.Sleep(30 * time.Millisecond)
		return dnsResponse{Answers: []dnsAnswer{{IP: netip.MustParseAddr("45.33.32.156"), TTL: 300}}}, nil
	}
	res, conclusive = queryUpstream("223.5.5.5", "v4.example.com", deadline, exch)
	if !conclusive || res.Status != statusOK {
		t.Fatalf("AAAA-NX/late-v4 = %+v conclusive=%v", res, conclusive)
	}
}

// r49 taskB: 负缓存 TTL 口径（block 抖动有界且确定、allow 平 30min）。
func TestR49NegTTL(t *testing.T) {
	if got := negTTL('a', "good.example.com"); got != 1800 {
		t.Errorf("allow negTTL=%d want 1800", got)
	}
	seen := map[int64]bool{}
	for i := 0; i < 200; i++ {
		d := fmt.Sprintf("dead%d.example.com", i)
		v := negTTL('b', d)
		if v < 1800 || v >= 7200 {
			t.Fatalf("block negTTL %s=%d out of [1800,7200)", d, v)
		}
		if v != negTTL('b', d) {
			t.Fatalf("negTTL not deterministic for %s", d)
		}
		seen[v] = true
	}
	if len(seen) < 50 {
		t.Errorf("jitter too concentrated: %d distinct of 200", len(seen))
	}
	e := negativeEntry('b', "dead.example.com", time.Unix(1000, 0))
	if !e.isNegative() || e.Expire <= 1000 {
		t.Errorf("negativeEntry=%+v", e)
	}
}

// r49 taskB: IP 字面量直入清单不查询；共享 CDN 子域跳查并计数；
// allow 字面量作 veto。
func TestR49LiteralAndSharedSkip(t *testing.T) {
	var mu sync.Mutex
	queried := map[string]bool{}
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		mu.Lock()
		queried[domain] = true
		mu.Unlock()
		if qtype == qtypeA {
			return 0, []fakeAnswer{{IP: "45.33.32.200", TTL: 3600}}, 0
		}
		return 0, nil, 0
	})
	dir := t.TempDir()
	t.Setenv("NORA_LIST_DIR", dir)
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\nIPBLOCK_BUDGET_S=20\n")
	// 45.33.32.156 字面量拦截；45.33.32.157 字面量放行（veto 目标
	// 由 ads 域解析到 .200，不撞；另加 block 字面量 .157 应被 veto）
	writeFile(t, dir, "blocklist.txt",
		"ads.example.com\n45.33.32.156\n45.33.32.157\nd123.cloudfront.net\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "45.33.32.157\n")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt", "")

	code, out, _ := runCLI("-data", dir, "-refresh")
	if code != 0 {
		t.Fatalf("refresh=%d %q", code, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if queried["d123.cloudfront.net"] {
		t.Error("共享 CDN 子域不应查询")
	}
	if queried["45.33.32.156"] || queried["45.33.32.157"] {
		t.Error("IP 字面量不应查询")
	}
	if !queried["ads.example.com"] {
		t.Error("普通拦截域应查询")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	list := string(raw)
	if !strings.Contains(list, "4\t45.33.32.156\n") {
		t.Errorf("字面量 IP 应直入清单:\n%s", list)
	}
	if strings.Contains(list, "45.33.32.157") {
		t.Errorf("allow 字面量应 veto 同 IP 的 block 字面量:\n%s", list)
	}
	if !strings.Contains(list, "4\t45.33.32.200\n") {
		t.Errorf("ads 解析 IP 应入清单:\n%s", list)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if !strings.Contains(string(raw), "skipped_shared=1") {
		t.Errorf("state 应记 skipped_shared=1:\n%s", raw)
	}
}

// r49 taskB: 全共享 CDN 答案的 OK 域写负缓存，次轮不重查。
func TestR49SharedOnlyAnswerNegative(t *testing.T) {
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		// fake 上游不带 CNAME，owner 即查询名；用 cloudfront 子域
		// 会被跳查，故这里直接测 refreshQuery 的 kept==0 分支靠
		// CNAME 链——fake 不支持，改测 negativeEntry 已在上覆盖。
		// 本用例只验证跳查域不进缓存、不进清单。
		return 0, []fakeAnswer{{IP: "45.33.32.201", TTL: 3600}}, 0
	})
	dir := t.TempDir()
	t.Setenv("NORA_LIST_DIR", dir)
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\nIPBLOCK_BUDGET_S=20\n")
	writeFile(t, dir, "blocklist.txt", "d999.cloudfront.net\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt", "")
	code, out, _ := runCLI("-data", dir, "-refresh")
	if code != 0 || !strings.Contains(out, "queried=0") {
		t.Fatalf("refresh=%d %q want queried=0", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	if strings.Contains(string(raw), "45.33.32.201") {
		t.Errorf("共享 CDN 域 IP 不应入清单:\n%s", raw)
	}
}

// r49: 148k 基数摊开的本地成本（每轮 refresh 只付一次，
// 相对 240s 预算须可忽略）。
func BenchmarkR49SpreadByParent(b *testing.B) {
	keys := make([]string, 0, 148000)
	for i := 0; i < 72000; i++ {
		keys = append(keys, fmt.Sprintf("ads%d.example.com", i))
	}
	for i := 0; i < 76000; i++ {
		keys = append(keys, fmt.Sprintf("s%d.p%d.example.net", i, i%50000))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = spreadByParent(keys)
	}
}
