package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionAndUsage(t *testing.T) {
	code, out, _ := runCLI("-version")
	if code != 0 || out != "nora-ipblock 0.1.0-beta23-r16\n" {
		t.Errorf("-version = %d %q", code, out)
	}
	code, out, errOut := runCLI()
	if code != 2 || out != "" || !strings.Contains(errOut, "Usage:") {
		t.Errorf("无 mode = %d stdout=%q stderr=%q, want exit2+Usage到stderr", code, out, errOut)
	}
	code, _, _ = runCLI("-nope")
	if code != 2 {
		t.Errorf("未知 flag exit = %d, want 2", code)
	}
}

func TestStatusNoStateAndVerbatim(t *testing.T) {
	dir := t.TempDir()
	code, out, _ := runCLI("-data", dir, "-status")
	if code != 0 || out != "ok=0 error=no_state\n" {
		t.Errorf("no_state = %d %q", code, out)
	}
	writeFile(t, dir, "ipblock.state", "last_run=x\nkind=refresh\nok=1\n")
	code, out, _ = runCLI("-data", dir, "--status") // 双横线也要认（脚本用 --status 形式）
	if code != 0 || out != "last_run=x\nkind=refresh\nok=1\n" {
		t.Errorf("status 原样打印 = %d %q", code, out)
	}
}

func TestModePriorityStatusOverFlush(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "ipblock.state", "kind=refresh\n")
	writeFile(t, dir, "ipcache.tsv", cacheHeader+"\n")
	code, out, _ := runCLI("-data", dir, "-status", "-flush")
	if code != 0 || out != "kind=refresh\n" {
		t.Fatalf("priority = %d %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "ipcache.tsv")); err != nil {
		t.Error("-status -flush 只跑 status，缓存不应被删（实测）")
	}
}

func TestFlush(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "ipcache.tsv", cacheHeader+"\nb\t1.2.3.4\t9999999999\tads.example.com\n")
	writeFile(t, dir, "ipblock.list", listHeader+"\n4\t1.2.3.4\n")
	writeFile(t, dir, "ipblock.state", "kind=refresh\n")
	code, out, _ := runCLI("-data", dir, "-flush")
	if code != 0 || out != "ok=1 flushed=1\n" {
		t.Fatalf("flush = %d %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "ipcache.tsv")); !os.IsNotExist(err) {
		t.Error("flush 应删 ipcache.tsv")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	if string(raw) != listHeader+"\n" {
		t.Errorf("flush 后清单只剩表头, got %q", raw)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if string(raw) != "kind=refresh\n" {
		t.Errorf("flush 应保留 state, got %q", raw)
	}
	// 幂等：再 flush 一次仍 ok
	code, out, _ = runCLI("-data", dir, "-flush")
	if code != 0 || out != "ok=1 flushed=1\n" {
		t.Errorf("flush 幂等 = %d %q", code, out)
	}
}

func TestRestoreFromCache(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n")
	writeFile(t, dir, "blocklist.txt", "ads.example.com\nneg.example.com\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "good.example.com\n")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt", "")
	writeFile(t, dir, "ipcache.tsv", fmt.Sprintf(`%s
a	93.184.216.34	%d	good.example.com
b	93.184.216.34	%d	ads.example.com
b	8.8.8.8	%d	ads.example.com
b	2606:4700:4700::1111	%d	ads.example.com
b	198.18.0.5	%d	ads.example.com
b	0.0.0.0	%d	neg.example.com
b	1.2.3.4	%d	ads.example.com
`, cacheHeader, now+3600, now+3600, now+3600, now+3600, now+3600, now+3600, now-5))

	code, out, _ := runCLI("-data", dir, "-restore")
	// fix54r37: 过期 5s 的 1.2.3.4 作为 stale 保留进清单
	wantOut := "ok=1 kind=restore ips4=2 ips6=1 vetoed=1 queried=0 fail=0 note=ok\n"
	if code != 0 || out != wantOut {
		t.Fatalf("restore = %d %q, want %q", code, out, wantOut)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	wantList := listHeader + "\n4\t1.2.3.4\n4\t8.8.8.8\n6\t2606:4700:4700::1111\n"
	if string(raw) != wantList {
		t.Errorf("list =\n%s\nwant:\n%s", raw, wantList)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ipblock.state"))
	st := string(raw)
	for _, kv := range []string{
		"kind=restore", "ok=1", "note=ok", "upstream=223.5.5.5",
		"domains_block=2", "domains_allow=1", "queried=0",
		"files_missing=\n", "cache_total=7", "cache_blocked=6",
		"cache_allowed=1", "cache_pruned=0", "ips4=2", "ips6=1",
		"ips_vetoed=1", "budget_s=240", "stale_kept=1",
	} {
		if !strings.Contains(st, kv) {
			t.Errorf("state 缺 %q:\n%s", kv, st)
		}
	}
	// fix54r37: restore 后 stale 条目保留在缓存（expire 已过为标记）
	raw, _ = os.ReadFile(filepath.Join(dir, "ipcache.tsv"))
	if !strings.Contains(string(raw), "1.2.3.4") {
		t.Errorf("stale 条目应保留:\n%s", raw)
	}
	if !strings.Contains(string(raw), "0.0.0.0") {
		t.Errorf("负缓存标记应保留在缓存里:\n%s", raw)
	}
}

func TestRestoreNoCache(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "blocklist.txt", "ads.example.com\n")
	code, out, _ := runCLI("-data", dir, "-restore")
	if code != 0 || !strings.Contains(out, "note=no_cache") {
		t.Errorf("restore no_cache = %d %q", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	if string(raw) != listHeader+"\n" {
		t.Errorf("no_cache 清单应只有表头: %q", raw)
	}
}

func TestRefreshNoDomains(t *testing.T) {
	dir := t.TempDir()
	code, out, _ := runCLI("-data", dir, "-refresh")
	if code != 0 || !strings.Contains(out, "note=no_domains") ||
		!strings.Contains(out, "queried=0") {
		t.Errorf("refresh no_domains = %d %q", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if !strings.Contains(string(raw),
		"files_missing=blocklist.txt,user_blocklist.txt,whitelist.txt,user_whitelist.txt,safety_whitelist.txt") {
		t.Errorf("state files_missing 不对:\n%s", raw)
	}
}

func TestRefreshMissingDataDir(t *testing.T) {
	code, out, _ := runCLI("-data", filepath.Join(t.TempDir(), "nope"), "-refresh")
	if code != 1 || out != "ok=0 error=write_list_failed\n" {
		t.Errorf("data 目录不存在 = %d %q, want write_list_failed exit1（实测）", code, out)
	}
}

func TestRefreshEndToEnd(t *testing.T) {
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		switch domain {
		case "ads.example.com":
			if qtype == qtypeA {
				return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 60}}, 0
			}
			return 0, []fakeAnswer{{IP: "2606:2800::1", TTL: 999999}}, 0
		case "good.example.com":
			if qtype == qtypeA {
				return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 3600}}, 0
			}
			return 0, nil, 0
		case "nx.example.com":
			return 3, nil, 0
		default: // nodata.example.com
			return 0, nil, 0
		}
	})
	dir := t.TempDir()
	writeFile(t, dir, "config",
		"IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\nIPBLOCK_BUDGET_S=20\n")
	writeFile(t, dir, "blocklist.txt",
		"ads.example.com\nnx.example.com\nnodata.example.com\n*.wild.example.com\nads.example.com\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "good.example.com\n")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt", "")

	before := time.Now().Unix()
	code, out, _ := runCLI("-data", dir, "-refresh")
	// queried: good+ads+nx+nodata=4；fail=2(nodata)；93.* 被 veto，剩 v6
	wantOut := "ok=1 kind=refresh ips4=0 ips6=1 vetoed=1 queried=4 fail=2 note=ok\n"
	if code != 0 || out != wantOut {
		t.Fatalf("refresh = %d %q, want %q", code, out, wantOut)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.state"))
	st := string(raw)
	for _, kv := range []string{
		"kind=refresh", "domains_block=3", "domains_allow=1",
		"skipped_wildcard=1", "queried=4", "query_ok=2", "query_fail=0",
		"fail_domains=2", "fail_nodata=2",
		"fail_examples=nodata.example.com,nx.example.com",
		"cache_total=5", "cache_blocked=4", "cache_allowed=1", // r49: +nx/nodata 负缓存
		"upstream=" + up,
	} {
		if !strings.Contains(st, kv) {
			t.Errorf("state 缺 %q:\n%s", kv, st)
		}
	}
	// TTL clamp：ads v4 TTL60→expire≈now+900（fix55-taskB 默认 TTL_MIN）；v6 TTL999999→now+86400
	raw, _ = os.ReadFile(filepath.Join(dir, "ipcache.tsv"))
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n")[1:] {
		f := strings.Split(line, "\t")
		expire, _ := strconv.ParseInt(f[2], 10, 64)
		switch f[1] {
		case "93.184.216.34":
			if f[0] == "b" && (expire < before+900 || expire > before+905) {
				t.Errorf("ads v4 expire=%d, want ≈%d（TTL clamp 下限）", expire, before+900)
			}
		case "2606:2800::1":
			if expire < before+86400 || expire > before+86405 {
				t.Errorf("ads v6 expire=%d, want ≈%d（TTL clamp 上限）", expire, before+86400)
			}
		}
	}
	// r49: 定性 NXDOMAIN/NODATA 写短期负缓存（0.0.0.0 标记），
	// 不再靠脚本 neg_seed（budget_exhausted 轮它整轮弃种）。
	for _, d := range []string{"nx.example.com", "nodata.example.com"} {
		if !strings.Contains(string(raw), "b\t0.0.0.0\t") ||
			!strings.Contains(string(raw), d) {
			t.Errorf("%s 应有负缓存条目:\n%s", d, raw)
		}
	}

	// 第二轮：ads/good 命中缓存、nx/nodata 命中负缓存，零重查
	code, out, _ = runCLI("-data", dir, "-refresh")
	wantOut = "ok=1 kind=refresh ips4=0 ips6=1 vetoed=1 queried=0 fail=0 note=ok\n"
	if code != 0 || out != wantOut {
		t.Errorf("refresh 第二轮 = %d %q, want %q", code, out, wantOut)
	}
}

func TestRefreshBudgetExhausted(t *testing.T) {
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		if qtype == qtypeA {
			return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 3600}}, 250 * time.Millisecond
		}
		return 0, nil, 250 * time.Millisecond
	})
	dir := t.TempDir()
	writeFile(t, dir, "config",
		"IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\nIPBLOCK_BUDGET_S=1\nIPBLOCK_CONCURRENCY=1\n")
	var domains strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&domains, "d%d.example.com\n", i)
	}
	writeFile(t, dir, "blocklist.txt", domains.String())

	start := time.Now()
	code, out, _ := runCLI("-data", dir, "-refresh")
	elapsed := time.Since(start)
	if code != 0 || !strings.Contains(out, "note=budget_exhausted") {
		t.Fatalf("budget = %d %q, want note=budget_exhausted", code, out)
	}
	if elapsed > 3*time.Second {
		t.Errorf("预算 1s 却跑了 %v", elapsed)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if !strings.Contains(string(raw), "note=budget_exhausted") {
		t.Errorf("state note 应为 budget_exhausted（脚本 neg_seed 依赖）:\n%s", raw)
	}
	// 没轮到的域名不计 fail
	if !strings.Contains(string(raw), "fail_domains=0") &&
		!strings.Contains(string(raw), "fail_domains=1") {
		t.Errorf("预算未查域名不应大批计 fail:\n%s", raw)
	}
}

func TestRefreshAllowMaxCap(t *testing.T) {
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		if qtype == qtypeA {
			return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 3600}}, 0
		}
		return 0, nil, 0
	})
	dir := t.TempDir()
	writeFile(t, dir, "config",
		"IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\nIPBLOCK_ALLOW_MAX=2\n")
	writeFile(t, dir, "whitelist.txt",
		"a1.example.com\na2.example.com\na3.example.com\na4.example.com\n")
	writeFile(t, dir, "blocklist.txt", "ads.example.com\n")
	code, out, _ := runCLI("-data", dir, "-refresh")
	// allow 只查 2 个 + block 1 个 = 3
	if code != 0 || !strings.Contains(out, "queried=3") {
		t.Errorf("allow_max = %d %q, want queried=3", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if !strings.Contains(string(raw), "domains_allow=4") {
		t.Errorf("domains_allow 应报去重总数 4:\n%s", raw)
	}
}

func TestCheckBadUpstream(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM=notanip\nIPBLOCK_UPSTREAM2=\n")
	code, out, _ := runCLI("-data", dir, "-check")
	want := regexp.MustCompile(`^upstream=notanip ok=0 ms=\d+ error=bad upstream "notanip"\n$`)
	if code != 1 || !want.MatchString(out) {
		t.Errorf("check bad upstream = %d %q（实测格式）", code, out)
	}
}

func TestCheckOKAndMixed(t *testing.T) {
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		if qtype == qtypeA {
			return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 60}}, 0
		}
		return 0, []fakeAnswer{{IP: "2606:2800::1", TTL: 60}}, 0
	})
	dir := t.TempDir()
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\n")
	code, out, _ := runCLI("-data", dir, "-check")
	want := regexp.MustCompile(`^upstream=` + regexp.QuoteMeta(up) +
		` ok=1 ms=\d+ ips=93\.184\.216\.34,2606:2800::1\n$`)
	if code != 0 || !want.MatchString(out) {
		t.Errorf("check ok = %d %q", code, out)
	}
	// 一个好一个坏：两行都打印，退出 1
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=notanip\n")
	code, out, _ = runCLI("-data", dir, "-check")
	if code != 1 || strings.Count(out, "\n") != 2 ||
		!strings.Contains(out, "ok=1") || !strings.Contains(out, "ok=0") {
		t.Errorf("check mixed = %d %q", code, out)
	}
}
