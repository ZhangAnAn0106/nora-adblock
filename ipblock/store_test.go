package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDomains(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "blocklist.txt", `# 注释
! 也是注释

Ads.Example.COM.
ads.example.com
*.wild.example.com
bad_domain
com
dup.example.com # 行内注释取第一字段
`)
	writeFile(t, dir, "user_blocklist.txt", "ads.example.com\nuser.example.com\n")
	// whitelist / user_whitelist 缺失，safety 存在
	writeFile(t, dir, "safety_whitelist.txt", "good.example.com\n*.safe.example.com\n")

	ds := loadDomains(dir)
	// block: ads, bad_domain, com, dup, user = 5（去重+归一）
	if len(ds.Block) != 5 {
		t.Errorf("block = %v", ds.Block)
	}
	for _, d := range []string{"ads.example.com", "bad_domain", "com", "dup.example.com", "user.example.com"} {
		if !ds.Block[d] {
			t.Errorf("block 缺 %s", d)
		}
	}
	if len(ds.Allow) != 1 || !ds.Allow["good.example.com"] {
		t.Errorf("allow = %v", ds.Allow)
	}
	// fix54r7: safety 通配行真生效收进 AllowWild，不再计 skipped；
	// 只剩拦截侧 *.wild.example.com 一行计 skipped。
	if len(ds.AllowWild) != 1 || ds.AllowWild[0] != "*.safe.example.com" {
		t.Errorf("allowWild = %v", ds.AllowWild)
	}
	if ds.SkippedWildcard != 1 {
		t.Errorf("skipped_wildcard = %d, want 1", ds.SkippedWildcard)
	}
	wantMissing := "whitelist.txt,user_whitelist.txt"
	if strings.Join(ds.FilesMissing, ",") != wantMissing {
		t.Errorf("files_missing = %v, want %s（顺序照原版）", ds.FilesMissing, wantMissing)
	}
}

func TestLoadDomainsAllMissingOrder(t *testing.T) {
	ds := loadDomains(t.TempDir())
	want := "blocklist.txt,user_blocklist.txt,whitelist.txt,user_whitelist.txt,safety_whitelist.txt"
	if strings.Join(ds.FilesMissing, ",") != want {
		t.Errorf("files_missing = %v", ds.FilesMissing)
	}
}

func TestLoadCachePruneAndValidate(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	writeFile(t, dir, "ipcache.tsv", fmt.Sprintf(`%s
b	93.184.216.34	%d	ads.example.com
a	93.184.216.34	%d	good.example.com
b	0.0.0.0	%d	neg.example.com
b	1.2.3.4	%d	expired.example.com
x	1.2.3.4	%d	badkind.example.com
b	notanip	%d	badip.example.com
b	1.2.3.4	notanumber	badexpire.example.com
b	1.2.3.4	%d
b	93.184.216.34	%d	ads.example.com
`, cacheHeader, now+3600, now+3600, now+3600, now-10, now+3600, now+3600, now+3600, now+7200))
	// 注：最后一条 ads 重复但 expire 更大，保留大者；倒数第二行字段不足跳过
	c := loadCache(dir, now)
	if !c.Exists {
		t.Fatal("cache 应存在")
	}
	// fix54r37: 刚过期条目保留为 stale（宽限期内不 prune），
	// hitSet 仍不认它（下轮重查）。
	if c.Pruned != 0 || c.Stale != 1 {
		t.Errorf("pruned/stale = %d/%d, want 0/1", c.Pruned, c.Stale)
	}
	total, blocked, allowed := c.counts()
	if total != 4 || blocked != 3 || allowed != 1 {
		t.Errorf("counts = %d/%d/%d, want 4/3/1（含 stale）", total, blocked, allowed)
	}
	hits := c.hitSet()
	if !hits["b\x00ads.example.com"] || !hits["b\x00neg.example.com"] ||
		!hits["a\x00good.example.com"] || hits["b\x00expired.example.com"] {
		t.Errorf("hitSet = %v（负缓存算命中、过期不算）", hits)
	}
	for _, e := range c.Entries {
		if e.Domain == "ads.example.com" && e.Expire != now+7200 {
			t.Errorf("重复条目应留 expire 大者, got %d", e.Expire)
		}
		if e.Domain == "neg.example.com" && !e.isNegative() {
			t.Error("0.0.0.0 应识别为负缓存")
		}
	}
}

func TestLoadCacheMissing(t *testing.T) {
	c := loadCache(t.TempDir(), time.Now().Unix())
	if c.Exists || len(c.Entries) != 0 || c.Pruned != 0 {
		t.Errorf("missing cache = %+v", c)
	}
}

func TestRenderCacheSort(t *testing.T) {
	entries := []cacheEntry{
		{Kind: 'b', IP: netip.MustParseAddr("2606:2800::1"), Expire: 100, Domain: "b.example.com"},
		{Kind: 'b', IP: netip.MustParseAddr("93.184.216.34"), Expire: 100, Domain: "b.example.com"},
		{Kind: 'a', IP: netip.MustParseAddr("2606:2800::2"), Expire: 100, Domain: "a.example.com"},
		{Kind: 'a', IP: netip.MustParseAddr("8.8.8.8"), Expire: 100, Domain: "a.example.com"},
	}
	got := renderCache(entries)
	want := cacheHeader + "\n" +
		"a\t8.8.8.8\t100\ta.example.com\n" +
		"a\t2606:2800::2\t100\ta.example.com\n" +
		"b\t93.184.216.34\t100\tb.example.com\n" +
		"b\t2606:2800::1\t100\tb.example.com\n"
	if got != want {
		t.Errorf("renderCache =\n%s\nwant:\n%s", got, want)
	}
}

func TestBuildListVetoBogusNegative(t *testing.T) {
	ds := domainSets{
		Block: map[string]bool{"ads.example.com": true, "neg.example.com": true},
		Allow: map[string]bool{"good.example.com": true},
	}
	mk := func(kind byte, ip, domain string) cacheEntry {
		return cacheEntry{Kind: kind, IP: netip.MustParseAddr(ip).Unmap(),
			Expire: 9999999999, Domain: domain}
	}
	entries := []cacheEntry{
		mk('b', "93.184.216.34", "ads.example.com"),        // 被 allow 否决
		mk('a', "93.184.216.34", "good.example.com"),       //
		mk('b', "8.8.8.8", "ads.example.com"),              // 进清单
		mk('b', "2606:4700:4700::1111", "ads.example.com"), // 进清单 v6
		mk('b', "0.0.0.0", "neg.example.com"),              // 负缓存不进
		mk('b', "::", "neg.example.com"),                   // 负缓存不进
		mk('b', "198.18.0.5", "ads.example.com"),           // fake-ip 不进
		mk('b', "192.168.1.1", "ads.example.com"),          // 私网不进
		mk('b', "127.0.0.1", "ads.example.com"),            // loopback 不进
		mk('b', "1.1.1.1", "removed.example.com"),          // 域名已不在名单，不进
		mk('a', "8.8.4.4", "removed-allow.example.com"),
		mk('b', "8.8.4.4", "ads.example.com"), // allow 侧域名已删，不否决
	}
	bl := buildList(entries, ds)
	if bl.Vetoed != 1 {
		t.Errorf("vetoed = %d, want 1（bogus/负缓存不计 vetoed）", bl.Vetoed)
	}
	if len(bl.IPs4) != 2 || bl.IPs4[0].String() != "8.8.4.4" || bl.IPs4[1].String() != "8.8.8.8" {
		t.Errorf("ips4 = %v", bl.IPs4)
	}
	if len(bl.IPs6) != 1 || bl.IPs6[0].String() != "2606:4700:4700::1111" {
		t.Errorf("ips6 = %v", bl.IPs6)
	}
	want := listHeader + "\n4\t8.8.4.4\n4\t8.8.8.8\n6\t2606:4700:4700::1111\n"
	if got := renderList(bl); got != want {
		t.Errorf("renderList =\n%s\nwant:\n%s", got, want)
	}
}

func TestIsBogusIP(t *testing.T) {
	bogus := []string{
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "100.127.255.255",
		"127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255",
		"192.0.2.1", "192.168.0.1", "198.18.0.1", "198.19.255.255",
		"198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
		"255.255.255.255",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:192.168.0.1",
		"fe80::1", "febf::1", "fc00::1", "fd12:3456::1", "ff02::1",
		"2001:db8::1", "64:ff9b::a9fe:a9fe", "100::1",
	}
	for _, s := range bogus {
		if !isBogusIP(netip.MustParseAddr(s)) {
			t.Errorf("isBogusIP(%s) = false, want true", s)
		}
	}
	public := []string{
		"8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1",
		"100.128.0.1", "198.20.0.1", "223.5.5.5", "119.29.29.29",
		"2606:4700:4700::1111", "2001:4860:4860::8888",
	}
	for _, s := range public {
		if isBogusIP(netip.MustParseAddr(s)) {
			t.Errorf("isBogusIP(%s) = true, want false", s)
		}
	}
}

func TestStateRenderOrder(t *testing.T) {
	st := state{
		LastRun: "2026-12-12 15:59:48", LastEpoch: 1797067188,
		Kind: "refresh", OK: 1, Note: "ok",
		Upstream: "223.5.5.5,119.29.29.29", IntervalH: 6,
		TTLMin: 3600, TTLMax: 86400,
		DomainsBlock: 8, DomainsAllow: 3, SkippedWildcard: 1,
		Queried: 5, QueryOK: 3, QueryFail: 1, FailDomains: 2, FailNodata: 1,
		FailExamples: "a.example.com,b.example.com",
		FilesMissing: "user_whitelist.txt",
		CacheTotal:   10, CacheBlocked: 7, CacheAllowed: 3, CachePruned: 2,
		IPs4: 4, IPs6: 1, IPsVetoed: 2, BudgetS: 20, ElapsedMs: 123,
	}
	want := `last_run=2026-12-12 15:59:48
last_epoch=1797067188
kind=refresh
ok=1
note=ok
upstream=223.5.5.5,119.29.29.29
interval_h=6
ttl_min=3600
ttl_max=86400
domains_block=8
domains_allow=3
skipped_wildcard=1
queried=5
query_ok=3
query_fail=1
fail_domains=2
fail_nodata=1
fail_examples=a.example.com,b.example.com
files_missing=user_whitelist.txt
cache_total=10
cache_blocked=7
cache_allowed=3
cache_pruned=2
ips4=4
ips6=1
ips_vetoed=2
budget_s=20
elapsed_ms=123
stale_kept=0
skipped_shared=0
`
	if got := st.render(); got != want {
		t.Errorf("state render =\n%s\nwant:\n%s", got, want)
	}
}

func TestWriteFileAtomicSymlinkAndPerm(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	writeFile(t, dir, "target.txt", "original\n")
	link := filepath.Join(dir, "ipblock.list")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(dir, "ipblock.list", "new content\n"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(target)
	if string(raw) != "original\n" {
		t.Errorf("符号链接目标被截断: %q", raw)
	}
	raw, _ = os.ReadFile(link)
	if string(raw) != "new content\n" {
		t.Errorf("list 内容 = %q", raw)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		t.Error("rename 后应是普通文件而非符号链接")
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("perm = %o, want 644", fi.Mode().Perm())
	}
	// 无临时文件残留
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".nora-ipblock-") {
			t.Errorf("临时文件残留: %s", e.Name())
		}
	}
}

func TestWriteFileAtomicMissingDir(t *testing.T) {
	if err := writeFileAtomic(filepath.Join(t.TempDir(), "nope"), "x", "y"); err == nil {
		t.Error("目录不存在应报错")
	}
}
