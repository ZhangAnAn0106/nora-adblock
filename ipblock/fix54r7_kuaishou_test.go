package main

import (
	"net/netip"
	"testing"
)

// fix54r7: loadDomains 从 Block 剔除保护裸域与被 safety/allow
// （含通配）覆盖的域；广告子域保留。DomainsBlock 即剔除后基数。
func TestFix54r7LoadDomainsPrunesBlock(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "blocklist.txt",
		"gifshow.com\nksapisrv.com\nkwaizt.com\nkuaishouzt.com\n"+
			"api.kuaishouzt.com\nsub.api.kuaishouzt.com\n"+
			"p4-plat.wsukwai.com\naz4-api-js.gifshow.com\n"+
			"ad.partner.gifshow.com\nulogjs.gifshow.com\nexample-ads.com\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt",
		"api.kuaishouzt.com\naz4-api-js.gifshow.com\n*-plat.wsukwai.com\n")

	ds := loadDomains(dir)
	if len(ds.Block) != 3 {
		t.Errorf("domains_block=%d block=%v, want 3 (ad.partner/ulogjs/example-ads)", len(ds.Block), ds.Block)
	}
	for _, d := range []string{"ad.partner.gifshow.com", "ulogjs.gifshow.com", "example-ads.com"} {
		if !ds.Block[d] {
			t.Errorf("block 应保留广告域 %s", d)
		}
	}
	for _, d := range []string{"gifshow.com", "ksapisrv.com", "api.kuaishouzt.com",
		"sub.api.kuaishouzt.com", "p4-plat.wsukwai.com", "az4-api-js.gifshow.com"} {
		if ds.Block[d] {
			t.Errorf("block 应剔除 %s（裸域护栏/safety 覆盖）", d)
		}
	}
	if len(ds.AllowWild) != 1 || ds.AllowWild[0] != "*-plat.wsukwai.com" {
		t.Errorf("allowWild=%v, want [*-plat.wsukwai.com]", ds.AllowWild)
	}
	if ds.SkippedWildcard != 0 {
		t.Errorf("skipped_wildcard=%d, want 0（allow 通配真生效）", ds.SkippedWildcard)
	}
	if len(protectedBareDomains) != 30 {
		t.Errorf("protectedBareDomains=%d, want 30（与 daemon 同表）", len(protectedBareDomains))
	}
}

// fix54r7: buildList 排除旧缓存中被 safety/allow 覆盖或为保护
// 裸域的拦截条目，哪怕 ds.Block 里还残留（旧名单/旧缓存也救）。
func TestFix54r7BuildListExcludesCoveredCache(t *testing.T) {
	ds := domainSets{
		Block: map[string]bool{
			"gifshow.com": true, "api.kuaishouzt.com": true,
			"p4-plat.wsukwai.com": true, "az4-api-js.gifshow.com": true,
			"ad.partner.gifshow.com": true, "ulogjs.gifshow.com": true,
		},
		Allow:     map[string]bool{"api.kuaishouzt.com": true, "az4-api-js.gifshow.com": true},
		AllowWild: []string{"*-plat.wsukwai.com"},
	}
	mk := func(ip, domain string) cacheEntry {
		return cacheEntry{Kind: 'b', IP: netip.MustParseAddr(ip).Unmap(),
			Expire: 9999999999, Domain: domain}
	}
	entries := []cacheEntry{
		mk("8.8.8.8", "gifshow.com"),            // 保护裸域，排除
		mk("8.8.4.4", "api.kuaishouzt.com"),     // safety 普通覆盖，排除
		mk("1.1.1.1", "p4-plat.wsukwai.com"),    // safety 通配覆盖，排除
		mk("1.0.0.1", "az4-api-js.gifshow.com"), // safety 普通覆盖，排除
		mk("9.9.9.9", "ad.partner.gifshow.com"), // 广告子域，进清单
		mk("9.9.9.10", "ulogjs.gifshow.com"),    // 广告子域，进清单
	}
	bl := buildList(entries, ds)
	if len(bl.IPs4) != 2 || bl.IPs4[0].String() != "9.9.9.9" || bl.IPs4[1].String() != "9.9.9.10" {
		t.Errorf("ips4=%v, want [9.9.9.9 9.9.9.10]（仅广告子域）", bl.IPs4)
	}
	if bl.Vetoed != 0 {
		t.Errorf("vetoed=%d, want 0（覆盖排除不计 vetoed）", bl.Vetoed)
	}
}

// fix54r7: 通配匹配语义与 daemon 一致；单标签 allow 不整 TLD 覆盖。
func TestFix54r7AllowCovered(t *testing.T) {
	ds := domainSets{
		Allow:     map[string]bool{"api.kuaishouzt.com": true, "com": true},
		AllowWild: []string{"*-plat.wsukwai.com", "*.safe.example.com"},
	}
	cases := map[string]bool{
		"api.kuaishouzt.com":     true,
		"sub.api.kuaishouzt.com": true,
		"kuaishouzt.com":         false, // 父域不被子域条目覆盖
		"p4-plat.wsukwai.com":    true,
		"plat.wsukwai.com":       false, // *-plat 需要 -plat 前缀段
		"safe.example.com":       true,  // *.x 亦匹配裸域 x
		"a.safe.example.com":     true,
		"ad.partner.gifshow.com": false, // com 单标签不覆盖
	}
	for name, want := range cases {
		if got := ds.allowCovered(name); got != want {
			t.Errorf("allowCovered(%q)=%v, want %v", name, got, want)
		}
	}
}
