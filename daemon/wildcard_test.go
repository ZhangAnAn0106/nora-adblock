package main

import (
	"os"
	"path/filepath"
	"testing"
)

// v1.0.13 通配符: "*" 匹配任意字符 (含点), 模式必须匹配整个域名。
// 裸 *xxx* 是子串匹配, ||*域名^ 是子域通配, 前缀/后缀形式按锚定匹配。
func TestMatchWildcard(t *testing.T) {
	cases := []struct {
		pattern string
		domain  string
		want    bool
	}{
		// substring: *xxx*
		{"*snssdk*", "i.snssdk.com", true},
		{"*snssdk*", "api.snssdk.com", true},
		{"*snssdk*", "snssdk.com", true},
		{"*snssdk*", "example.com", false},
		{"*snssdk*", "mysnssdkx.org", true},
		{"*toutiao*", "api.toutiao.com", true},
		{"*toutiao*", "toutiaoapi.com", true},
		// suffix: *domain (||*域名^)
		{"*novel.byteimg.com", "p3-novel.byteimg.com", true},
		{"*novel.byteimg.com", "novel.byteimg.com", true},
		{"*novel.byteimg.com", "anovel.byteimg.com", true},
		{"*novel.byteimg.com", "novel.byteimg.com.evil.com", false},
		{"*tanx.com", "a.tanx.com", true},
		{"*tanx.com", "tanx.com", true},
		// prefix: domain*
		{"dun.163*", "dun.163.com", true},
		{"dun.163*", "dun.163yun.com", true},
		{"dun.163*", "xdun.163.com", false},
		// prefix + suffix: p*.douyinpic.com
		{"p*.douyinpic.com", "p1.douyinpic.com", true},
		{"p*.douyinpic.com", "p9.douyinpic.com", true},
		{"p*.douyinpic.com", "x.douyinpic.com", false},
		{"p*.douyinpic.com", "p1.douyinpic.com.evil.com", false},
		// multi-segment, ordered: *reading*fqnovel*.com
		{"*reading*fqnovel*.com", "api-reading.fqnovel.com", true},
		{"*reading*fqnovel*.com", "reading-fqnovelvod.com", true},
		{"*reading*fqnovel*.com", "fqnovel-reading.com", false},
		{"*reading*fqnovel*.com", "fqnovel.com", false},
		// *ad*X* needs both segments, in order
		{"*ad*qumao*", "x-ad-qumao.com", true},
		{"*ad*qumao*", "qumao-ad.com", false},
		{"*ad*qumao*", "ad.com", false},
		// "*." prefix also matches the bare domain (old ||*.域名^ behaviour)
		{"*.example.com", "example.com", true},
		{"*.example.com", "sub.example.com", true},
		{"*.example.com", "badexample.com", false},
		// no "*" is an exact match (defensive)
		{"example.com", "example.com", true},
		{"example.com", "sub.example.com", false},
		// case-insensitive, trailing dot tolerated
		{"*SNSSDK*", "i.snssdk.com", true},
		{"*snssdk*", "i.snssdk.com.", true},
	}
	for _, c := range cases {
		if got := matchWildcard(c.pattern, c.domain); got != c.want {
			t.Errorf("matchWildcard(%q, %q)=%v want %v", c.pattern, c.domain, got, c.want)
		}
	}
}

func TestNormalizeWildcard(t *testing.T) {
	cases := map[string]string{
		"||*novel.byteimg.com^":  "*novel.byteimg.com",
		"@@||*m*.360buyimg.com^": "*m*.360buyimg.com",
		"*snssdk*":               "*snssdk*",
		"||dun.163*":             "dun.163*",
		// fix54r3 (P1-4): longest literal segment < 3 is rejected
		// (was kept); "*ad*qumao*" style rules still pass.
		"||*ad*qm*":     "",
		"  *TOUTIAO*  ": "*toutiao*",
		// rejected: regex rules, no literal text, bad characters
		"@@/.*weixin.*/":    "",
		"*":                 "",
		"**":                "",
		"*.*":               "",
		"||*foo_bar.com^":   "",
		"plain.example.com": "plain.example.com", // no "*": kept, Add() drops it
	}
	for in, want := range cases {
		if got := normalizeWildcard(in); got != want {
			t.Errorf("normalizeWildcard(%q)=%q want %q", in, got, want)
		}
	}
}

func TestWildcardSetAddDropsPlain(t *testing.T) {
	ws := NewWildcardSet()
	ws.Add("plain.example.com") // no "*": must not be stored
	ws.Add("*snssdk*")
	if ws.Len() != 1 {
		t.Errorf("Len()=%d want 1", ws.Len())
	}
	if !ws.Match("i.snssdk.com") {
		t.Error("i.snssdk.com should match *snssdk*")
	}
	if ws.Match("plain.example.com") {
		t.Error("plain.example.com must not match a wildcard set")
	}
}

func TestWildcardPriority(t *testing.T) {
	dir := t.TempDir()
	// fix54r7: bare qq.com is dropped by the guard; use qqcdn.com.
	writeList(t, dir, "blocklist.txt", "qqcdn.com\n")
	writeList(t, dir, "whitelist.txt", "i.adsdk.com\napi.adsdk.com\n")
	// fix54r3: "*qq*" rejected as too broad; fix54r46: "*snssdk*"
	// dropped as whole-domain-equivalent over a protected domain,
	// so the substring slot uses a non-protected family.
	writeList(t, dir, "block_wildcard.txt", "*adsdk*\n*qqcdn*\n")
	writeList(t, dir, "allow_wildcard.txt", "*weixin*\n")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", "")

	lm := NewListManager(dir)
	if !lm.ReloadIfChanged() {
		t.Fatal("initial load not reported as change")
	}
	if wb, ww := lm.WildCounts(); wb != 2 || ww != 1 {
		t.Errorf("WildCounts()=(%d,%d) want (2,1)", wb, ww)
	}
	checks := map[string]bool{
		// cloud allow (plain) beats cloud block wildcard
		"i.adsdk.com":   false,
		"api.adsdk.com": false,
		// cloud block wildcard blocks what plain lists miss
		"other.adsdk.com": true,
		"log.adsdk.com":   true,
		// cloud allow wildcard beats cloud block (plain and wild)
		"a.weixin.qq.com": false,
		"weixin.qq.com":   false,
		// plain block still works alongside wildcards
		"other.qqcdn.com": true,
		// untouched
		"unrelated.org": false,
	}
	for name, want := range checks {
		if got := lm.Blocked(name); got != want {
			t.Errorf("Blocked(%q)=%v want %v", name, got, want)
		}
	}

	// hot reload of the wildcard files
	writeList(t, dir, "block_wildcard.txt", "*adsdk*\n*qqcdn*\n*newad*\n")
	bumpMtime(t, dir, "block_wildcard.txt")
	if !lm.ReloadIfChanged() {
		t.Fatal("reload after wildcard edit not detected")
	}
	if !lm.Blocked("x.newad.net") {
		t.Error("x.newad.net should be blocked after wildcard reload")
	}
	// fix54r3 (P1-7): a deleted wildcard file keeps the previous
	// set (was: reloaded as empty, unblocking everything) and the
	// disappearance alone is not reported as a change.
	if err := os.Remove(filepath.Join(dir, "block_wildcard.txt")); err != nil {
		t.Fatal(err)
	}
	if lm.ReloadIfChanged() {
		t.Error("wildcard file removal must not report a change (old set kept)")
	}
	if !lm.Blocked("other.adsdk.com") {
		t.Error("other.adsdk.com should stay blocked after wildcard file removal")
	}
	if wb, _ := lm.WildCounts(); wb != 3 {
		t.Errorf("WildCounts block=%d want 3 (kept) after removal", wb)
	}
}
