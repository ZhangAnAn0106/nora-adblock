package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fix54r7: cloud blacklist bare whole domains (||gifshow.com^ etc.)
// killed Kuaishou. Safety wildcard + protected-bare guard must let
// core hosts through while ad subdomains stay blocked.
func TestFix54r7KuaishouCoreAllowedAdSubdomainsBlocked(t *testing.T) {
	dir := t.TempDir()
	// Cloud blocklist as shipped when the bug hit: bare core domains
	// plus specific core hosts plus real ad subdomains.
	writeList(t, dir, "blocklist.txt",
		"gifshow.com\nksapisrv.com\nkwaizt.com\nkuaishouzt.com\n"+
			"api.kuaishouzt.com\np4-plat.wsukwai.com\naz4-api-js.gifshow.com\n"+
			"ad.partner.gifshow.com\nulogjs.gifshow.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	// Safety: plain core hosts + wildcard plat hosts.
	writeList(t, dir, "safety_whitelist.txt",
		"api.kuaishouzt.com\naz4-api-js.gifshow.com\n*-plat.wsukwai.com\n")
	writeList(t, dir, "doh_hosts.txt",
		"api.kuaishouzt.com\np4-plat.wsukwai.com\ndoh.example.com\n")

	lm := NewListManager(dir)
	if !lm.ReloadIfChanged() {
		t.Fatal("initial load not reported as change")
	}
	allowed := []string{
		"api.kuaishouzt.com",     // safety plain
		"sub.api.kuaishouzt.com", // safety plain suffix
		"p4-plat.wsukwai.com",    // safety wildcard *-plat.wsukwai.com
		"az4-api-js.gifshow.com", // safety plain
		"other.gifshow.com",      // bare gifshow.com dropped by guard
		"gifshow.com",            // bare itself not blocked
		"ksapisrv.com",           // bare dropped
		"anything.ksapisrv.com",  // no subdomain rule -> allowed
	}
	for _, name := range allowed {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want allowed (fix54r7)", name)
		}
	}
	blocked := []string{
		"ad.partner.gifshow.com", // ad subdomain, not in safety
		"ulogjs.gifshow.com",     // ad subdomain, not in safety
		"x.ulogjs.gifshow.com",
	}
	for _, name := range blocked {
		if !lm.Blocked(name) {
			t.Errorf("Blocked(%q)=false, want blocked (fix54r7)", name)
		}
	}
	// Counts: block keeps 5 specific hosts (4 bare dropped);
	// safety = 2 plain + 1 wildcard.
	bc, _, _, _, sc := lm.Counts()
	if bc != 5 {
		t.Errorf("block count=%d, want 5 (bare protected dropped)", bc)
	}
	if sc != 3 {
		t.Errorf("safety count=%d, want 3 (2 plain + 1 wild)", sc)
	}
	// BlockedDoH honours safety plain + wildcard too.
	if lm.BlockedDoH("api.kuaishouzt.com") || lm.BlockedDoH("p4-plat.wsukwai.com") {
		t.Error("safety plain/wild must rescue DoH hosts (fix54r7)")
	}
	if !lm.BlockedDoH("doh.example.com") {
		t.Error("doh.example.com should stay DoH-blocked")
	}
}

// fix54r7: guard applies to cloud blocklist load only; an explicit
// user_blocklist bare entry is respected, safety bare entries load.
func TestFix54r7BareGuardLoadScope(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt",
		"gifshow.com\ndouyin.com\nqq.com\nalipay.com\nbaidu.com\n"+
			"ad.gifshow.com\nads.douyin.com\nexample.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "kuaishou.com\n")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", "wechat.com\nalipay.com\n")

	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	bc, _, ub, _, sc := lm.Counts()
	if bc != 3 {
		t.Errorf("block count=%d, want 3 (ad.gifshow/ads.douyin/example)", bc)
	}
	if ub != 1 {
		t.Errorf("user_block count=%d, want 1 (user bare respected)", ub)
	}
	if sc != 2 {
		t.Errorf("safety count=%d, want 2 (safety bare kept)", sc)
	}
	if !lm.Blocked("kuaishou.com") || !lm.Blocked("www.kuaishou.com") {
		t.Error("explicit user_blocklist bare kuaishou.com must block")
	}
	if lm.Blocked("gifshow.com") || lm.Blocked("www.douyin.com") {
		t.Error("cloud bare protected domains must not block")
	}
	if !lm.Blocked("ad.gifshow.com") || !lm.Blocked("ads.douyin.com") {
		t.Error("ad subdomains under protected domains must stay blocked")
	}
	// Every protected entry is recognised, subdomains are not.
	for d := range protectedBareDomains {
		if !isProtectedBareDomain(d) || isProtectedBareDomain("ad."+d) {
			t.Errorf("protected check wrong for %q", d)
		}
	}
	if len(protectedBareDomains) != 30 {
		t.Errorf("protectedBareDomains=%d entries, want 30", len(protectedBareDomains))
	}
}

// fix54r7: parse-rules drops protected bare plain rules (incl. the
// ||*.domain^ form), keeps subdomains, counts only kept rules.
func TestFix54r7ParseRulesBareGuard(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	plainOut := filepath.Join(dir, "plain.txt")
	wildOut := filepath.Join(dir, "wild.txt")
	src := "||gifshow.com^\n||ksapisrv.com^\n||*.kwaizt.com^\n" +
		"||kuaishouzt.com^\n||qq.com^\n" +
		"||ad.partner.gifshow.com^\n||ulogjs.gifshow.com^\n" +
		"||example.com^\n||*adsdk.example.com^\n"
	if err := os.WriteFile(in, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	plainN, wildN, err := parseRulesFileGo(in, plainOut, wildOut)
	if err != nil {
		t.Fatal(err)
	}
	if plainN != 3 || wildN != 1 {
		t.Errorf("parse counts plain=%d wild=%d, want 3/1 (5 bare dropped, uncounted)", plainN, wildN)
	}
	b, err := os.ReadFile(plainOut)
	if err != nil {
		t.Fatal(err)
	}
	plain := string(b)
	for _, want := range []string{"ad.partner.gifshow.com\n", "ulogjs.gifshow.com\n", "example.com\n"} {
		if !strings.Contains(plain, want) {
			t.Errorf("plain out missing %q, got %q", want, plain)
		}
	}
	for _, bare := range []string{"gifshow.com\n", "ksapisrv.com\n", "kwaizt.com\n", "kuaishouzt.com\n", "qq.com\n"} {
		// Subdomain lines end with the bare domain too; check a
		// line that is exactly the bare domain.
		for _, line := range strings.Split(plain, "\n") {
			if line == strings.TrimSuffix(bare, "\n") {
				t.Errorf("plain out contains bare protected %q", line)
			}
		}
	}
}

// fix54r7 热加载：小名单改动在一个 fast tick（ReloadSmallIfChanged，
// 守护每 ~2s 调一次）内生效，且不重解析云端大名单；大名单改动只在
// slow tick（ReloadIfChanged）生效。用文件读计数断言，不真睡。
func TestFix54r7SmallReloadFastTick(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "ads.example.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "block_wildcard.txt", "*adsdk*\n")
	writeList(t, dir, "allow_wildcard.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged() // startup / slow tick: everything once
	if !lm.Blocked("ads.example.com") {
		t.Fatal("ads.example.com should start blocked")
	}
	bigLoads := lm.fileLoads["blocklist.txt"] + lm.fileLoads["whitelist.txt"] +
		lm.fileLoads["block_wildcard.txt"] + lm.fileLoads["allow_wildcard.txt"]

	// allow: user_whitelist edit -> one fast tick -> allowed.
	writeList(t, dir, "user_whitelist.txt", "ads.example.com\n")
	bumpMtime(t, dir, "user_whitelist.txt")
	if !lm.ReloadSmallIfChanged(false) {
		t.Fatal("small reload should report the user_whitelist change")
	}
	if lm.Blocked("ads.example.com") {
		t.Error("allow must be effective within one fast tick (<=2s)")
	}
	if got := lm.fileLoads["blocklist.txt"] + lm.fileLoads["whitelist.txt"] +
		lm.fileLoads["block_wildcard.txt"] + lm.fileLoads["allow_wildcard.txt"]; got != bigLoads {
		t.Errorf("big cloud lists re-parsed on small change: loads %d -> %d", bigLoads, got)
	}

	// user_blocklist + safety + temp_allow are small too.
	writeList(t, dir, "user_blocklist.txt", "newad.example.com\n")
	bumpMtime(t, dir, "user_blocklist.txt")
	writeList(t, dir, "safety_whitelist.txt", "*-plat.wsukwai.com\n")
	bumpMtime(t, dir, "safety_whitelist.txt")
	writeList(t, dir, "temp_allow.tsv", "temp.example.com\t9999999999\n")
	// temp domain is cloud-blocked via wildcard? block it plainly first
	// through user_blocklist would beat temp; use blocklist instead:
	// (checked below after slow tick) — here just assert small reload
	// picks up user_block + safety in one fast tick.
	if !lm.ReloadSmallIfChanged(false) {
		t.Fatal("small reload should report user_block/safety changes")
	}
	if !lm.Blocked("newad.example.com") {
		t.Error("user_blocklist edit must be effective within one fast tick")
	}
	if lm.Blocked("p4-plat.wsukwai.com") {
		t.Error("safety wildcard edit must be effective within one fast tick")
	}
	if got := lm.fileLoads["blocklist.txt"]; got != 1 {
		t.Errorf("blocklist loads=%d, want 1 (startup only)", got)
	}

	// Big-list edit does NOT take effect on the fast tick, only slow.
	writeList(t, dir, "blocklist.txt", "ads.example.com\nbig.example.com\ntemp.example.com\n")
	bumpMtime(t, dir, "blocklist.txt")
	lm.ReloadSmallIfChanged(false)
	if lm.Blocked("big.example.com") {
		t.Error("cloud blocklist change must wait for the slow tick")
	}
	lm.ReloadIfChanged() // slow tick
	if !lm.Blocked("big.example.com") {
		t.Error("cloud blocklist change must apply on the slow tick")
	}
	// temp_allow (written earlier, still live) beats the cloud block.
	if lm.Blocked("temp.example.com") {
		t.Error("temp_allow entry must allow within the fast-tick path")
	}
}

// fix54r7: reload.trigger 强制重读小名单（同秒同大小改写也生效），
// 消费后文件消失；无 trigger 时不误报。
func TestFix54r7ReloadTriggerForcesSmallReload(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "ads.example.com\n")
	writeList(t, dir, "user_whitelist.txt", "aaa.example.com\n")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	if lm.ConsumeReloadTrigger() {
		t.Error("no trigger file should report false")
	}
	// Same-size rewrite with mtime forced back: stamp check alone
	// would miss it; the trigger must force the re-read.
	p := filepath.Join(dir, "user_whitelist.txt")
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	writeList(t, dir, "user_whitelist.txt", "ads.example.com\n") // same size
	if err := os.Chtimes(p, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if lm.ReloadSmallIfChanged(false) {
		t.Fatal("stamp-identical rewrite should be skipped without trigger")
	}
	if !lm.Blocked("ads.example.com") {
		t.Fatal("precondition: still blocked before trigger")
	}
	writeList(t, dir, reloadTriggerFile, "123\n")
	if !lm.ConsumeReloadTrigger() {
		t.Fatal("trigger file should be consumed")
	}
	if _, err := os.Stat(filepath.Join(dir, reloadTriggerFile)); !os.IsNotExist(err) {
		t.Error("trigger file must be removed on consume")
	}
	if !lm.ReloadSmallIfChanged(true) {
		t.Fatal("forced small reload should report change")
	}
	if lm.Blocked("ads.example.com") {
		t.Error("trigger-forced reload must apply the allow")
	}
}
