package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fix54r3 (P1-4): blanket-block wildcards are rejected at both gates
// (normalizeWildcard for load time, mirrorRuleLine for parse time),
// while the real cloud-list shapes keep working. Boundary rationale
// is on validWildcardPattern in list.go.
func TestFix54r3WildcardTooBroad(t *testing.T) {
	reject := []string{
		"*com*", "*a*", "*.com", "*cn*", "*.cn", "*info*", "*.info",
		"*.com.cn", "*.co.uk", "*a.com", "*ad*qm*", "*qq*", "*ads*",
		"*.*", "**", "*", "*ks.qm*.com",
	}
	for _, p := range reject {
		if got := normalizeWildcard(p); got != "" {
			t.Errorf("normalizeWildcard(%q)=%q, want rejected", p, got)
		}
		// "||*.com.cn^" / "||*.co.uk^" are not wildcards at parse
		// time: the "*." strip turns them into the plain domains
		// com.cn / co.uk, which isValidDomain accepts (the real
		// whitelist deliberately allows gov.cn the same way). The
		// wildcard gate above still rejects them as patterns.
		if p != "*.com.cn" && p != "*.co.uk" {
			if _, _, ok := mirrorRuleLine("||" + p + "^"); ok {
				t.Errorf("mirrorRuleLine(||%s^) accepted, want rejected", p)
			}
		}
		ws := NewWildcardSet()
		ws.Add(p)
		if ws.Len() != 0 {
			t.Errorf("WildcardSet.Add(%q) stored a too-broad pattern", p)
		}
	}
	accept := []string{
		"*ads.example.com*", "ads*.example.com", "*snssdk*", "*umeng*",
		"*kwai*", "*ad*qumao*", "p*.douyinpic.com", "dun.163*",
		"*novel.byteimg.com", "*m*.360buyimg.com", "*weixin*",
		"*a-b.c-d.com",
	}
	for _, p := range accept {
		if got := normalizeWildcard(p); got != p {
			t.Errorf("normalizeWildcard(%q)=%q, want kept", p, got)
		}
		if d, isWild, ok := mirrorRuleLine("||" + p + "^"); !ok || !isWild || d != p {
			t.Errorf("mirrorRuleLine(||%s^)=(%q,wild=%v,ok=%v), want kept wildcard", p, d, isWild, ok)
		}
	}
}

// fix54r3 (P1-4): plain list lines pass isValidDomain on load, so a
// single-label line can no longer suffix-block a whole TLD.
func TestFix54r3PlainListValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	writeList(t, dir, "blocklist.txt",
		"com\nlocalhost\n_bad.example.com\nbad_domain.com\n"+
			"good.example.net\n*.wild.example.org\n0.0.0.0 hosts.example.com\n")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	if bc, _, _, _, _ := lm.Counts(); bc != 3 {
		t.Errorf("block count=%d, want 3 (only the valid domains)", bc)
	}
	checks := map[string]bool{
		"other.com":          false, // "com" line must not blanket-block
		"good.example.net":   true,
		"x.good.example.net": true,
		"wild.example.org":   true, // "*.wild.example.org" -> plain
		"a.wild.example.org": true,
		"hosts.example.com":  true,
		"bad_domain.com":     false,
		"_bad.example.com":   false,
		"localhost":          false,
	}
	for name, want := range checks {
		if got := lm.Blocked(name); got != want {
			t.Errorf("Blocked(%q)=%v want %v", name, got, want)
		}
	}
}

// fix54r3 (P2 perf): pre-split patterns keep the old match semantics.
func TestFix54r3WildcardSetMatchSemantics(t *testing.T) {
	ws := NewWildcardSet()
	ws.Add("*.example.com")
	ws.Add("*ad*qumao*")
	ws.Add("p*.douyinpic.com")
	cases := map[string]bool{
		"example.com":      true, // bare domain of "*.example.com"
		"sub.example.com":  true,
		"badexample.com":   false,
		"x-ad-qumao.com":   true,
		"qumao-ad.com":     false,
		"p1.douyinpic.com": true,
		"x.douyinpic.com":  false,
		"unrelated.org":    false,
	}
	for name, want := range cases {
		if got := ws.Match(name); got != want {
			t.Errorf("Match(%q)=%v want %v", name, got, want)
		}
	}
}

// fix54r3 (P1-7): a same-mtime rewrite with a different size is a
// change (mtime-only detection missed it).
func TestFix54r3ReloadSizeOnlyChange(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	writeList(t, dir, "blocklist.txt", "a.com\n")
	p := filepath.Join(dir, "blocklist.txt")
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	lm := NewListManager(dir)
	if !lm.ReloadIfChanged() {
		t.Fatal("initial load not reported")
	}
	writeList(t, dir, "blocklist.txt", "a.com\nb.com\n")
	if err := os.Chtimes(p, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if !lm.ReloadIfChanged() {
		t.Fatal("size-only change (same mtime) not detected")
	}
	if !lm.Blocked("b.com") {
		t.Error("b.com should be blocked after size-only reload")
	}
	if lm.ReloadIfChanged() {
		t.Error("unchanged file reported as changed")
	}
}

// fix54r3 (P1-7): a disappeared list file keeps its previous set;
// when it returns with new content it reloads normally.
func TestFix54r3ReloadMissingKeepsOld(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	writeList(t, dir, "blocklist.txt", "keep.example.com\n")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	if err := os.Remove(filepath.Join(dir, "blocklist.txt")); err != nil {
		t.Fatal(err)
	}
	if lm.ReloadIfChanged() {
		t.Error("disappearance must not report a change")
	}
	if !lm.Blocked("keep.example.com") {
		t.Error("previous block set must survive file disappearance")
	}
	// still missing on the next tick: still kept, still no change
	if lm.ReloadIfChanged() || !lm.Blocked("keep.example.com") {
		t.Error("previous block set must keep surviving while file is missing")
	}
	writeList(t, dir, "blocklist.txt", "new.example.com\n")
	bumpMtime(t, dir, "blocklist.txt")
	if !lm.ReloadIfChanged() {
		t.Fatal("returned file not reloaded")
	}
	if lm.Blocked("keep.example.com") || !lm.Blocked("new.example.com") {
		t.Error("returned file's content should replace the kept set")
	}
}

// fix54r3 (P2): parse-rules temp outputs are O_EXCL random names; a
// pre-planted "<out>.tmp" symlink is not followed or truncated.
func TestFix54r3ParseRulesTmpSymlink(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	plainOut := filepath.Join(dir, "plain.txt")
	wildOut := filepath.Join(dir, "wild.txt")
	victim := filepath.Join(dir, "victim.txt")
	// fix54r46: *snssdk* 现被护栏丢弃，夹具用 *adsdk*。
	if err := os.WriteFile(in, []byte("||ads.example.com^\n||*adsdk*^\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, []byte("precious\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{plainOut, wildOut} {
		if err := os.Symlink(victim, out+".tmp"); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}
	plainN, wildN, err := parseRulesFileGo(in, plainOut, wildOut)
	if err != nil {
		t.Fatal(err)
	}
	if plainN != 1 || wildN != 1 {
		t.Errorf("counts plain=%d wild=%d, want 1/1", plainN, wildN)
	}
	if b, _ := os.ReadFile(victim); string(b) != "precious\n" {
		t.Errorf("victim file was truncated via tmp symlink: %q", b)
	}
	if b, _ := os.ReadFile(plainOut); string(b) != "ads.example.com\n" {
		t.Errorf("plain out=%q", b)
	}
	if b, _ := os.ReadFile(wildOut); string(b) != "*adsdk*\n" {
		t.Errorf("wild out=%q", b)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("leftover temp file %s", e.Name())
		}
	}
}
