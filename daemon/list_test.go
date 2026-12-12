package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDomainSetSuffixMatch(t *testing.T) {
	ds := NewDomainSet()
	ds.Add("example.com")
	ds.Add("ads.foo.net")
	ds.Add("*.wild.org")
	cases := map[string]bool{
		"example.com":       true,
		"a.example.com":     true,
		"a.b.example.com":   true,
		"notexample.com":    false,
		"example.com.evil.": false,
		"foo.net":           false,
		"x.ads.foo.net":     true,
		"anything.wild.org": true,
		"wild.org":          true,
		"EXAMPLE.com":       true,
	}
	for name, want := range cases {
		if got := ds.Match(name); got != want {
			t.Errorf("Match(%q)=%v want %v", name, got, want)
		}
	}
}

func writeList(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func bumpMtime(t *testing.T, dir, name string) {
	t.Helper()
	p := filepath.Join(dir, name)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	nt := st.ModTime().Add(2 * time.Second)
	if err := os.Chtimes(p, nt, nt); err != nil {
		t.Fatal(err)
	}
}

func TestListPriorityAndReload(t *testing.T) {
	dir := t.TempDir()
	// fix54r7: bare qq.com is now dropped by the protected-domain
	// guard, so this ladder test uses qqcdn.com as the blocked parent.
	writeList(t, dir, "blocklist.txt", "# anti-AD snapshot\nqqcdn.com\nads.example.com\n")
	writeList(t, dir, "whitelist.txt", "tmgp.qqcdn.com\nexample.com\n")
	writeList(t, dir, "user_blocklist.txt", "example.com\nuserblocked.net\nkeep.example.com\n")
	writeList(t, dir, "user_whitelist.txt", "ads.example.com\n")
	// safety whitelist beats the user blocklist (same host in both)
	writeList(t, dir, "safety_whitelist.txt", "keep.example.com\n")

	lm := NewListManager(dir)
	if !lm.ReloadIfChanged() {
		t.Fatal("initial load not reported as change")
	}
	checks := map[string]bool{
		// user whitelist beats built-in blocklist
		"ads.example.com":   false,
		"x.ads.example.com": false,
		// v1.3.0: user blocklist beats cloud whitelist (example.com
		// is in both) — the old assertion (false) flipped to true
		"www.example.com": true,
		"example.com":     true,
		// safety whitelist still beats the user blocklist
		"keep.example.com":     false,
		"sub.keep.example.com": false,
		// built-in whitelist protects game domains under a blocked parent
		"tmgp.qqcdn.com":       false,
		"login.tmgp.qqcdn.com": false,
		// user blocklist blocks on its own
		"userblocked.net":     true,
		"cdn.userblocked.net": true,
		// built-in blocklist blocks
		"other.qqcdn.com": true,
		// untouched
		"unrelated.org": false,
	}
	for name, want := range checks {
		if got := lm.Blocked(name); got != want {
			t.Errorf("Blocked(%q)=%v want %v", name, got, want)
		}
	}

	// hot reload of the user blocklist
	writeList(t, dir, "user_blocklist.txt", "example.com\nuserblocked.net\nnewad.net\n")
	bumpMtime(t, dir, "user_blocklist.txt")
	if !lm.ReloadIfChanged() {
		t.Fatal("reload after edit not detected")
	}
	if !lm.Blocked("newad.net") {
		t.Error("newad.net should be blocked after reload")
	}
	// no change -> no reload
	if lm.ReloadIfChanged() {
		t.Error("unchanged files reported as changed")
	}
}

func TestWriteCounts(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "a.com\nb.com\n")
	writeList(t, dir, "whitelist.txt", "c.com\n")
	writeList(t, dir, "user_blocklist.txt", "d.com\n")
	writeList(t, dir, "user_whitelist.txt", "e.com\n")
	writeList(t, dir, "safety_whitelist.txt", "f.com\ng.com\n")
	// fix54r3: "*ads*"/"*cdn*" are rejected as too broad (P1-4).
	writeList(t, dir, "block_wildcard.txt", "*adsdk*\n")
	writeList(t, dir, "allow_wildcard.txt", "*cdnimg*\n")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	lm.writeCounts(dir)
	b, err := os.ReadFile(filepath.Join(dir, "counts.env"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"block=2\n", "allow=1\n", "user_block=1\n", "user_white=1\n",
		"safety=2\n", "wild_block=1\n", "wild_allow=1\n", "updated=",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("counts.env missing %q in %q", want, s)
		}
	}
}
