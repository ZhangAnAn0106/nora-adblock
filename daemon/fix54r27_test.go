package main

// fix54r27: DNS capture default-on ordering (mark exempt, uid captured),
// judged counter persistence (拦截率分母), kuaishou safety regression.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/florianl/go-nfqueue"
)

func TestFix54r27JudgedPersistence(t *testing.T) {
	dir := t.TempDir()
	b := newBlockLog(dir)
	for i := 0; i < 9; i++ {
		b.recordJudged(false)
	}
	b.recordJudged(true)
	b.record("ads.example.com", 10001)
	b.flush(100, 10)
	if got := b.judgedToday(); got != 10 {
		t.Fatalf("judged=%d want 10", got)
	}
	data, err := os.ReadFile(filepath.Join(dir, statsFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "judged=10\n") || !strings.Contains(string(data), "total=1\n") {
		t.Fatalf("blocked_stats missing judged/total:\n%s", data)
	}
	// Restart same day: judged restored.
	b2 := newBlockLog(dir)
	if got := b2.judgedToday(); got != 10 {
		t.Fatalf("restored judged=%d want 10", got)
	}
	// Stale day file resets judged too.
	stale := "date=2000-01-01\ntotal=5\njudged=50\nunique=1\nrules=1\nwhitelist=1\nads.example.com 5 1\n"
	if err := os.WriteFile(filepath.Join(dir, statsFileName), []byte(stale), 0644); err != nil {
		t.Fatal(err)
	}
	b3 := newBlockLog(dir)
	if got := b3.judgedToday(); got != 0 {
		t.Fatalf("stale judged=%d want 0", got)
	}
}

func TestFix54r27MarkExemptUIDCaptured(t *testing.T) {
	d := daemonWithConfig(DefaultConfig())
	d.bpPresent.Store(true)
	mark := uint32(16777216)
	uid0 := uint32(0)
	marked := nfqueue.Attribute{Mark: &mark, UID: &uid0}
	if !d.isMarkExempt(marked) {
		t.Fatal("marked Box core packet must stay exempt under DNS capture")
	}
	rootUnmarked := nfqueue.Attribute{UID: &uid0}
	if d.isMarkExempt(rootUnmarked) {
		t.Fatal("unmarked root DNS must be captured (not mark-exempt)")
	}
}

func TestFix54r27KuaishouSafetyStillAllowed(t *testing.T) {
	dir := t.TempDir()
	// Minimal lists: cloud block has kuaishou subdomains, safety wild
	// covers plat/kwaicdn -- safety must win on Blocked and BlockedDoH.
	files := map[string]string{
		"blocklist.txt":        "p66-plat.wsukwai.com\nv23-3.kwaicdn.com\napi.kuaishouzt.com\nads.example.com\n",
		"whitelist.txt":        "",
		"user_blocklist.txt":   "",
		"user_whitelist.txt":   "",
		"safety_whitelist.txt": "*-plat.wsukwai.com\n*.kwaicdn.com\napi.kuaishouzt.com\n",
		"block_wildcard.txt":   "",
		"allow_wildcard.txt":   "",
		"doh_hosts.txt":        "p66-plat.wsukwai.com\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	for _, name := range []string{"p66-plat.wsukwai.com", "v23-3.kwaicdn.com", "api.kuaishouzt.com"} {
		if lm.Blocked(name) {
			t.Errorf("safety domain %s blocked", name)
		}
		if lm.BlockedDoH(name) {
			t.Errorf("safety domain %s DoH-blocked", name)
		}
	}
	if !lm.Blocked("ads.example.com") {
		t.Error("ad domain must still block")
	}
}
