package main

import (
	"os"
	"path/filepath"
	"testing"
)

// fix54r51: HongGuo video CDN hosts must be safety-exempt even with
// cloud video wildcard/block entries present; *-reading-ad stays blocked.
func TestFix54r51HongguoVideoSafety(t *testing.T) {
	real, err := os.ReadFile(filepath.Join("..", "..", "nora-adblock-fix55", "data", "safety_whitelist.txt"))
	if err != nil {
		t.Skipf("real safety file not available: %v", err)
	}
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "v26-reading.qznovelvod.com\nv3-reading.qznovelvod.com\napi5-normal-lf.fqnovel.com\nlf3-reading.fqnovelpic.com\nv6-reading-ad.qznovelvod.com\nlog5-applog-lf.fqnovel.com\n")
	writeList(t, dir, "block_wildcard.txt", "*video.fqnovelvod.com\n*reading*fqnovel*.com\n*-reading-ad.qznovelvod.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", string(real))
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	for _, name := range []string{
		"v26-reading.qznovelvod.com", "v3-reading.qznovelvod.com",
		"v5-hl-ali-reading-video.fqnovelvod.com", "v5-reading-video-b.qznovelvod.com",
		"n98-v-readingvideo.qznovelvod.com", "api5-normal-lf.fqnovel.com",
		"api3-normal-lf.fqnovel.com", "lf3-reading.fqnovelpic.com",
		"lf3-reading.fqnovelstatic.com", "p1-reading.byteimg.com",
		"p3-novel.byteimg.com", "reading.snssdk.com", "api.snssdk.com",
	} {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want safety exempt", name)
		}
		if lm.BlockedDoH(name) {
			t.Errorf("BlockedDoH(%q)=true, want safety exempt", name)
		}
	}
	for _, name := range []string{"v6-reading-ad.qznovelvod.com", "v95-se-zjwztc-reading-ad.qznovelvod.com", "log5-applog-lf.fqnovel.com"} {
		if !lm.Blocked(name) {
			t.Errorf("Blocked(%q)=false, want still blocked", name)
		}
	}
}
