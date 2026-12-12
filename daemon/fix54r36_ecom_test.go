package main

import (
	"os"
	"path/filepath"
	"testing"
)

// fix54r36: Douyin mall search hosts must be safety-exempt on the
// shared Blocked()/BlockedDoH() path even with the cloud
// *ecombdapi* substring wildcard present; ads hosts stay blocked.
func TestFix54r36EcomMallSafety(t *testing.T) {
	real, err := os.ReadFile(filepath.Join("..", "..", "nora-adblock-fix55", "data", "safety_whitelist.txt"))
	if err != nil {
		t.Skipf("real safety file not available: %v", err)
	}
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "scc.bytedance.com\npitaya.bytedance.com\nfrontier.snssdk.com\nstark-gate.zijieapi.com\nverify-hj.zijieapi.com\nads5-normal-lq.zijieapi.com\nad.douyin.com\n")
	writeList(t, dir, "block_wildcard.txt", "*ecombdapi*\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", string(real))
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	for _, name := range []string{
		"ecom5-normal-lq.ecombdapi.com", "ecom5-normal-xh.ecombdapi.com",
		"ecom3-normal-m-hj.ecombdapi.com", "ec3-core-lf.ecombdapi.com",
		"ecset5-core-m-hj.ecombdapi.com", "growth5-normal-m-hj.ecombdapi.com",
		"stark-gate.zijieapi.com", "verify-hj.zijieapi.com",
		"scc.bytedance.com", "pitaya.bytedance.com",
		"1f9-pitaya.bytetos.com", "frontier.snssdk.com",
	} {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want safety exempt", name)
		}
		if lm.BlockedDoH(name) {
			t.Errorf("BlockedDoH(%q)=true, want safety exempt", name)
		}
	}
	for _, name := range []string{"ads5-normal-lq.zijieapi.com", "ad.douyin.com", "mix.ecombdapi.com"} {
		if !lm.Blocked(name) {
			t.Errorf("Blocked(%q)=false, want still blocked", name)
		}
	}
}
