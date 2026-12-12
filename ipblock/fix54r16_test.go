package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fix54r16: refresh 全失败时保留旧清单与旧缓存，不刷小。
func TestRefreshAllFailKeepsOldList(t *testing.T) {
	dir := t.TempDir()
	var block, list strings.Builder
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&block, "ads%d.example.com\n", i)
		fmt.Fprintf(&list, "4\t8.8.%d.%d\n", i/256, i%256+1)
	}
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n")
	writeFile(t, dir, "blocklist.txt", block.String())
	for _, f := range []string{"user_blocklist.txt", "whitelist.txt", "user_whitelist.txt", "safety_whitelist.txt"} {
		writeFile(t, dir, f, "")
	}
	oldList := listHeader + "\n" + list.String()
	writeFile(t, dir, "ipblock.list", oldList)
	oldCache := cacheHeader + "\n"
	writeFile(t, dir, "ipcache.tsv", oldCache)

	oldFn := exchangeFn
	exchangeFn = func(netip.AddrPort, string, uint16, time.Time) (dnsResponse, error) {
		return dnsResponse{}, errors.New("network unreachable")
	}
	defer func() { exchangeFn = oldFn }()

	code, out, _ := runCLI("-data", dir, "-refresh")
	if code != 0 || !strings.Contains(out, "note=kept_old_refresh_fail") || !strings.Contains(out, "ips4=150") {
		t.Fatalf("refresh 全失败 = %d %q, want kept_old_refresh_fail ips4=150", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	if string(raw) != oldList {
		t.Error("旧清单被覆盖刷小")
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "ipcache.tsv"))
	if string(raw) != oldCache {
		t.Error("旧缓存被覆盖")
	}
	st, _ := os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if !strings.Contains(string(st), "note=kept_old_refresh_fail") {
		t.Errorf("state 未说明保旧: %s", st)
	}
}

// fix54r16: restore 新清单<旧70% 同样保旧。
func TestRestoreShrinkKeepsOldList(t *testing.T) {
	dir := t.TempDir()
	var list strings.Builder
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&list, "4\t8.8.%d.%d\n", i/256, i%256+1)
	}
	writeFile(t, dir, "blocklist.txt", "ads.example.com\n")
	for _, f := range []string{"user_blocklist.txt", "whitelist.txt", "user_whitelist.txt", "safety_whitelist.txt"} {
		writeFile(t, dir, f, "")
	}
	oldList := listHeader + "\n" + list.String()
	writeFile(t, dir, "ipblock.list", oldList)
	writeFile(t, dir, "ipcache.tsv", cacheHeader+"\n")
	code, out, _ := runCLI("-data", dir, "-restore")
	if code != 0 || !strings.Contains(out, "note=kept_old_shrink") {
		t.Fatalf("restore 刷小 = %d %q, want kept_old_shrink", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	if string(raw) != oldList {
		t.Error("旧清单被覆盖刷小")
	}
}

// fix54r16: 脚本 egress 体检 export 的上游必须被建表器实际使用。
func TestEnvUpstreamOverridesConfig(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM=119.29.29.29\nIPBLOCK_UPSTREAM2=119.29.29.29\nIPBLOCK_BUDGET_S=60\n")
	t.Setenv("IPBLOCK_UPSTREAM", "223.5.5.5")
	t.Setenv("IPBLOCK_UPSTREAM2", "223.5.5.5")
	t.Setenv("IPBLOCK_BUDGET_S", "240")
	t.Setenv("IPBLOCK_CONCURRENCY", "32")
	cfg := loadConfig(dir)
	if cfg.Upstreams[0] != "223.5.5.5" || cfg.Upstreams[1] != "223.5.5.5" {
		t.Errorf("env 上游未生效: %v", cfg.Upstreams)
	}
	if cfg.BudgetS != 240 || cfg.Concurrency != 32 {
		t.Errorf("env 预算/并发未生效: budget=%d conc=%d", cfg.BudgetS, cfg.Concurrency)
	}
}
