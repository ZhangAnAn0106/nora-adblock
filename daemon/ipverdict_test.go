package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fix55-taskB: ECH 兜底判定链。
func taskBDaemon(t *testing.T) *daemon {
	t.Helper()
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "ads.example.com\ncdn-ads.example.net\ngifshow.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", "*.safe.example.com\n")
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	d := &daemon{lists: lm, flows: newFlowTable(), probes: newProbeBuffer()}
	cfg := DefaultConfig()
	cfg.SNIFilter = true
	d.cfg.Store(&cfg)
	return d
}

func TestTaskBECHFallbackFromIPCache(t *testing.T) {
	d := taskBDaemon(t)
	now := time.Now()
	text := fmt.Sprintf("# hdr\n"+
		"b\t93.184.216.34\t%d\tads.example.com\n"+ // 命中拦截
		"b\t93.184.216.35\t%d\tads.example.com\n"+ // 有 a 否决
		"a\t93.184.216.35\t%d\tgood.example.com\n"+
		"b\t93.184.216.36\t%d\tads.example.com\n"+ // 过期
		"b\t0.0.0.0\t%d\tads.example.com\n"+ // 负缓存标记
		"b\t192.168.1.9\t%d\tads.example.com\n"+ // 私网
		"b\t93.184.216.37\t%d\tvideo.safe.example.com\n"+ // safety 覆盖
		"b\t93.184.216.38\t%d\tgifshow.com\n"+ // 保护裸域
		"b\t93.184.216.39\t%d\tnotlisted.example.org\n", // 已不在黑名单
		now.Unix()+3600, now.Unix()+3600, now.Unix()+3600,
		now.Unix()-10, now.Unix()+3600, now.Unix()+3600,
		now.Unix()+3600, now.Unix()+3600, now.Unix()+3600)
	block, allow := parseIPCacheVerdicts(text, now)
	c := d.ipVerdicts()
	c.mu.Lock()
	c.block, c.allow = block, allow
	c.mu.Unlock()

	cases := []struct {
		ip   string
		want bool
	}{
		{"93.184.216.34", true},
		{"93.184.216.35", false}, // allow 否决优先
		{"93.184.216.36", false}, // 过期不判
		{"192.168.1.9", false},
		{"93.184.216.37", false}, // safety 复核优先
		{"93.184.216.38", false}, // 保护裸域
		{"93.184.216.39", false}, // 名单复核不拦
		{"93.184.216.99", false}, // 未知 fail-open
	}
	for _, tc := range cases {
		pi := pktInfo{dst: net.ParseIP(tc.ip), dstPort: 443, tcp: true}
		domain, hit := d.echFallbackBlocked(pi)
		if hit != tc.want {
			t.Errorf("echFallbackBlocked(%s)=(%q,%v), want hit=%v", tc.ip, domain, hit, tc.want)
		}
		if hit && domain != "ads.example.com" {
			t.Errorf("domain=%q, want ads.example.com", domain)
		}
	}
	// SNI_FILTER 关时兜底不生效。
	cfg := d.config()
	cfg.SNIFilter = false
	d.setConfig(cfg)
	pi := pktInfo{dst: net.ParseIP("93.184.216.34"), dstPort: 443, tcp: true}
	if _, hit := d.echFallbackBlocked(pi); hit {
		t.Error("SNI_FILTER=0 时 ECH 兜底不应拦截")
	}
}

func TestTaskBLearnIPVerdict(t *testing.T) {
	d := taskBDaemon(t)
	now := time.Now()
	// 解析成功判拦截 -> 学习 IP->域，ECH 后续可判。
	d.learnIPVerdict(pktInfo{dst: net.ParseIP("203.0.113.7"), dstPort: 443}, "ads.example.com", true)
	// safety 明确放行 -> allow 否决，盖过同 IP 的 block 学习。
	d.learnIPVerdict(pktInfo{dst: net.ParseIP("203.0.113.7"), dstPort: 443}, "video.safe.example.com", false)
	if _, hit := d.echFallbackBlocked(pktInfo{dst: net.ParseIP("203.0.113.7"), dstPort: 443}); hit {
		t.Error("safety 放行学习应否决同 IP 兜底")
	}
	// 普通未列域名放行不记否决（防共享 IP 占位毒化）。
	d.learnIPVerdict(pktInfo{dst: net.ParseIP("203.0.113.8"), dstPort: 443}, "ads.example.com", true)
	d.learnIPVerdict(pktInfo{dst: net.ParseIP("203.0.113.8"), dstPort: 443}, "ordinary.example.org", false)
	if _, hit := d.echFallbackBlocked(pktInfo{dst: net.ParseIP("203.0.113.8"), dstPort: 443}); !hit {
		t.Error("普通域名不应产生 allow 否决")
	}
	// 学习条目过期不判。
	c := d.ipVerdicts()
	if _, ok := c.lookup(net.ParseIP("203.0.113.8"), now.Add(ipVerdictLearnTTL+time.Second)); ok {
		t.Error("学习条目过期后不应命中")
	}
}

func TestTaskBIPVerdictReloadKeepOld(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	path := filepath.Join(dir, "ipcache.tsv")
	body := fmt.Sprintf("b\t93.184.216.34\t%d\tads.example.com\n", now.Unix()+3600)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	c := newIPVerdictCache()
	// 实时学习条目在文件重载后保留。
	c.learn(net.ParseIP("203.0.113.9"), "ads.example.com", true, false, now)
	if !c.reloadIfChanged(dir, now) {
		t.Fatal("首次 reload 应生效")
	}
	if _, ok := c.lookup(net.ParseIP("93.184.216.34"), now); !ok {
		t.Error("ipcache 条目未载入")
	}
	if _, ok := c.lookup(net.ParseIP("203.0.113.9"), now); !ok {
		t.Error("学习条目被重载抹掉")
	}
	if c.reloadIfChanged(dir, now) {
		t.Error("签名未变不应重读")
	}
	// 文件消失保旧，不清判定。
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if c.reloadIfChanged(dir, now) {
		t.Error("文件消失不应重载")
	}
	if _, ok := c.lookup(net.ParseIP("93.184.216.34"), now); !ok {
		t.Error("文件消失后旧判定应保留（失败保旧）")
	}
}

func TestTaskBExplicitAllow(t *testing.T) {
	d := taskBDaemon(t)
	if !d.lists.ExplicitAllow("video.safe.example.com") {
		t.Error("safety 通配应算明确放行")
	}
	if d.lists.ExplicitAllow("ordinary.example.org") {
		t.Error("未列域名不算明确放行")
	}
	if d.lists.ExplicitAllow("ads.example.com") {
		t.Error("拦截域不算明确放行")
	}
}
