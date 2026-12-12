package main

import "testing"

// fix54r10: mode2 部分快手视频刷不出来，blocked.log 无快手域名。
// 视频 CDN 主机（ali-ky.video.yximgs.com 等）在云端黑名单里，
// SNI/QUIC 判定误伤。safety 通配 *.pull/*.video/*.static/*.pcdn
// .yximgs.com 必须全层豁免（Blocked 是 DNS/SNI/QUIC 共用判定），
// 广告主机 ad.a.yximgs.com 继续拦。
func TestFix54r10KuaishouCDNSafetyExempt(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt",
		"ali-ky.video.yximgs.com\nali-origin.pull.yximgs.com\n"+
			"ali-ky.static.yximgs.com\ncrc.pcdn.yximgs.com\n"+
			"ad.a.yximgs.com\nali-ad.a.yximgs.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt",
		"*.pull.yximgs.com\n*.video.yximgs.com\n*.static.yximgs.com\n*.pcdn.yximgs.com\n")
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	for _, name := range []string{
		"ali-ky.video.yximgs.com", "ali-origin.pull.yximgs.com",
		"tx-1.pull.yximgs.com", "ali-ky.static.yximgs.com",
		"crc.pcdn.yximgs.com",
	} {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want safety CDN exempt", name)
		}
	}
	for _, name := range []string{"ad.a.yximgs.com", "ali-ad.a.yximgs.com"} {
		if !lm.Blocked(name) {
			t.Errorf("Blocked(%q)=false, want ad host still blocked", name)
		}
	}
	// SNI 判定同源：sniBlocked 对 safety CDN 不拦。
	d := &daemon{lists: lm, flows: newFlowTable()}
	cfg := DefaultConfig()
	cfg.SNIFilter = true
	d.cfg.Store(&cfg)
	if d.sniBlocked("ali-ky.video.yximgs.com", 443) {
		t.Error("sniBlocked(video CDN)=true, want exempt")
	}
	if !d.sniBlocked("ad.a.yximgs.com", 443) {
		t.Error("sniBlocked(ad host)=false, want blocked")
	}
}

// fix54r10: QUIC 解析不确定必须放行不丢——非 Initial/垃圾载荷
// ParseInitialSNI 报错，handleQUIC 走 accept 且不打 connmark。
func TestFix54r10QuicParseFailOpen(t *testing.T) {
	for _, payload := range [][]byte{
		{}, {0x00}, []byte("not a quic initial packet at all........"),
	} {
		if _, err := ParseInitialSNI(payload); err == nil {
			t.Errorf("ParseInitialSNI(%q) err=nil, want error (fail-open path)", payload)
		}
	}
	if mark, use := quicConnMark(true); use || mark != 0 {
		t.Errorf("quicConnMark(accept)=(%d,%v), want no mark", mark, use)
	}
}

// fix54r10: 名单重载清 flow 缓存，放行立即生效不等 120s TTL。
func TestFix54r10FlowClearOnReload(t *testing.T) {
	f := newFlowTable()
	f.put("k", true)
	if blocked, found := f.get("k"); !found || !blocked {
		t.Fatal("flow put/get broken")
	}
	f.clear()
	if _, found := f.get("k"); found {
		t.Error("flow cache not cleared")
	}
}
