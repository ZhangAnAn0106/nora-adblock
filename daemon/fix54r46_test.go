package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fix54r46 拦截准确率审计：safety 补齐 / ECH 外层名不判定 /
// $important+$badfilter / 通配与共享后缀护栏 / 853 只判 DoH 表 /
// 尾点归一化 / BlockedDoH 认 tempAllow+云白、tempAllow 不盖 userBlock。

func r46Lists(t *testing.T, files map[string]string) *ListManager {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"blocklist.txt", "whitelist.txt", "user_blocklist.txt",
		"user_whitelist.txt", "safety_whitelist.txt", "doh_hosts.txt",
		"block_wildcard.txt", "allow_wildcard.txt"} {
		writeList(t, dir, name, files[name])
	}
	if v, ok := files["temp_allow.tsv"]; ok {
		writeList(t, dir, "temp_allow.tsv", v)
	}
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	return lm
}

func TestR46SafetyAdditions(t *testing.T) {
	// 打包 safety 必须含 r46 新增行（customize 合并靠它补老用户）。
	raw, err := os.ReadFile(filepath.Join("..", "..", "nora-adblock-fix55", "data", "safety_whitelist.txt"))
	if err != nil {
		t.Skipf("packaged safety not found: %v", err)
	}
	for _, want := range []string{"paydns.wechatpay.cn", "*.dns.nextdns.io",
		"dns.1006.ccwu.cc", "pool.ntp.org", "time.windows.com",
		"github.com", "api.github.com", "codeload.github.com",
		"objects.githubusercontent.com"} {
		found := false
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(line) == want {
				found = true
			}
		}
		if !found {
			t.Errorf("safety_whitelist.txt missing %q", want)
		}
	}
	// 判定层：云黑/doh 表都命中时 safety 仍放行（含 NextDNS 配置域形态）。
	lm := r46Lists(t, map[string]string{
		"safety_whitelist.txt": "paydns.wechatpay.cn\n*.dns.nextdns.io\ndns.1006.ccwu.cc\npool.ntp.org\ntime.windows.com\ngithub.com\nobjects.githubusercontent.com\n",
		"blocklist.txt":        "paydns.wechatpay.cn\ndns.nextdns.io\ndns.1006.ccwu.cc\npool.ntp.org\ntime.windows.com\ngithub.com\nobjects.githubusercontent.com\n",
		"doh_hosts.txt":        "dns.nextdns.io\ndns.1006.ccwu.cc\n",
	})
	for _, name := range []string{"paydns.wechatpay.cn", "da27b7.dns.nextdns.io",
		"dns.1006.ccwu.cc", "0.pool.ntp.org", "time.windows.com",
		"api.github.com", "objects.githubusercontent.com"} {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want safety exempt", name)
		}
		if lm.BlockedDoH(name) {
			t.Errorf("BlockedDoH(%q)=true, want safety exempt", name)
		}
	}
}

func buildHelloExts(exts ...[]byte) []byte {
	var ext []byte
	for _, e := range exts {
		ext = append(ext, e...)
	}
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func sniExt(name string) []byte {
	entry := append([]byte{0, byte(len(name) >> 8), byte(len(name))}, name...)
	sn := append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
	return append([]byte{0, 0, byte(len(sn) >> 8), byte(len(sn))}, sn...)
}

func echExt() []byte {
	data := []byte{0, 1, 2, 3, 4, 5}
	return append([]byte{0xfe, 0x0d, byte(len(data) >> 8), byte(len(data))}, data...)
}

func TestR46ECHOuterNameNotJudged(t *testing.T) {
	// ECH 在 SNI 后 / 前：外层公开名都不得作为判定名返回。
	for _, hello := range [][]byte{
		buildHelloExts(sniExt("ads.example.com"), echExt()),
		buildHelloExts(echExt(), sniExt("ads.example.com")),
		buildHelloExts(echExt()),
	} {
		name, st := parseTLSServerNameState(hello)
		// r48: outer name retained for block-only judging, state stays sniECH.
		if st != sniECH {
			t.Errorf("ECH hello = (%q,%v), want sniECH", name, st)
		}
		if _, ok := parseTLSServerName(hello); ok {
			t.Error("parseTLSServerName must not return ECH outer name")
		}
	}
	// 无 ECH 的正常 SNI 不受影响；尾点归一化。
	if name, st := parseTLSServerNameState(buildHelloExts(sniExt("ads.example.com."))); st != sniFound || name != "ads.example.com" {
		t.Errorf("tail-dot SNI = (%q,%v), want ads.example.com found", name, st)
	}
	// QUIC ClientHello 同口径。
	quicHello := buildHelloExts(sniExt("ads.example.com"), echExt())[5:] // 去 TLS record 头
	if _, err := sniFromClientHello(quicHello); !errors.Is(err, ErrECH) {
		t.Errorf("QUIC ECH err=%v, want ErrECH", err)
	}
	if name, err := sniFromClientHello(buildQUICClientHello("ads.example.com.")); err != nil || name != "ads.example.com" {
		t.Errorf("QUIC tail-dot = (%q,%v)", name, err)
	}
	// HTTP Host 尾点。
	if host, ok := parseHTTPHost([]byte("GET / HTTP/1.1\r\nHost: Ads.Example.COM.\r\n\r\n")); !ok || host != "ads.example.com" {
		t.Errorf("Host tail-dot = (%q,%v)", host, ok)
	}
}

func TestR46ImportantLadderAndTempAllow(t *testing.T) {
	exp := time.Now().Unix() + 3600
	lm := r46Lists(t, map[string]string{
		"blocklist.txt":      "!imp.example.com\n!both.example.com\nplain.example.com\nuserblocked.example.com\n",
		"whitelist.txt":      "example.com\n!both.example.com\n",
		"user_blocklist.txt": "userblocked.example.com\n",
		"doh_hosts.txt":      "doh.example.net\ncloudwhite.example.net\nuserblocked.example.net\n",
		"temp_allow.tsv": fmt.Sprintf("userblocked.example.com %d\nimp.example.com %d\ndoh.example.net %d\nuserblocked.example.net %d\n",
			exp, exp, exp, exp),
	})
	// 云白 example.com 压普通拦截，但压不住 $important 拦截——
	// imp 被 tempAllow 救（面板临时放行高于云端 important）。
	if lm.Blocked("imp.example.com") {
		t.Error("tempAllow must rescue $important block")
	}
	if lm.Blocked("plain.example.com") {
		t.Error("cloud allow must beat plain block")
	}
	// $important 放行压 $important 拦截。
	if lm.Blocked("both.example.com") {
		t.Error("allow $important must beat block $important")
	}
	// tempAllow 不盖 userBlock。
	if !lm.Blocked("userblocked.example.com") {
		t.Error("tempAllow must not cover userBlock")
	}
	// 无 tempAllow 时 important 拦截压云白（换一张表验证）。
	lm2 := r46Lists(t, map[string]string{
		"blocklist.txt": "!imp.example.com\n",
		"whitelist.txt": "example.com\n",
	})
	if !lm2.Blocked("imp.example.com") {
		t.Error("block $important must beat cloud allow")
	}
	// BlockedDoH：tempAllow / 云白认，userBlock 不被 tempAllow 盖。
	lm3 := r46Lists(t, map[string]string{
		"whitelist.txt":      "cloudwhite.example.net\n",
		"user_blocklist.txt": "userblocked.example.net\n",
		"doh_hosts.txt":      "doh.example.net\ncloudwhite.example.net\nuserblocked.example.net\nplain.example.net\n",
		"temp_allow.tsv":     fmt.Sprintf("doh.example.net %d\nuserblocked.example.net %d\n", exp, exp),
	})
	if lm3.BlockedDoH("doh.example.net") {
		t.Error("BlockedDoH must honour tempAllow")
	}
	if lm3.BlockedDoH("cloudwhite.example.net") {
		t.Error("BlockedDoH must honour cloud allow")
	}
	if !lm3.BlockedDoH("userblocked.example.net") {
		t.Error("tempAllow must not cover userBlock in BlockedDoH")
	}
	if !lm3.BlockedDoH("plain.example.net") {
		t.Error("plain DoH endpoint must stay blocked")
	}
	_ = lm
}

func TestR46WildcardAndSharedGuards(t *testing.T) {
	lm := r46Lists(t, map[string]string{
		"blocklist.txt":      "cloudfront.net\ngithub.io\ngoogleapis.com\namazonaws.com\ncom.cn\nads.cloudfront.net\nx.github.io\n",
		"whitelist.txt":      "cloudfront.net\n",
		"block_wildcard.txt": "*gifshow.com*\n*snssdk*\n*.qq.com\nads*.gifshow.com\n*tracker*\n",
	})
	for name, want := range map[string]bool{
		"www.cloudfront.net":  false, // 共享后缀裸条目丢弃（黑白都丢）
		"ads.cloudfront.net":  true,  // 具体租户主机照拦
		"someone.github.io":   false,
		"x.github.io":         true,
		"a.googleapis.com":    false,
		"a.example.com.cn":    false,
		"api.gifshow.com":     false, // 等效整域通配丢弃
		"frontier.snssdk.com": false,
		"weixin.qq.com":       false,
		"ads1.gifshow.com":    true, // 窄通配保留
		"x.tracker.net":       true,
	} {
		if got := lm.Blocked(name); got != want {
			t.Errorf("Blocked(%q)=%v, want %v", name, got, want)
		}
	}
	if !wildcardEquivalentProtected("*gifshow.com*") || wildcardEquivalentProtected("ads*.gifshow.com") {
		t.Error("wildcardEquivalentProtected misjudged")
	}
}

func TestR46ParseRulesImportantBadfilterGuards(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	plainOut, wildOut := filepath.Join(dir, "p.txt"), filepath.Join(dir, "w.txt")
	src := "||ads.example.com^\n" +
		"||imp.example.com^$important\n" +
		"@@||allow.example.com^$important\n" +
		"||bad.example.com^$badfilter\n" +
		"||bad2.example.com^$important,badfilter\n" +
		"||cloudfront.net^\n||com.cn^\n" +
		"||*gifshow.com*^\n||*ads.example.com*^$important\n"
	if err := os.WriteFile(in, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	plainN, wildN, err := parseRulesFileGo(in, plainOut, wildOut)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := os.ReadFile(plainOut)
	wild, _ := os.ReadFile(wildOut)
	if plainN != 3 || wildN != 1 {
		t.Errorf("counts plain=%d wild=%d, want 3/1", plainN, wildN)
	}
	for _, want := range []string{"ads.example.com\n", "!imp.example.com\n", "!allow.example.com\n"} {
		if !strings.Contains(string(plain), want) {
			t.Errorf("plain out missing %q: %q", want, plain)
		}
	}
	if strings.Contains(string(plain), "bad") || strings.Contains(string(plain), "cloudfront") {
		t.Errorf("badfilter/shared must be dropped: %q", plain)
	}
	if string(wild) != "!*ads.example.com*\n" {
		t.Errorf("wild out=%q, want important marker only", wild)
	}
}

func TestR46DotOnlyDoHTableNoIPFallback(t *testing.T) {
	d := newMatrixDaemon(t) // blocklist ads.example, doh dot.pub
	cfg := d.config()
	cfg.SNIFilter, cfg.DOHFilter, cfg.DOTFilter = true, true, true
	d.setConfig(cfg)
	if blocked, dohOnly := d.sniBlockedDetail("ads.example", dotPort); blocked || dohOnly {
		t.Errorf("853 ad-list name = (%v,%v), want not blocked (DoH table only)", blocked, dohOnly)
	}
	if blocked, dohOnly := d.sniBlockedDetail("dot.pub", dotPort); !blocked || !dohOnly {
		t.Errorf("853 doh name = (%v,%v), want doh block", blocked, dohOnly)
	}
	// IP 兜底与 learn 都不叠加 853。
	pi443 := pktInfo{dst: net.ParseIP("93.184.216.34"), dstPort: 443, tcp: true}
	d.learnIPVerdict(pi443, "ads.example", true)
	if _, hit := d.echFallbackBlocked(pi443); !hit {
		t.Error("443 ECH fallback should hit learned IP")
	}
	pi853 := pktInfo{dst: net.ParseIP("93.184.216.34"), dstPort: dotPort, tcp: true}
	if _, hit := d.echFallbackBlocked(pi853); hit {
		t.Error("853 must not use IP fallback")
	}
	d2 := newMatrixDaemon(t)
	cfg2 := d2.config()
	cfg2.SNIFilter = true
	d2.setConfig(cfg2)
	d2.learnIPVerdict(pi853, "ads.example", true)
	if _, hit := d2.echFallbackBlocked(pi443); hit {
		t.Error("853 judgement must not learn into IP cache")
	}
}
