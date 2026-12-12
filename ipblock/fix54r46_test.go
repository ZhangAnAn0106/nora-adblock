package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fix54r46: stale 24h 硬过期 / CNAME 链尾共享 CDN 不入拦截表 /
// $important 不被云白覆盖删除 / 共享后缀裸条目不解析。

func TestR46StaleHardExpire24h(t *testing.T) {
	if staleGraceSeconds != 24*3600 {
		t.Fatalf("staleGraceSeconds=%d, want 86400", staleGraceSeconds)
	}
	dir := t.TempDir()
	now := time.Now().Unix()
	rows := fmt.Sprintf("b\t1.2.3.4\t%d\tfresh.example.com\n"+
		"b\t5.6.7.8\t%d\tstale23.example.com\n"+
		"b\t9.9.9.9\t%d\tstale25.example.com\n"+
		"b\t8.8.8.8\t%d\tstale7d.example.com\n",
		now+3600, now-23*3600, now-25*3600, now-7*24*3600)
	if err := os.WriteFile(filepath.Join(dir, "ipcache.tsv"), []byte(rows), 0644); err != nil {
		t.Fatal(err)
	}
	c := loadCache(dir, now)
	if c.Pruned != 2 || c.Stale != 1 || len(c.Entries) != 2 {
		t.Fatalf("pruned=%d stale=%d entries=%d, want 2/1/2", c.Pruned, c.Stale, len(c.Entries))
	}
}

func wireName(name string) []byte {
	var out []byte
	for _, lab := range strings.Split(name, ".") {
		out = append(out, byte(len(lab)))
		out = append(out, lab...)
	}
	return append(out, 0)
}

// buildCNAMEresponse: question ads.example.com A; answers:
// ads.example.com CNAME <target>, <target> A 1.2.3.4.
func buildCNAMEresponse(id uint16, qname, target string) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x8180)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	binary.BigEndian.PutUint16(msg[6:8], 2)
	msg = append(msg, wireName(qname)...)
	msg = append(msg, 0, 1, 0, 1)
	rr := func(owner string, rtype uint16, rdata []byte) {
		msg = append(msg, wireName(owner)...)
		var hdr [10]byte
		binary.BigEndian.PutUint16(hdr[0:2], rtype)
		binary.BigEndian.PutUint16(hdr[2:4], 1)
		binary.BigEndian.PutUint32(hdr[4:8], 300)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))
		msg = append(msg, hdr[:]...)
		msg = append(msg, rdata...)
	}
	rr(qname, 5, wireName(target))
	rr(target, 1, []byte{1, 2, 3, 4})
	return msg
}

func TestR46CNAMEChainTailSharedCDN(t *testing.T) {
	for _, tc := range []struct {
		target string
		shared bool
	}{
		{"d123.cloudfront.net", true},
		{"x.akamaiedge.net", true},
		{"y.fastly.net", true},
		{"z.azureedge.net", true},
		{"cdn.ads.example.com", false},
	} {
		resp, err := parseAnswers(buildCNAMEresponse(0x1234, "ads.example.com", tc.target),
			0x1234, "ads.example.com", qtypeA)
		if err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		if len(resp.Answers) != 1 || resp.Answers[0].SharedCDN != tc.shared {
			t.Errorf("target %s answers=%+v, want SharedCDN=%v", tc.target, resp.Answers, tc.shared)
		}
	}
	// 多跳链：ads -> mid.example.net -> d.cloudfront.net 仍共享。
	// （单跳构造器覆盖链尾逻辑，多跳由 cnames map 跟随。）
	// dedup: 同 IP 一次共享一次不共享 -> 不共享胜。
	out := dedupAnswers([]dnsAnswer{
		{IP: netip.MustParseAddr("1.2.3.4"), TTL: 300, SharedCDN: true},
		{IP: netip.MustParseAddr("1.2.3.4"), TTL: 60, SharedCDN: false},
	})
	if len(out) != 1 || out[0].SharedCDN || out[0].TTL != 60 {
		t.Errorf("dedup=%+v, want non-shared TTL60", out)
	}
}

func TestR46ImportantAndSharedBareInIPTable(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "blocklist.txt", "!imp.example.com\nplain.example.com\ncloudfront.net\ngithub.io\ncom.cn\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "example.com\n")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt", "")
	ds := loadDomains(dir)
	if !ds.Block["imp.example.com"] {
		t.Error("$important block must survive cloud-allow coverage in IP table")
	}
	if ds.Block["plain.example.com"] {
		t.Error("plain block covered by cloud allow must be deleted")
	}
	for _, d := range []string{"cloudfront.net", "github.io", "com.cn"} {
		if ds.Block[d] {
			t.Errorf("shared bare %s must not enter IP table", d)
		}
	}
	// buildList: important 缓存条目不被 allowCovered 排除。
	entries := []cacheEntry{
		{Kind: 'b', IP: netip.MustParseAddr("1.2.3.4"), Expire: 9999999999, Domain: "imp.example.com"},
		{Kind: 'b', IP: netip.MustParseAddr("5.6.7.8"), Expire: 9999999999, Domain: "cloudfront.net"},
	}
	bl := buildList(entries, ds)
	if len(bl.IPs4) != 1 || bl.IPs4[0].String() != "1.2.3.4" {
		t.Errorf("buildList=%v, want only important IP", bl.IPs4)
	}
}
