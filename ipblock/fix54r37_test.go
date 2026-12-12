package main

// fix54r37 audit fixes regression tests.

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestR37WildcardIndexEquivalence(t *testing.T) {
	patterns := []string{"*-plat.wsukwai.com", "*.safe.example.com", "*snssdk*", "ads*.example.net", "*tracker*"}
	ds := domainSets{Allow: map[string]bool{}, AllowWild: patterns}
	names := []string{"p4-plat.wsukwai.com", "plat.wsukwai.com", "safe.example.com",
		"a.safe.example.com", "x.snssdk.com", "ads1.example.net", "www.example.net",
		"a.tracker.b.com", "normal.com"}
	for _, n := range names {
		want := false
		for _, p := range patterns {
			if matchAllowWildcard(p, n) {
				want = true
			}
		}
		if got := ds.allowCovered(n); got != want {
			t.Errorf("allowCovered(%q)=%v, want %v", n, got, want)
		}
	}
}

func BenchmarkR37LoadDomainsWildcard(b *testing.B) {
	dir := b.TempDir()
	var block, allow strings.Builder
	for i := 0; i < 125000; i++ {
		fmt.Fprintf(&block, "ads%d.example%d.com\n", i, i%5000)
	}
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&allow, "*.safe%d.example.com\n", i)
	}
	allow.WriteString("*-plat.wsukwai.com\n*snssdk*\n")
	os.WriteFile(filepath.Join(dir, "blocklist.txt"), []byte(block.String()), 0644)
	os.WriteFile(filepath.Join(dir, "allow_wildcard.txt"), []byte(allow.String()), 0644)
	for _, f := range []string{"user_blocklist.txt", "whitelist.txt", "user_whitelist.txt", "safety_whitelist.txt"} {
		os.WriteFile(filepath.Join(dir, f), nil, 0644)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ds := loadDomains(dir)
		if len(ds.Block) == 0 {
			b.Fatal("empty block set")
		}
	}
}

func TestR37StaleRetainedOnFailAndSkipped(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	writeFile(t, dir, "blocklist.txt", "ads.example.com\nfail.example.com\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt", "")
	// Both domains have stale (expired 1h ago) IPs.
	writeFile(t, dir, "ipcache.tsv", fmt.Sprintf(
		"b\t1.2.3.4\t%d\tads.example.com\nb\t5.6.7.8\t%d\tfail.example.com\n",
		now-3600, now-3600))
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		if domain == "ads.example.com" {
			return 0, []fakeAnswer{{IP: "9.9.9.9", TTL: 3600}}, 0
		}
		return 2, nil, 0 // SERVFAIL: network-ish failure, keep stale
	})
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\n")
	code, out, _ := runCLI("-data", dir, "-refresh")
	if code != 0 {
		t.Fatalf("refresh code=%d out=%q", code, out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	// ads: new 9.9.9.9 (stale 1.2.3.4 replaced); fail: stale 5.6.7.8 kept.
	if !strings.Contains(string(raw), "9.9.9.9") || strings.Contains(string(raw), "1.2.3.4") {
		t.Errorf("success must replace stale:\n%s", raw)
	}
	if !strings.Contains(string(raw), "5.6.7.8") {
		t.Errorf("failed domain must keep stale IP:\n%s", raw)
	}
	st, _ := os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if !strings.Contains(string(st), "stale_kept=1") {
		t.Errorf("state must report stale_kept=1:\n%s", st)
	}
}

func TestR37GuardProgressiveCacheWritten(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Unix()
	// Old list with 200 IPs; refresh will fail everything and the
	// new list would shrink below the guard line.
	var oldList strings.Builder
	oldList.WriteString(listHeader + "\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&oldList, "4\t203.0.113.%d\n", i%250+1)
	}
	writeFile(t, dir, "ipblock.list", oldList.String())
	writeFile(t, dir, "blocklist.txt", "ads.example.com\n")
	writeFile(t, dir, "user_blocklist.txt", "")
	writeFile(t, dir, "whitelist.txt", "")
	writeFile(t, dir, "user_whitelist.txt", "")
	writeFile(t, dir, "safety_whitelist.txt", "")
	writeFile(t, dir, "ipcache.tsv", fmt.Sprintf("b\t1.2.3.4\t%d\tads.example.com\n", now-3600))
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		return 0, []fakeAnswer{{IP: "9.9.9.9", TTL: 3600}}, 0
	})
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM="+up+"\nIPBLOCK_UPSTREAM2=\n")
	code, out, _ := runCLI("-data", dir, "-refresh")
	if code != 0 || !strings.Contains(out, "kept_old_shrink") {
		t.Fatalf("guard: code=%d out=%q", code, out)
	}
	// Old list untouched...
	raw, _ := os.ReadFile(filepath.Join(dir, "ipblock.list"))
	if string(raw) != oldList.String() {
		t.Error("guard must keep old list")
	}
	// ...but cache progress (new success) is written for next round.
	cacheRaw, _ := os.ReadFile(filepath.Join(dir, "ipcache.tsv"))
	if !strings.Contains(string(cacheRaw), "9.9.9.9") {
		t.Errorf("progressive guard must write cache progress:\n%s", cacheRaw)
	}
}

func TestR37QuestionMismatchRejected(t *testing.T) {
	q := buildQuery(0x1111, "ads.example.com", qtypeA)
	resp := buildResponse(q, 0, []fakeAnswer{{IP: "1.2.3.4", TTL: 60}})
	if _, err := parseAnswers(resp, 0x1111, "other.example.com", qtypeA); err == nil {
		t.Error("question domain mismatch must be rejected")
	}
	if _, err := parseAnswers(resp, 0x1111, "ads.example.com", qtypeAAAA); err == nil {
		t.Error("question qtype mismatch must be rejected")
	}
	if _, err := parseAnswers(resp, 0x1111, "ads.example.com", qtypeA); err != nil {
		t.Errorf("matching question rejected: %v", err)
	}
}

func TestR37TruncatedFallsBackToTCP(t *testing.T) {
	// 沙箱禁止 unconnected UDP sendto（见 dns.go exchangeFn 注释），
	// 无法起真 UDP 假服务器；TC 分支本身只是一行转调，这里直测
	// exchangeTCP 对真 TCP 服务器的帧收发 + question 校验。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("tcp listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				q := make([]byte, n)
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := buildResponse(q, 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 60}})
				frame := append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...)
				c.Write(frame)
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	up := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	resp, err := exchangeTCP(up, "ads.example.com", qtypeA, time.Now().Add(3*time.Second))
	if err != nil {
		t.Fatalf("exchangeTCP: %v", err)
	}
	if len(resp.Answers) != 1 || resp.Answers[0].IP.String() != "93.184.216.34" {
		t.Fatalf("answers=%v", resp.Answers)
	}
	// TC 标志解析：exchange 见 Truncated 即转 exchangeTCP。
	q := buildQuery(0x2222, "ads.example.com", qtypeA)
	tc := buildResponse(q, 0, nil)
	tc[2] |= 0x02
	r, err := parseAnswers(tc, 0x2222, "ads.example.com", qtypeA)
	if err != nil || !r.Truncated {
		t.Fatalf("TC parse: %+v %v", r, err)
	}
}
