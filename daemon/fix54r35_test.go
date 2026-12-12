package main

import (
	"fmt"
	"strings"
	"testing"
)

// fix54r35: 分层均时持久化 + Blocked 归一一次语义不变。
func TestR35LayerUsPersistence(t *testing.T) {
	dir := t.TempDir()
	b := newBlockLog(dir)
	b.recordJudgedLayerTimed("dns", true, 120)
	b.recordJudgedLayerTimed("quic", false, 3000)
	b.flush(1, 1)
	b2 := newBlockLog(dir)
	if b2.layerUs["dns"] != 120 || b2.layerUs["quic"] != 3000 {
		t.Fatalf("layerUs=%v", b2.layerUs)
	}
	if b2.layerJudged["dns"] != 1 || b2.layerBlocked["dns"] != 1 {
		t.Fatalf("dns judged/blocked=%d/%d", b2.layerJudged["dns"], b2.layerBlocked["dns"])
	}
}

func BenchmarkR35Blocked(b *testing.B) {
	lm := NewListManager(b.TempDir())
	for i := 0; i < 148000; i++ {
		lm.block.Add(fmt.Sprintf("ads%d.example%d.com", i, i%5000))
	}
	lm.safetyWhite.Add("kuaishou.com")
	names := []string{"ads123.example7.com", "www.normal-site.com", "p66-plat.wsukwai.com", "x.ads999.example1.com"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = lm.Blocked(names[i%len(names)])
	}
}

var _ = strings.Contains

func BenchmarkR35DNSParse(b *testing.B) {
	msg := buildDNSQuery("ads.example.com")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = parseDNSQueryNames(msg)
	}
}

func BenchmarkR35SNIParse(b *testing.B) {
	hello := buildClientHello("tracker.example.net")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = parseTLSServerName(hello)
	}
}

func BenchmarkR35QUICParse(b *testing.B) {
	pkt := buildInitial(&testing.T{}, []byte{1, 2, 3, 4, 5, 6, 7, 8}, buildQUICClientHello("ads.example.com"))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ParseInitialSNI(pkt)
	}
}
