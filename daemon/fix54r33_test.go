package main

import "testing"

// fix54r33 分层拦截率持久化
func TestR33LayerStats(t *testing.T) {
	dir := t.TempDir()
	b := newBlockLog(dir)
	b.recordJudgedLayer("dns", true)
	b.recordJudgedLayer("dns", false)
	b.recordJudgedLayer("sni", true)
	b.recordJudgedLayer("quic", false)
	b.flush(100, 10)
	b2 := newBlockLog(dir)
	if b2.judged != 4 || b2.layerJudged["dns"] != 2 || b2.layerBlocked["dns"] != 1 ||
		b2.layerJudged["sni"] != 1 || b2.layerBlocked["sni"] != 1 ||
		b2.layerJudged["quic"] != 1 || b2.layerBlocked["quic"] != 0 {
		t.Fatalf("layers judged=%d dns=%d/%d sni=%d/%d quic=%d/%d", b2.judged,
			b2.layerBlocked["dns"], b2.layerJudged["dns"], b2.layerBlocked["sni"], b2.layerJudged["sni"],
			b2.layerBlocked["quic"], b2.layerJudged["quic"])
	}
}

// fix54r33 CRYPTO 分片重组
func TestR33AssembleCrypto(t *testing.T) {
	got := assembleCrypto(map[uint64][]byte{5: []byte("world"), 0: []byte("hello")}, 10)
	if string(got) != "helloworld" {
		t.Fatalf("assemble=%q", got)
	}
	got = assembleCrypto(map[uint64][]byte{5: []byte("world")}, 10)
	if len(got) != 0 {
		t.Fatalf("gap assemble=%q want empty prefix", got)
	}
}

// fix54r33 通配后缀索引与全扫等价（含快手 safety 形态）
func TestR33WildcardIndex(t *testing.T) {
	w := NewWildcardSet()
	for _, p := range []string{"*.ads.example.com", "*snssdk*", "p*-plat.wsukwai.com", "*.kwaicdn.com", "*track*.example.net"} {
		w.Add(p)
	}
	cases := map[string]bool{
		"x.ads.example.com": true, "ads.example.com": true,
		"api.snssdk.com": true, "p66-plat.wsukwai.com": true,
		"v23-3.kwaicdn.com": true, "a.tracker.example.net": true,
		"www.example.com": false, "kuaishou.com": false,
	}
	for name, want := range cases {
		if got := w.Match(name); got != want {
			t.Errorf("Match(%q)=%v want %v", name, got, want)
		}
	}
}
