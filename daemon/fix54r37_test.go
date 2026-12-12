package main

// fix54r37 audit fixes regression tests.

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	nfqueue "github.com/florianl/go-nfqueue"
)

func TestR37ConnMarkOnlyWhenFilterOn(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SNIFilter, cfg.DOHFilter, cfg.DOTFilter, cfg.QUICMode = false, false, false, 0
	lines := joinCmds(setupCommands(cfg, []int{0}, false))
	if indexOf(lines, "-m connmark") >= 0 {
		t.Errorf("all filters off must emit no connmark rules: %v", lines)
	}
	// QUIC parse only: block rule yes, allow rule no.
	cfg.QUICMode = 2
	lines = joinCmds(setupCommands(cfg, []int{0}, false))
	if indexOf(lines, "connmark") < 0 || indexOf(lines, "-j DROP") < 0 {
		t.Errorf("QUIC mode2 needs connmark block: %v", lines)
	}
	for _, l := range lines {
		if strings.Contains(l, "connmark") && strings.Contains(l, "RETURN") {
			t.Errorf("QUIC-only must not emit connmark allow: %q", l)
		}
	}
	// Filter chain: connmark allow only with DoH CIDR rules.
	cfg.QUICMode = 1
	rej := joinCmds(rejectCommands(cfg, []int{0}, false, false))
	if indexOf(rej, "-m connmark") >= 0 {
		t.Errorf("mode1 without DoH must not emit connmark allow: %v", rej)
	}
	cfg.DOHFilter = true
	rej = joinCmds(rejectCommands(cfg, []int{0}, false, false))
	if indexOf(rej, "-m connmark") < 0 {
		t.Errorf("DoH on needs connmark allow before CIDR reject: %v", rej)
	}
}

func TestR37ClearDecisionCaches(t *testing.T) {
	d := daemonWithConfig(DefaultConfig())
	d.flows = newFlowTable()
	d.probes = newProbeBuffer()
	d.flows.put("k", true)
	d.probes.appendFlow("k", 1, []byte{0x16, 0x03}, true)
	d.quicProbeBuf().add("k", map[uint64][]byte{0: {1, 2, 3}})
	d.clearDecisionCaches()
	if _, found := d.flows.get("k"); found {
		t.Error("flow cache not cleared")
	}
	if len(d.probes.m) != 0 || len(d.quicProbeBuf().m) != 0 {
		t.Error("probe buffers not cleared")
	}
}

// buildInitialCrypto builds an Initial carrying one CRYPTO segment.
func buildInitialCrypto(t *testing.T, dcid []byte, offset uint64, data []byte) []byte {
	t.Helper()
	initial := hkdfExtract(quicV1Salt, dcid)
	clientSecret := hkdfExpandLabel(initial, "client in", 32)
	key := hkdfExpandLabel(clientSecret, "quic key", 16)
	iv := hkdfExpandLabel(clientSecret, "quic iv", 12)
	hp := hkdfExpandLabel(clientSecret, "quic hp", 16)
	var frames []byte
	frames = append(frames, 0x06)
	if offset < 64 {
		frames = append(frames, byte(offset))
	} else {
		frames = append(frames, byte(0x40|(offset>>8)), byte(offset))
	}
	frames = append(frames, byte(0x40|(len(data)>>8)), byte(len(data)))
	frames = append(frames, data...)
	for len(frames) < 1163 {
		frames = append(frames, 0x00)
	}
	var hdr []byte
	hdr = append(hdr, 0xc3, 0, 0, 0, 1, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0x00, 0x00)
	length := 4 + len(frames) + 16
	hdr = append(hdr, byte(0x40|(length>>8)), byte(length))
	pnOffset := len(hdr)
	hdr = append(hdr, 0, 0, 0, 0)
	nonce := make([]byte, 12)
	copy(nonce, iv)
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	sealed := aead.Seal(nil, nonce, frames, hdr)
	pkt := append(append([]byte{}, hdr...), sealed...)
	hb, _ := aes.NewCipher(hp)
	mask := make([]byte, 16)
	hb.Encrypt(mask, pkt[pnOffset+4:pnOffset+4+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt
}

func TestR37QUICCoalescedNonInitialFirst(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	initial := buildInitial(t, dcid, buildQUICClientHello("ads.example.com"))
	// Handshake packet (v1 type 2) coalesced BEFORE the Initial.
	var hs []byte
	hs = append(hs, 0xe0, 0, 0, 0, 1, byte(len(dcid)))
	hs = append(hs, dcid...)
	hs = append(hs, 0x00) // scid len
	payload := make([]byte, 40)
	hs = append(hs, byte(len(payload))) // length varint (<64)
	hs = append(hs, payload...)
	got, err := ParseInitialSNI(append(hs, initial...))
	if err != nil || got != "ads.example.com" {
		t.Fatalf("coalesced handshake+initial: %q %v", got, err)
	}
}

func TestR37QUICCrossPacketCrypto(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.QUICMode = 2
	d := daemonWithConfig(cfg)
	d.lists = NewListManager(dir)
	d.lists.block.Add("ads.example.com")
	d.blog = newBlockLog(dir)
	d.flows = newFlowTable()
	d.exempt = map[int]bool{0: true}
	hook := d.handleQUIC(nil)
	uid := uint32(10555)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	hello := buildQUICClientHello("ads.example.com")
	half := len(hello) / 2
	p1 := taskAUDPPacket(buildInitialCrypto(t, dcid, 0, hello[:half]))
	hook(nfqueue.Attribute{Payload: &p1, UID: &uid})
	if d.blog.layerJudged["quic"] != 0 {
		t.Fatalf("incomplete hello must not be judged yet, judged=%d", d.blog.layerJudged["quic"])
	}
	if len(d.flows.m) != 0 {
		t.Fatalf("incomplete hello must not cache allow, flows=%v", d.flows.m)
	}
	p2 := taskAUDPPacket(buildInitialCrypto(t, dcid, uint64(half), hello[half:]))
	hook(nfqueue.Attribute{Payload: &p2, UID: &uid})
	if d.blog.layerJudged["quic"] != 1 || d.blog.layerBlocked["quic"] != 1 {
		t.Fatalf("completed hello: judged=%d blocked=%d, want 1/1",
			d.blog.layerJudged["quic"], d.blog.layerBlocked["quic"])
	}
}

func TestR37QUICParseFailShortTTL(t *testing.T) {
	f := newFlowTable()
	f.putTTL("k", false, quicUndecidedTTL)
	e := f.m["k"]
	if time.Until(e.exp) > quicUndecidedTTL || time.Until(e.exp) < quicUndecidedTTL-time.Second {
		t.Fatalf("undecided TTL exp in %v, want ~%v", time.Until(e.exp), quicUndecidedTTL)
	}
}

func buildHelloExt(extType uint16, extData []byte) []byte {
	ext := []byte{byte(extType >> 8), byte(extType), byte(len(extData) >> 8), byte(len(extData))}
	ext = append(ext, extData...)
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

func TestR37SNITriState(t *testing.T) {
	// Complete ECH hello (ext 0xfe0d, no server_name): fix54r46
	// sniECH (was sniNone) — caller goes to IP fallback and must
	// not judge/learn any outer public name.
	ech := buildHelloExt(0xfe0d, []byte{0, 1, 2, 3})
	if _, st := parseTLSServerNameState(ech); st != sniECH {
		t.Fatalf("ECH hello state=%v, want sniECH", st)
	}
	full := buildClientHello("ads.example.com")
	if _, st := parseTLSServerNameState(full[:len(full)-5]); st != sniNeedMore {
		t.Fatalf("truncated state=%v, want needMore", st)
	}
	if name, st := parseTLSServerNameState(full); st != sniFound || name != "ads.example.com" {
		t.Fatalf("full state=%v name=%q", st, name)
	}
	if _, st := parseTLSServerNameState([]byte("GET / HTTP/1.1\r\n\r\n")); st != sniNone {
		t.Fatalf("non-TLS state=%v, want sniNone", st)
	}
}

func TestR37DNSMultiQuestionAndPipelined(t *testing.T) {
	// QDCOUNT=2, first question illegal chars, second blocked name.
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 2)
	q := func(name string) []byte {
		var out []byte
		for _, lab := range strings.Split(name, ".") {
			out = append(out, byte(len(lab)))
			out = append(out, lab...)
		}
		return append(out, 0, 0, 1, 0, 1)
	}
	msg = append(msg, q("bad!.example.com")...)
	msg = append(msg, q("ads.example.com")...)
	names, ok := parseDNSQueryNames(msg)
	if !ok || len(names) != 1 || names[0] != "ads.example.com" {
		t.Fatalf("multi-question names=%v ok=%v", names, ok)
	}
	// Pipelined TCP frames: both returned.
	f1 := buildDNSQuery("good.example.com")
	f2 := buildDNSQuery("ads.example.com")
	var stream []byte
	for _, f := range [][]byte{f1, f2} {
		stream = append(stream, byte(len(f)>>8), byte(len(f)))
		stream = append(stream, f...)
	}
	frames := splitTCPFrames(stream)
	if len(frames) != 2 {
		t.Fatalf("pipelined frames=%d, want 2", len(frames))
	}
	if n, _ := parseDNSQueryNames(frames[1]); len(n) != 1 || n[0] != "ads.example.com" {
		t.Fatalf("second frame names=%v", n)
	}
}

func TestR37TotalNotDeductedOnEvict(t *testing.T) {
	dir := t.TempDir()
	b := newBlockLog(dir)
	for i := 0; i < maxCountDomains+5; i++ {
		b.record(fmt.Sprintf("d%d.example.com", i), 0)
	}
	_, total, unique := b.snapshot()
	if total != maxCountDomains+5 || unique != maxCountDomains {
		t.Fatalf("total=%d unique=%d, want %d/%d", total, unique, maxCountDomains+5, maxCountDomains)
	}
	b.flush(1, 1)
	b2 := newBlockLog(dir)
	if _, total2, _ := b2.snapshot(); total2 != total {
		t.Fatalf("reloaded total=%d, want %d (total= authoritative)", total2, total)
	}
}

func TestR37CapsAndSuppression(t *testing.T) {
	f := newFlowTable()
	for i := 0; i < flowMaxEntries; i++ {
		f.m[fmt.Sprintf("k%d", i)] = flowEntry{exp: time.Now().Add(time.Hour)}
	}
	f.put("new", true)
	if len(f.m) > flowMaxEntries {
		t.Fatalf("flow table %d > cap %d", len(f.m), flowMaxEntries)
	}
	b := newBlockLog(t.TempDir())
	b.setObserve(true, 7, true)
	for i := 0; i < observeMaxKeys; i++ {
		b.observe[fmt.Sprintf("k%d", i)] = 1
	}
	b.record("new.example.com", 1)
	if len(b.observe) > observeMaxKeys {
		t.Fatalf("observe %d > cap", len(b.observe))
	}
	now := time.Now()
	if ok, _ := logShouldEmit("r37-test-line", now); !ok {
		t.Fatal("first log line suppressed")
	}
	if ok, _ := logShouldEmit("r37-test-line", now.Add(time.Second)); ok {
		t.Fatal("repeat within window not suppressed")
	}
	if ok, summary := logShouldEmit("r37-test-line", now.Add(logSuppressWindow+time.Second)); !ok || summary == "" {
		t.Fatalf("after window ok=%v summary=%q", ok, summary)
	}
	done := make(chan struct{})
	if waitMaintenance(done, 10*time.Millisecond) {
		t.Fatal("waitMaintenance should time out")
	}
	close(done)
	if !waitMaintenance(done, time.Second) {
		t.Fatal("waitMaintenance should return on done")
	}
}
