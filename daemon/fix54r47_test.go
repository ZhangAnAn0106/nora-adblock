package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	nfqueue "github.com/florianl/go-nfqueue"
)

// r47: coverage (HTTP fragmentation / HTTP-on-TLS-port / CONNECT +
// absolute-form / QUIC long-header undecided), stability (panic
// recovery, cloud-list shrink guard) and the semantics-preserving
// fast paths (wildcard gram index, binary flowKey, DNS parse).

func r47TCPPacket(payload []byte, dstPort uint16, seq uint32) []byte {
	pkt := make([]byte, 20+20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], []byte{192, 168, 5, 10})
	copy(pkt[16:20], []byte{203, 0, 113, 7})
	binary.BigEndian.PutUint16(pkt[20:22], 40000)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	pkt[32] = 0x50 // data offset 5
	copy(pkt[40:], payload)
	return pkt
}

func r47Daemon(t *testing.T) *daemon {
	t.Helper()
	dir := t.TempDir()
	d := daemonWithConfig(DefaultConfig())
	d.lists = NewListManager(dir)
	d.lists.block.Add("ads.example.com")
	d.blog = newBlockLog(dir)
	d.flows = newFlowTable()
	d.probes = newProbeBuffer()
	d.exempt = map[int]bool{0: true}
	return d
}

// HTTP headers split across TCP segments: segment one has no Host
// yet (must wait, not pin allow), segment two carries it.
func TestR47HTTPSplitHeadersJudged(t *testing.T) {
	d := r47Daemon(t)
	hook := d.handleSNI(nil)
	uid := uint32(10555)
	seg1 := []byte("GET /banner HTTP/1.1\r\nUser-Agent: some-sdk\r\n")
	p1 := r47TCPPacket(seg1, 80, 1000)
	hook(nfqueue.Attribute{Payload: &p1, UID: &uid})
	if d.blog.layerJudged["sni"] != 0 || len(d.flows.m) != 0 {
		t.Fatalf("incomplete headers judged/cached: judged=%d flows=%v",
			d.blog.layerJudged["sni"], d.flows.m)
	}
	p2 := r47TCPPacket([]byte("Host: ads.example.com\r\n\r\n"), 80, 1000+uint32(len(seg1)))
	hook(nfqueue.Attribute{Payload: &p2, UID: &uid})
	if d.blog.layerJudged["sni"] != 1 || d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("split Host: judged=%d blocked=%d, want 1/1",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
}

// Plain HTTP on 443: complete-but-not-TLS used to fail open with
// the Host in plain sight.
func TestR47HTTPOnTLSPortJudged(t *testing.T) {
	d := r47Daemon(t)
	hook := d.handleSNI(nil)
	uid := uint32(10555)
	p := r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"), 443, 1000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 1 || d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("http-on-443: judged=%d blocked=%d, want 1/1",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
}

func TestR47HTTPHostForms(t *testing.T) {
	cases := []struct {
		in   string
		want string
		st   httpHostState
	}{
		{"GET / HTTP/1.1\r\nHost: Ads.Example.COM:80\r\n\r\n", "ads.example.com", httpFound},
		{"CONNECT ads.example.com:443 HTTP/1.1\r\n\r\n", "ads.example.com", httpFound},
		{"GET http://ads.example.com/banner HTTP/1.1\r\n\r\n", "ads.example.com", httpFound},
		{"GET https://user@ads.example.com:8443/x HTTP/1.1\r\nAccept: */*\r\n\r\n", "ads.example.com", httpFound},
		{"GET / HTTP/1.1\r\nUser-Agent: x\r\n", "", httpNeedMore},
		{"GET / HTT", "", httpNeedMore},
		{"GE", "", httpNeedMore},
		{"\x16\x03\x01\x00\x80garbage", "", httpNone},
		{"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", "", httpNone},
		// r49: absolute-form authority is the first candidate;
		// the Host header rides along as an extra candidate and
		// either one blocked blocks (see fix54r49 tests).
		{"GET http://other.example.net/ HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "other.example.net", httpFound},
	}
	for _, c := range cases {
		got, st := parseHTTPHostState([]byte(c.in))
		if got != c.want || st != c.st {
			t.Errorf("parseHTTPHostState(%q) = (%q,%v), want (%q,%v)", c.in, got, st, c.want, c.st)
		}
	}
}

// An undecodable long-header Initial must not pin the flow allow:
// the valid Initial behind it (post-Retry / retransmit) is judged.
func TestR47QUICLongHeaderUndecidedNotPinned(t *testing.T) {
	d := r47Daemon(t)
	cfg := DefaultConfig()
	cfg.QUICMode = 2
	d.setConfig(cfg)
	hook := d.handleQUIC(nil)
	uid := uint32(10555)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	garbled := buildInitial(t, dcid, buildQUICClientHello("ads.example.com"))
	garbled[len(garbled)-40] ^= 0xff // break AEAD: decrypt-fail Initial
	p1 := taskAUDPPacket(garbled)
	hook(nfqueue.Attribute{Payload: &p1, UID: &uid})
	if d.blog.layerJudged["quic"] != 0 || len(d.flows.m) != 0 {
		t.Fatalf("undecodable Initial judged/cached: judged=%d flows=%v",
			d.blog.layerJudged["quic"], d.flows.m)
	}
	p2 := taskAUDPPacket(buildInitial(t, dcid, buildQUICClientHello("ads.example.com")))
	hook(nfqueue.Attribute{Payload: &p2, UID: &uid})
	if d.blog.layerJudged["quic"] != 1 || d.blog.layerBlocked["quic"] != 1 {
		t.Fatalf("valid Initial after garbled: judged=%d blocked=%d, want 1/1",
			d.blog.layerJudged["quic"], d.blog.layerBlocked["quic"])
	}
}

// The gram index must be a pure speedup: identical answers to a
// brute-force scan of every pattern.
func TestR47WildcardGramEquivalence(t *testing.T) {
	ws := NewWildcardSet()
	for i := 0; i < 100; i++ {
		ws.Add(fmt.Sprintf("*ads%d.example%d.com*", i, i))
		ws.Add(fmt.Sprintf("*tracker%dsdk*", i))
		ws.Add(fmt.Sprintf("p%d-*.cdn%d.net", i, i))
	}
	ws.Add("*.example.org")
	ws.Add("*snssdk*")
	ws.Add("dun.163*")
	names := []string{
		"ads3.example3.com", "x.ads3.example3.com", "ads3.example4.com",
		"api.tracker7sdk.com", "tracker7sdk", "p5-plat.cdn5.net",
		"p5-plat.cdn6.net", "example.org", "www.example.org",
		"api.snssdk.com", "dun.163.com", "dun.164.com",
		"www.normal-site.com", "a.b.c.d.example.net",
	}
	for _, name := range names {
		want := false
		for _, p := range ws.patterns {
			if p.match(name) {
				want = true
				break
			}
		}
		if got := ws.matchNorm(name); got != want {
			t.Errorf("matchNorm(%q)=%v, brute force=%v", name, got, want)
		}
	}
}

func TestR47CloudListCollapsed(t *testing.T) {
	cases := []struct {
		name      string
		old, newN int
		want      bool
	}{
		{"blocklist.txt", 148000, 0, true},
		{"blocklist.txt", 148000, 70000, true},
		{"blocklist.txt", 148000, 140000, false},
		{"blocklist.txt", 50, 0, false}, // fresh-install floor
		{"whitelist.txt", 786, 100, true},
		{"block_wildcard.txt", 147, 10, true},
		{"user_blocklist.txt", 5000, 0, false}, // user may clear
		{"safety_whitelist.txt", 500, 0, false},
	}
	for _, c := range cases {
		if got := cloudListCollapsed(c.name, c.old, c.newN); got != c.want {
			t.Errorf("cloudListCollapsed(%s,%d,%d)=%v want %v", c.name, c.old, c.newN, got, c.want)
		}
	}
}

// A torn cloud update (collapsed file) keeps the running list; the
// same file persisting past the accept window is taken as deliberate.
func TestR47ShrinkGuardKeepsOldList(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_LIST_DIR", dir)
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "ads%d.example.com\n", i)
	}
	writeList(t, dir, "blocklist.txt", sb.String())
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	if !lm.Blocked("ads7.example.com") {
		t.Fatal("initial list not loaded")
	}
	writeList(t, dir, "blocklist.txt", "only.example.com\n") // torn write
	if lm.ReloadIfChanged() {
		t.Fatal("collapsed reload reported a change")
	}
	if !lm.Blocked("ads7.example.com") {
		t.Fatal("collapsed cloud list replaced the running one")
	}
	old := cloudShrinkAcceptAfter
	cloudShrinkAcceptAfter = 0
	defer func() { cloudShrinkAcceptAfter = old }()
	if !lm.ReloadIfChanged() || lm.Blocked("ads7.example.com") || !lm.Blocked("only.example.com") {
		t.Fatal("persistent collapsed list not accepted after window")
	}
}

func TestR47GuardPacketRecovers(t *testing.T) {
	before := panicCount.Load()
	rc := guardPacket(nil, nfqueue.Attribute{}, "test", func(nfqueue.Attribute) int {
		panic("boom")
	})
	if rc != 0 || panicCount.Load() != before+1 {
		t.Fatalf("guardPacket rc=%d panics %d->%d", rc, before, panicCount.Load())
	}
	guardTick("test", func() { panic("tick boom") })
	if panicCount.Load() != before+2 {
		t.Fatalf("guardTick did not recover/count: %d", panicCount.Load())
	}
}

func TestR47PacketShardStablePerFlow(t *testing.T) {
	p := r47TCPPacket([]byte("GET / HTTP/1.1\r\n\r\n"), 443, 1)
	a := nfqueue.Attribute{Payload: &p}
	if packetShard(a, QueueSNI) != packetShard(a, QueueSNI) {
		t.Fatal("same flow must shard identically (per-flow order)")
	}
	// DNS/UDP: distinct qnames from one socket spread across shards.
	seen := map[uint32]bool{}
	for i := 0; i < 64; i++ {
		q := buildDNSQuery(fmt.Sprintf("host%d.example.com", i))
		pkt := taskAUDPPacket(q)
		binary.BigEndian.PutUint16(pkt[22:24], 53)
		seen[packetShard(nfqueue.Attribute{Payload: &pkt}, QueueDNS)%4] = true
	}
	if len(seen) < 2 {
		t.Fatalf("dns queries did not spread: %v", seen)
	}
}

func TestR47FlowKeyForms(t *testing.T) {
	v4 := pktInfo{family: 4, proto: 6, tcp: true, src: net.IP{10, 0, 0, 2}, dst: net.IP{1, 2, 3, 4}, srcPort: 5000, dstPort: 443}
	v4in6 := v4
	v4in6.src = net.ParseIP("10.0.0.2") // 16-byte form
	v4in6.dst = net.ParseIP("1.2.3.4")
	if flowKey(v4) != flowKey(v4in6) {
		t.Fatal("v4 4-byte and 16-byte forms must key identically")
	}
	other := v4
	other.srcPort++
	if flowKey(v4) == flowKey(other) {
		t.Fatal("different src port must key differently")
	}
	if !strings.HasSuffix(flowKey(v4), "/4/6") {
		t.Fatalf("flowKey suffix lost: %q", flowKey(v4))
	}
}

func TestR47DNSParseSemanticsKept(t *testing.T) {
	names, ok := parseDNSQueryNames(buildDNSQuery("Ads.Example.COM"))
	if !ok || len(names) != 1 || names[0] != "ads.example.com" {
		t.Fatalf("uppercase qname: %v %v", names, ok)
	}
	// A label carrying a dot byte still yields the joined name.
	msg := buildDNSQuery("example.com")
	// splice: replace first label with "ads.example" single label
	var crafted []byte
	crafted = append(crafted, msg[:12]...)
	crafted = append(crafted, 11)
	crafted = append(crafted, []byte("ads.example")...)
	crafted = append(crafted, 3)
	crafted = append(crafted, []byte("com")...)
	crafted = append(crafted, 0, 0, 1, 0, 1)
	names, ok = parseDNSQueryNames(crafted)
	if !ok || len(names) != 1 || names[0] != "ads.example.com" {
		t.Fatalf("dot-in-label qname: %v %v", names, ok)
	}
}

func TestR47FlowEvictOldest(t *testing.T) {
	f := newFlowTable()
	now := time.Now()
	for i := 0; i < 10; i++ {
		f.m[fmt.Sprintf("k%d", i)] = flowEntry{exp: now.Add(time.Duration(i) * time.Second)}
	}
	f.evictOldestLocked(3)
	if len(f.m) != 7 {
		t.Fatalf("evict left %d, want 7", len(f.m))
	}
	for _, gone := range []string{"k0", "k1", "k2"} {
		if _, ok := f.m[gone]; ok {
			t.Fatalf("%s (soonest expiry) survived eviction", gone)
		}
	}
}

func TestR47BlockLogDayBounds(t *testing.T) {
	bl := newBlockLog(t.TempDir())
	if bl.dayEnd <= time.Now().Unix() || bl.dayStart > time.Now().Unix() {
		t.Fatalf("day bounds [%d,%d) do not contain now", bl.dayStart, bl.dayEnd)
	}
	bl.recordJudgedLayerTimed("dns", true, 10)
	bl.recordJudgedLayerTimed("dns", false, 10)
	bl.waitFlushAsync()
	if bl.judged != 2 || bl.layerBlocked["dns"] != 1 {
		t.Fatalf("judged=%d blocked=%d, want 2/1", bl.judged, bl.layerBlocked["dns"])
	}
}

// r47 worker pools judge different flows concurrently; handlers
// must be race-free even without the shard ordering guarantee.
func TestR47HandlersConcurrent(t *testing.T) {
	d := r47Daemon(t)
	cfg := DefaultConfig()
	cfg.QUICMode = 2
	d.setConfig(cfg)
	sniHook := d.handleSNI(nil)
	quicHook := d.handleQUIC(nil)
	dnsHook := d.handleDNS(nil)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	initial := buildInitial(t, dcid, buildQUICClientHello("ads.example.com"))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			uid := uint32(10555)
			for i := 0; i < 50; i++ {
				port := uint16(20000 + g*100 + i)
				p := r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"), 80, 1000)
				binary.BigEndian.PutUint16(p[20:22], port)
				sniHook(nfqueue.Attribute{Payload: &p, UID: &uid})
				q := taskAUDPPacket(initial)
				binary.BigEndian.PutUint16(q[20:22], port)
				quicHook(nfqueue.Attribute{Payload: &q, UID: &uid})
				dq := taskAUDPPacket(buildDNSQuery("ads.example.com"))
				binary.BigEndian.PutUint16(dq[20:22], port)
				binary.BigEndian.PutUint16(dq[22:24], 53)
				dnsHook(nfqueue.Attribute{Payload: &dq, UID: &uid})
			}
		}(g)
	}
	wg.Wait()
	d.blog.waitFlushAsync()
	if d.blog.layerBlocked["sni"] == 0 || d.blog.layerBlocked["quic"] == 0 {
		t.Fatalf("concurrent judging lost blocks: %v", d.blog.layerBlocked)
	}
}
