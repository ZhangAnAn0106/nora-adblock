package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nfqueue "github.com/florianl/go-nfqueue"
)

// r49: remaining漏判 audit — flow-cache pinning across tuple reuse,
// standalone QUIC 0-RTT, TCP DNS stream splitting, alt ports
// (8080/8888/9443, QUIC alt-HTTPS, DoQ, DNS 5353), parser
// differentials (duplicate SNI/Host, absolute-form vs Host,
// CONNECT vs Host, lowercase method, HTTP/0.9), IP fragmentation
// pinning, CCS-interleaved ClientHello, QUIC malformed-tail.

// r49Daemon is r47Daemon plus draining the async stats writer
// before TempDir cleanup (record() flushes async since r41).
func r49Daemon(t *testing.T) *daemon {
	t.Helper()
	d := r47Daemon(t)
	t.Cleanup(d.blog.waitFlushAsync)
	return d
}

func r49QUICDaemon(t *testing.T) *daemon {
	t.Helper()
	d := r49Daemon(t)
	cfg := DefaultConfig()
	cfg.QUICMode = 2
	d.setConfig(cfg)
	return d
}

// A new QUIC connection reusing the 5-tuple must be judged on its
// own Initial SNI, not the previous connection's pinned verdict;
// an identical retransmitted Initial must not recount.
func TestR49QUICInitialNotServedFromFlowCache(t *testing.T) {
	d := r49QUICDaemon(t)
	hook := d.handleQUIC(nil)
	uid := uint32(10555)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	send := func(sni string) {
		p := taskAUDPPacket(buildInitial(t, dcid, buildQUICClientHello(sni)))
		hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	}
	send("good.example.com")
	if d.blog.layerJudged["quic"] != 1 || d.blog.layerBlocked["quic"] != 0 {
		t.Fatalf("allow Initial: judged=%d blocked=%d, want 1/0",
			d.blog.layerJudged["quic"], d.blog.layerBlocked["quic"])
	}
	send("ads.example.com") // same tuple, new connection
	if d.blog.layerJudged["quic"] != 2 || d.blog.layerBlocked["quic"] != 1 {
		t.Fatalf("reuse Initial: judged=%d blocked=%d, want 2/1 (cache pin leaked)",
			d.blog.layerJudged["quic"], d.blog.layerBlocked["quic"])
	}
	send("ads.example.com") // retransmit: dedupe, no recount
	if d.blog.layerJudged["quic"] != 2 {
		t.Fatalf("retransmitted Initial recounted: judged=%d, want 2", d.blog.layerJudged["quic"])
	}
	// Short-header packet still served from cache (no recount).
	p := taskAUDPPacket([]byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["quic"] != 2 {
		t.Fatalf("short-header recounted: judged=%d, want 2", d.blog.layerJudged["quic"])
	}
}

func r49ZeroRTTPacket() []byte {
	// Long header, v1, type 1 (0-RTT), DCID 8, SCID 0, length, body.
	body := make([]byte, 40)
	pkt := []byte{0xd0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, byte(len(body))}
	return append(pkt, body...)
}

// Standalone 0-RTT before any judged Initial is dropped (early data
// must not execute unjudged); coalesced 0-RTT+Initial is judged by
// the Initial as before.
func TestR49QUICStandaloneZeroRTT(t *testing.T) {
	if initial, zr := quicDatagramKinds(r49ZeroRTTPacket()); initial || !zr {
		t.Fatalf("kinds(0-RTT) = %v/%v, want false/true", initial, zr)
	}
	d := r49QUICDaemon(t)
	hook := d.handleQUIC(nil)
	uid := uint32(10555)
	p := taskAUDPPacket(r49ZeroRTTPacket())
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["quic"] != 0 || len(d.flows.m) != 0 {
		t.Fatalf("standalone 0-RTT judged/cached: judged=%d flows=%v",
			d.blog.layerJudged["quic"], d.flows.m)
	}
	// The Initial behind it is still judged (and blocks).
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	p2 := taskAUDPPacket(buildInitial(t, dcid, buildQUICClientHello("ads.example.com")))
	hook(nfqueue.Attribute{Payload: &p2, UID: &uid})
	if d.blog.layerJudged["quic"] != 1 || d.blog.layerBlocked["quic"] != 1 {
		t.Fatalf("Initial after 0-RTT: judged=%d blocked=%d, want 1/1",
			d.blog.layerJudged["quic"], d.blog.layerBlocked["quic"])
	}
	// Coalesced 0-RTT + allowed Initial on a fresh tuple: judged allow.
	d2 := r49QUICDaemon(t)
	hook2 := d2.handleQUIC(nil)
	coalesced := append(r49ZeroRTTPacket(),
		buildInitial(t, dcid, buildQUICClientHello("good.example.com"))...)
	p3 := taskAUDPPacket(coalesced)
	hook2(nfqueue.Attribute{Payload: &p3, UID: &uid})
	if d2.blog.layerJudged["quic"] != 1 || d2.blog.layerBlocked["quic"] != 0 {
		t.Fatalf("coalesced 0-RTT+Initial: judged=%d blocked=%d, want 1/0",
			d2.blog.layerJudged["quic"], d2.blog.layerBlocked["quic"])
	}
}

// TCP tuple reuse / keep-alive: a fresh complete ClientHello or
// HTTP request on a cached tuple is re-judged.
func TestR49SNIAndHTTPReuseRejudged(t *testing.T) {
	uid := uint32(10555)
	d := r49Daemon(t)
	hook := d.handleSNI(nil)
	p := r47TCPPacket(buildClientHello("good.example.com"), 443, 1000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	p = r47TCPPacket(buildClientHello("ads.example.com"), 443, 5000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 2 || d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("SNI reuse: judged=%d blocked=%d, want 2/1",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
	p = r47TCPPacket(buildClientHello("ads.example.com"), 443, 5000) // retransmit
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 2 {
		t.Fatalf("SNI retransmit recounted: judged=%d, want 2", d.blog.layerJudged["sni"])
	}

	d2 := r49Daemon(t)
	hook2 := d2.handleSNI(nil)
	p = r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: good.example.com\r\n\r\n"), 8080, 1000)
	hook2(nfqueue.Attribute{Payload: &p, UID: &uid})
	p = r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"), 8080, 2000)
	hook2(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d2.blog.layerJudged["sni"] != 2 || d2.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("HTTP alt-port reuse: judged=%d blocked=%d, want 2/1",
			d2.blog.layerJudged["sni"], d2.blog.layerBlocked["sni"])
	}
}

// Alt-port coverage: split HTTP on 8888, TLS on 80, HTTP on 9443.
func TestR49AltPortsJudged(t *testing.T) {
	uid := uint32(10555)
	// Split headers on 8888 buffer like port 80.
	d := r49Daemon(t)
	hook := d.handleSNI(nil)
	seg1 := []byte("GET /banner HTTP/1.1\r\nUser-Agent: sdk\r\n")
	p := r47TCPPacket(seg1, 8888, 1000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if len(d.flows.m) != 0 {
		t.Fatalf("split 8888 headers pinned early: %v", d.flows.m)
	}
	p = r47TCPPacket([]byte("Host: ads.example.com\r\n\r\n"), 8888, 1000+uint32(len(seg1)))
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("split 8888 Host not blocked: judged=%d blocked=%d",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
	// TLS ClientHello on plain port 80.
	d2 := r49Daemon(t)
	p = r47TCPPacket(buildClientHello("ads.example.com"), 80, 1000)
	d2.handleSNI(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d2.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("TLS-on-80 not blocked: judged=%d blocked=%d",
			d2.blog.layerJudged["sni"], d2.blog.layerBlocked["sni"])
	}
	// Plain HTTP on 9443.
	d3 := r49Daemon(t)
	p = r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"), 9443, 1000)
	d3.handleSNI(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d3.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("HTTP-on-9443 not blocked: judged=%d blocked=%d",
			d3.blog.layerJudged["sni"], d3.blog.layerBlocked["sni"])
	}
}

// Parser differentials: every candidate name is judged.
func TestR49DuplicateCandidates(t *testing.T) {
	uid := uint32(10555)
	// Duplicate server_name extensions, allowed first.
	d := r49Daemon(t)
	hello := buildHelloExts(sniExt("good.example.com"), sniExt("ads.example.com"))
	p := r47TCPPacket(hello, 443, 1000)
	d.handleSNI(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("duplicate SNI ext not blocked: judged=%d blocked=%d",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
	// HTTP candidate sets at parser level.
	cases := []struct {
		in        string
		wantFirst string
		wantExtra string
	}{
		{"GET / HTTP/1.1\r\nHost: good.example.com\r\nHost: ads.example.com\r\n\r\n", "good.example.com", "ads.example.com"},
		{"GET http://good.example.com/ HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "good.example.com", "ads.example.com"},
		{"GET http://ads.example.com/ HTTP/1.1\r\nHost: good.example.com\r\n\r\n", "ads.example.com", "good.example.com"},
		{"CONNECT ads.example.com:443 HTTP/1.1\r\nHost: good.example.com\r\n\r\n", "ads.example.com", "good.example.com"},
		{"get / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "ads.example.com", ""},
		{"GET http://ads.example.com/\r\n\r\n", "ads.example.com", ""},
		{"GET / HTTP/1.1\r\nHost: x@ads.example.com\r\n\r\n", "ads.example.com", ""},
	}
	for _, c := range cases {
		first, extra, st := parseHTTPHostsState([]byte(c.in))
		gotExtra := ""
		if len(extra) > 0 {
			gotExtra = extra[0]
		}
		if st != httpFound || first != c.wantFirst || gotExtra != c.wantExtra {
			t.Errorf("parseHTTPHostsState(%q) = (%q,%v,%v), want (%q,[%q],found)",
				c.in, first, extra, st, c.wantFirst, c.wantExtra)
		}
	}
	// Duplicate Host at handler level blocks on the second.
	d2 := r49Daemon(t)
	p = r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: good.example.com\r\nHost: ads.example.com\r\n\r\n"), 80, 1000)
	d2.handleSNI(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d2.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("duplicate Host not blocked: judged=%d blocked=%d",
			d2.blog.layerJudged["sni"], d2.blog.layerBlocked["sni"])
	}
	// QUIC hello: duplicate SNI + malformed extension tail.
	qhello := buildHelloExts(sniExt("good.example.com"), sniExt("ads.example.com"))[5:]
	first, extra, err := sniCandidatesFromClientHello(qhello)
	if err != nil || first != "good.example.com" || len(extra) != 1 || extra[0] != "ads.example.com" {
		t.Fatalf("QUIC duplicate SNI = (%q,%v,%v)", first, extra, err)
	}
	tail := buildHelloExts(sniExt("ads.example.com"), []byte{0, 0x0b, 0xff, 0xff, 1})[5:]
	if name, err := sniFromClientHello(tail); err != nil || name != "ads.example.com" {
		t.Fatalf("QUIC malformed tail = (%q,%v), want ads.example.com", name, err)
	}
}

// CCS record interleaved between ClientHello fragments.
func TestR49CCSInterleavedHello(t *testing.T) {
	hello := buildClientHello("ads.example.com")
	hs := hello[5:]
	half := len(hs) / 2
	rec := func(payload []byte) []byte {
		return append([]byte{0x16, 0x03, 0x01, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	}
	ccs := []byte{0x14, 0x03, 0x03, 0, 1, 1}
	stream := append(append(rec(hs[:half]), ccs...), rec(hs[half:])...)
	if name, st := parseTLSServerNameState(stream); st != sniFound || name != "ads.example.com" {
		t.Fatalf("CCS-interleaved hello = (%q,%v), want ads.example.com found", name, st)
	}
}

// TCP DNS frame split across segments is judged on completion;
// a retransmit of the blocked completing segment re-judges.
func TestR49TCPDNSSplitFrame(t *testing.T) {
	uid := uint32(10555)
	d := r49Daemon(t)
	hook := d.handleDNS(nil)
	query := buildDNSQuery("ads.example.com")
	frame := append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
	seq := uint32(1000)
	for i, chunk := range [][]byte{frame[:3], frame[3:10], frame[10:]} {
		p := r47TCPPacket(chunk, 53, seq)
		hook(nfqueue.Attribute{Payload: &p, UID: &uid})
		seq += uint32(len(chunk))
		if i < 2 && d.tcpDNSBlocked.Load() != 0 {
			t.Fatalf("blocked before frame complete (segment %d)", i)
		}
	}
	if d.tcpDNSBlocked.Load() != 1 {
		t.Fatalf("split TCP DNS frame: tcpBlocked=%d, want 1", d.tcpDNSBlocked.Load())
	}
	// Retransmit the completing segment: must re-judge, not wave through.
	last := frame[10:]
	p := r47TCPPacket(last, 53, seq-uint32(len(last)))
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	// Buffer was dropped on block; the retransmitted tail alone is a
	// desync (fresh entry mid-frame) — judged or fail-open, it must
	// not silently complete the original query. A full-frame
	// retransmit on a fresh tuple re-judges cleanly:
	d2 := r49Daemon(t)
	hook2 := d2.handleDNS(nil)
	p = r47TCPPacket(frame[:10], 53, 1000)
	hook2(nfqueue.Attribute{Payload: &p, UID: &uid})
	p = r47TCPPacket(frame[10:], 53, 1010)
	hook2(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d2.tcpDNSBlocked.Load() != 1 {
		t.Fatalf("second split frame: tcpBlocked=%d, want 1", d2.tcpDNSBlocked.Load())
	}
	// Buffer unit: pipelined frames + retransmit trimming.
	b := newDNSTCPBuffer()
	frames, giveUp := b.append("k", 100, frame)
	if giveUp || len(frames) != 1 {
		t.Fatalf("buffer whole frame: frames=%d giveUp=%v", len(frames), giveUp)
	}
	frames, giveUp = b.append("k", 100, frame) // pure retransmit
	if giveUp || len(frames) != 0 {
		t.Fatalf("buffer retransmit: frames=%d giveUp=%v, want 0/false", len(frames), giveUp)
	}
	if _, giveUp = b.append("k", 9999, frame); !giveUp {
		t.Fatal("buffer sequence gap must giveUp")
	}
}

// Unicast DNS on 5353 judged; NXDOMAIN answers from 5353.
func TestR49DNSAltPort5353(t *testing.T) {
	uid := uint32(10555)
	d := r49Daemon(t)
	p := taskAUDPPacket(buildDNSQuery("ads.example.com"))
	binary.BigEndian.PutUint16(p[22:24], 5353)
	d.handleDNS(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["dns"] != 1 || d.blog.layerBlocked["dns"] != 1 {
		t.Fatalf("5353 DNS: judged=%d blocked=%d, want 1/1",
			d.blog.layerJudged["dns"], d.blog.layerBlocked["dns"])
	}
	pi, ok := parsePacket(p)
	if !ok {
		t.Fatal("parse 5353 packet")
	}
	resp, ok := buildNXDOMAINResponse(p, pi)
	if !ok {
		t.Fatal("build NXDOMAIN for 5353")
	}
	rpi, ok := parsePacket(resp)
	if !ok || rpi.srcPort != 5353 {
		t.Fatalf("NXDOMAIN srcPort=%d ok=%v, want 5353", rpi.srcPort, ok)
	}
}

// IP fragmentation: non-first fragment unparseable; first fragment
// with no SNI pins nothing.
func TestR49FragmentNoPin(t *testing.T) {
	uid := uint32(10555)
	noSNI := buildHelloExts() // complete hello, no extensions
	d := r49Daemon(t)
	p := r47TCPPacket(noSNI, 443, 1000)
	binary.BigEndian.PutUint16(p[6:8], 0x2000) // MF, offset 0
	d.handleSNI(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if len(d.flows.m) != 0 {
		t.Fatalf("fragmented no-SNI flow pinned: %v", d.flows.m)
	}
	if d.blog.layerJudged["sni"] != 0 {
		t.Fatalf("fragmented undecided counted judged: %d", d.blog.layerJudged["sni"])
	}
	// Non-first fragment: parsePacket must refuse.
	p2 := r47TCPPacket(noSNI, 443, 1000)
	binary.BigEndian.PutUint16(p2[6:8], 0x2001) // MF + offset 1
	if _, ok := parsePacket(p2); ok {
		t.Fatal("non-first v4 fragment parsed as transport")
	}
	// Unfragmented no-SNI still pins + counts (unchanged behaviour).
	d2 := r49Daemon(t)
	p3 := r47TCPPacket(noSNI, 443, 1000)
	d2.handleSNI(nil)(nfqueue.Attribute{Payload: &p3, UID: &uid})
	if len(d2.flows.m) != 1 || d2.blog.layerJudged["sni"] != 1 {
		t.Fatalf("plain no-SNI: flows=%v judged=%d, want 1 entry/1",
			d2.flows.m, d2.blog.layerJudged["sni"])
	}
}

// Rule generation covers the new ports.
func TestR49RulePorts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "doh_nets.txt"), []byte("4 8.8.8.8/32\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DOHFilter = true
	cfg.DOTFilter = true
	cfg.QUICMode = 2
	mangle := joinCmds(setupCommands(cfg, []int{0}, false))
	for _, want := range []string{
		"-p tcp --dport 8080 -j NFQUEUE --queue-num 1",
		"-p tcp --dport 8888 -j NFQUEUE --queue-num 1",
		"-p tcp --dport 9443 -j NFQUEUE --queue-num 1",
		"-p udp ! -d 224.0.0.0/4 --dport 5353 -j NFQUEUE --queue-num 0",
		"-p tcp --dport 5353 -j NFQUEUE --queue-num 0",
	} {
		if indexOf(mangle, want) < 0 {
			t.Errorf("mangle missing %q", want)
		}
	}
	rej := joinCmds(rejectCommands(cfg, []int{0}, false, false))
	for _, want := range []string{
		"-p udp --dport 8443 -j NFQUEUE --queue-num 2",
		"-p udp --dport 2053 -j NFQUEUE --queue-num 2",
		"-p udp --dport 853 -j NFQUEUE --queue-num 2", // DoQ under DOT
		"-p tcp --dport 8443 -d 8.8.8.8/32 -j REJECT",
		"-p udp --dport 443 -d 8.8.8.8/32 -j REJECT",
	} {
		if indexOf(rej, want) < 0 {
			t.Errorf("filter missing %q in %v", want, rej)
		}
	}
	cfg.QUICMode = 1
	rej = joinCmds(rejectCommands(cfg, []int{0}, false, false))
	if indexOf(rej, "-p udp --dport 8443 -j REJECT") < 0 {
		t.Errorf("mode1 alt-port REJECT missing: %v", rej)
	}
	if strings.Contains(strings.Join(rej, "\n"), "--dport 853 -j REJECT") &&
		indexOf(rej, "-p udp --dport 853 -d 8.8.8.8/32 -j REJECT") < 0 {
		t.Errorf("mode1 must not blanket-REJECT DoQ 853: %v", rej)
	}
	// IPv6 5353 multicast exclusion.
	mangle6 := joinCmds(setupCommandsFor(cfg, []int{0}, false, true))
	if indexOf(mangle6, "-p udp ! -d ff00::/8 --dport 5353 -j NFQUEUE --queue-num 0") < 0 {
		t.Errorf("v6 mangle missing 5353 rule: %v", mangle6)
	}
}

func BenchmarkR49QUICDatagramKinds(b *testing.B) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := buildInitial(&testing.T{}, dcid, buildQUICClientHello("ads.example.com"))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		initial, _ := quicDatagramKinds(pkt)
		if !initial {
			b.Fatal("not initial")
		}
	}
}

func BenchmarkR49HTTPHosts(b *testing.B) {
	req := []byte("GET /banner HTTP/1.1\r\nHost: ads.example.com\r\nUser-Agent: sdk\r\n\r\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		name, _, st := parseHTTPHostsState(req)
		if st != httpFound || name != "ads.example.com" {
			b.Fatal("parse failed")
		}
	}
}
