package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nfqueue "github.com/florianl/go-nfqueue"
)

// r50: remaining漏判 audit round 2 — split fresh handshake on a
// cached tuple, standalone 0-RTT on a cached tuple, HTTP parser
// differentials (tab separator, obs-fold, space-before-colon,
// pipelining, long schemes, extension methods), DNS compression
// pointers / wildcard label / truncated QTYPE / QDCOUNT>16 /
// LLMNR 5355, SNI "*." and ":port" forms, second ClientHello
// record, QUIC overlapping CRYPTO first-wins + empty DCID, DoQ
// 784, alt-HTTP ports, DoH-only queue + CIDR port expansion,
// IP-verdict learning restricted to HTTPS ports. Plus DNS parse /
// judge benchmarks for the r50 fast paths.

func r50Daemon(t *testing.T) *daemon {
	t.Helper()
	d := r49Daemon(t)
	d.connLog = newConnLogger(true, 3600, 200)
	return d
}

func r50LastVerdict(t *testing.T, d *daemon) string {
	t.Helper()
	entries := d.connLog.snapshot()
	if len(entries) == 0 {
		t.Fatal("no conn log entries")
	}
	return entries[len(entries)-1].verdict
}

// A split fresh ClientHello on a cached (allowed) tuple must be
// re-judged when it completes, not served the pinned verdict on
// segment one.
func TestR50SplitFreshHelloOnCachedTuple(t *testing.T) {
	uid := uint32(10555)
	d := r50Daemon(t)
	hook := d.handleSNI(nil)
	p := r47TCPPacket(buildClientHello("good.example.com"), 443, 1000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 1 || d.blog.layerBlocked["sni"] != 0 {
		t.Fatalf("allow hello: judged=%d blocked=%d", d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
	hello := buildClientHello("ads.example.com")
	half := len(hello) / 2
	p = r47TCPPacket(hello[:half], 443, 5000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 1 {
		t.Fatalf("split segment 1 judged early: judged=%d", d.blog.layerJudged["sni"])
	}
	p = r47TCPPacket(hello[half:], 443, 5000+uint32(half))
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 2 || d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("split reuse hello: judged=%d blocked=%d, want 2/1 (cache pin leaked)",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
	if v := r50LastVerdict(t, d); v != "DROP" {
		t.Fatalf("split reuse verdict=%s, want DROP", v)
	}
	// Mid-stream encrypted record on the (now blocked) tuple still
	// uses the cache: no recount.
	finished := []byte{0x16, 0x03, 0x03, 0, 40, 0x14}
	finished = append(finished, make([]byte, 39)...)
	p = r47TCPPacket(finished, 443, 9000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 2 {
		t.Fatalf("mid-stream record recounted: judged=%d", d.blog.layerJudged["sni"])
	}
}

// Split fresh HTTP request (keep-alive second request) on a cached
// tuple, headers split across segments.
func TestR50SplitFreshHTTPOnCachedTuple(t *testing.T) {
	uid := uint32(10555)
	d := r50Daemon(t)
	hook := d.handleSNI(nil)
	p := r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: good.example.com\r\n\r\n"), 8080, 1000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	seg1 := []byte("GET /banner HTTP/1.1\r\nUser-Agent: sdk\r\n")
	p = r47TCPPacket(seg1, 8080, 2000)
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 1 {
		t.Fatalf("split HTTP segment 1 judged early: %d", d.blog.layerJudged["sni"])
	}
	p = r47TCPPacket([]byte("Host: ads.example.com\r\n\r\n"), 8080, 2000+uint32(len(seg1)))
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerJudged["sni"] != 2 || d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("split reuse HTTP: judged=%d blocked=%d, want 2/1",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
}

// Standalone 0-RTT on a cached allowed tuple is dropped, not
// cache-served.
func TestR50ZeroRTTOnCachedTupleDropped(t *testing.T) {
	uid := uint32(10555)
	d := r49QUICDaemon(t)
	d.connLog = newConnLogger(true, 3600, 200)
	hook := d.handleQUIC(nil)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	p := taskAUDPPacket(buildInitial(t, dcid, buildQUICClientHello("good.example.com")))
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if v := r50LastVerdict(t, d); v != "ACCEPT" {
		t.Fatalf("allow Initial verdict=%s", v)
	}
	p = taskAUDPPacket(r49ZeroRTTPacket())
	hook(nfqueue.Attribute{Payload: &p, UID: &uid})
	if v := r50LastVerdict(t, d); v != "DROP" {
		t.Fatalf("standalone 0-RTT on cached tuple verdict=%s, want DROP", v)
	}
	if d.blog.layerJudged["quic"] != 1 {
		t.Fatalf("0-RTT counted as judged: %d", d.blog.layerJudged["quic"])
	}
}

// HTTP parser differentials (r50).
func TestR50HTTPDifferentials(t *testing.T) {
	cases := []struct {
		in        string
		wantFirst string
		wantExtra string
	}{
		{"GET\t/ HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "ads.example.com", ""},
		{"GET / HTTP/1.1\r\nHost : ads.example.com\r\n\r\n", "ads.example.com", ""},
		{"GET / HTTP/1.1\r\nHost:\r\n ads.example.com\r\n\r\n", "ads.example.com", ""},
		{"GET / HTTP/1.1\r\nHost: good.example.com\r\n ads.example.com\r\n\r\n", "good.example.com", "ads.example.com"},
		{"PROPFIND /dav HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "ads.example.com", ""},
		{"GET websocket://ads.example.com/ws HTTP/1.1\r\nHost: good.example.com\r\n\r\n", "ads.example.com", "good.example.com"},
		{"GET / HTTP/1.1\r\nHost: *.ads.example.com\r\n\r\n", "ads.example.com", ""},
		// Pipelined second request behind an allowed first.
		{"GET / HTTP/1.1\r\nHost: good.example.com\r\n\r\nGET /b HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "good.example.com", "ads.example.com"},
		// Content-Length body is not a pipelined request.
		{"POST /up HTTP/1.1\r\nHost: good.example.com\r\nContent-Length: 44\r\n\r\nGET /b HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "good.example.com", ""},
		// Pipelined after a skipped body.
		{"POST /up HTTP/1.1\r\nHost: good.example.com\r\nContent-Length: 4\r\n\r\nbodyGET /b HTTP/1.1\r\nHost: ads.example.com\r\n\r\n", "good.example.com", "ads.example.com"},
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
	// Handler level: pipelined blocked second request drops.
	uid := uint32(10555)
	d := r50Daemon(t)
	p := r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: good.example.com\r\n\r\nGET /b HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"), 80, 1000)
	d.handleSNI(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerBlocked["sni"] != 1 {
		t.Fatalf("pipelined second request not blocked: judged=%d blocked=%d",
			d.blog.layerJudged["sni"], d.blog.layerBlocked["sni"])
	}
}

// DNS: compression pointer, wildcard label, truncated QTYPE,
// QDCOUNT beyond the old cap of 16.
func TestR50DNSDifferentials(t *testing.T) {
	// QNAME is a pointer to a name parked after the question.
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	parked := 12 + 2 + 4 // header + pointer + qtype/qclass
	msg = append(msg, 0xc0, byte(parked), 0, 1, 0, 1)
	for _, label := range []string{"ads", "example", "com"} {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	if name, ok := parseDNSQueryName(msg); !ok || name != "ads.example.com" {
		t.Fatalf("pointer QNAME = (%q,%v), want ads.example.com", name, ok)
	}
	// Pointer loop must terminate, not hang or invent a name.
	loop := make([]byte, 12)
	binary.BigEndian.PutUint16(loop[4:6], 1)
	loop = append(loop, 0xc0, 12, 0, 1, 0, 1)
	if _, ok := parseDNSQueryName(loop); ok {
		t.Fatal("pointer loop parsed as a name")
	}
	// Wildcard query.
	if name, ok := parseDNSQueryName(buildDNSQuery("*.ads.example.com")); !ok || name != "*.ads.example.com" {
		t.Fatalf("wildcard QNAME = (%q,%v)", name, ok)
	}
	// Complete labels, truncated QTYPE tail (first IP fragment).
	full := buildDNSQuery("ads.example.com")
	if name, ok := parseDNSQueryName(full[:len(full)-3]); !ok || name != "ads.example.com" {
		t.Fatalf("truncated-tail QNAME = (%q,%v), want ads.example.com", name, ok)
	}
	// 20 questions, blocked one last (old cap judged 16).
	multi := make([]byte, 12)
	binary.BigEndian.PutUint16(multi[2:4], 0x0100)
	binary.BigEndian.PutUint16(multi[4:6], 20)
	for i := 0; i < 19; i++ {
		q := buildDNSQuery(fmt.Sprintf("good%d.example.com", i))
		multi = append(multi, q[12:]...)
	}
	multi = append(multi, buildDNSQuery("ads.example.com")[12:]...)
	names, ok := parseDNSQueryNames(multi)
	if !ok || len(names) != 20 || names[19] != "ads.example.com" {
		t.Fatalf("multi-question = %d names ok=%v last=%v", len(names), ok, names)
	}
	// Handler level: wildcard + pointer queries block; safety wins.
	uid := uint32(10555)
	d := r50Daemon(t)
	d.lists.safetyWhite.Add("safe.example.com")
	for _, q := range [][]byte{buildDNSQuery("*.ads.example.com"), msg} {
		p := taskAUDPPacket(q)
		binary.BigEndian.PutUint16(p[22:24], 53)
		d.handleDNS(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	}
	if d.blog.layerBlocked["dns"] != 2 {
		t.Fatalf("wildcard/pointer DNS blocked=%d, want 2", d.blog.layerBlocked["dns"])
	}
	// LLMNR 5355 unicast judged (distinct name: counting dedupes
	// same name+uid within a second).
	p := taskAUDPPacket(buildDNSQuery("x.ads.example.com"))
	binary.BigEndian.PutUint16(p[22:24], 5355)
	d.handleDNS(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
	if d.blog.layerBlocked["dns"] != 3 {
		t.Fatalf("5355 DNS blocked=%d, want 3", d.blog.layerBlocked["dns"])
	}
}

// SNI "*." / ":port" forms and a second ClientHello record.
func TestR50SNIDifferentials(t *testing.T) {
	for _, sni := range []string{"*.ads.example.com", "ads.example.com:443", "ADS.example.com."} {
		name, st := parseTLSServerNameState(buildClientHello(sni))
		if st != sniFound || name != "ads.example.com" {
			t.Errorf("SNI %q = (%q,%v), want ads.example.com found", sni, name, st)
		}
	}
	two := append(buildClientHello("good.example.com"), buildClientHello("ads.example.com")...)
	first, extra, st := parseTLSServerNamesState(two)
	if st != sniFound || first != "good.example.com" || len(extra) != 1 || extra[0] != "ads.example.com" {
		t.Fatalf("second hello = (%q,%v,%v)", first, extra, st)
	}
}

// QUIC overlapping CRYPTO: first-received bytes win, deterministically.
func TestR50QUICOverlapFirstWins(t *testing.T) {
	hello := buildQUICClientHello("ads.example.com")
	evil := buildQUICClientHello("good.example.com")
	// Same offset, conflicting copies: merge keeps the first.
	dst := map[uint64][]byte{0: hello}
	mergeCryptoSegs(dst, map[uint64][]byte{0: evil})
	if got := assembleCrypto(dst, uint64(len(hello))); string(got) != string(hello) {
		t.Fatal("mergeCryptoSegs overwrote first copy")
	}
	// Partial overlap: uncovered tail of the second segment is kept.
	dst = map[uint64][]byte{0: hello[:40]}
	mergeCryptoSegs(dst, map[uint64][]byte{20: evil[20:]})
	assembled := assembleCrypto(dst, cryptoMaxEnd(dst))
	if string(assembled[:40]) != string(hello[:40]) {
		t.Fatal("partial overlap repainted the covered prefix")
	}
	// Probe buffer across packets: second Initial cannot repaint.
	q := newQUICProbeBuffer()
	q.add("k", map[uint64][]byte{0: hello})
	out := q.add("k", map[uint64][]byte{0: evil})
	if name, err := sniFromClientHello(out); err != nil || name != "ads.example.com" {
		t.Fatalf("probe overlap SNI = (%q,%v), want ads.example.com", name, err)
	}
	// Empty DCID Initial still parses.
	pkt := buildInitial(t, []byte{}, buildQUICClientHello("ads.example.com"))
	if name, err := ParseInitialSNI(pkt); err != nil || name != "ads.example.com" {
		t.Fatalf("empty-DCID Initial = (%q,%v)", name, err)
	}
}

// DoQ 784 judged by the DoH table only; alt-HTTP ports judged;
// IP learning restricted to HTTPS ports.
func TestR50DoQ784AndAltPorts(t *testing.T) {
	uid := uint32(10555)
	d := r49QUICDaemon(t)
	cfg := d.config()
	cfg.DOTFilter = true
	d.setConfig(cfg)
	d.lists.dohHosts.Add("dns.example.net")
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	// DoH endpoint name on 784 blocks; ad-list name on 784 does not
	// (853 semantics: DoH table only).
	for _, tc := range []struct {
		sni     string
		blocked int
	}{
		{"dns.example.net", 1},
		{"ads.example.com", 1}, // unchanged: ad list does not stack on DoQ
	} {
		p := taskAUDPPacket(buildInitial(t, dcid, buildQUICClientHello(tc.sni)))
		binary.BigEndian.PutUint16(p[22:24], 784)
		d.handleQUIC(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
		if d.blog.layerBlocked["quic"] != tc.blocked {
			t.Fatalf("DoQ 784 %s: blocked=%d, want %d", tc.sni, d.blog.layerBlocked["quic"], tc.blocked)
		}
	}
	// Plain HTTP on the new alt ports.
	for _, port := range []uint16{8000, 8081, 9000, 3128} {
		d2 := r50Daemon(t)
		p := r47TCPPacket([]byte("GET / HTTP/1.1\r\nHost: ads.example.com\r\n\r\n"), port, 1000)
		d2.handleSNI(nil)(nfqueue.Attribute{Payload: &p, UID: &uid})
		if d2.blog.layerBlocked["sni"] != 1 {
			t.Errorf("HTTP on %d not blocked", port)
		}
	}
	// IP learning: plain-HTTP port must not learn; HTTPS must.
	d3 := r50Daemon(t)
	dst := net.ParseIP("203.0.113.9")
	d3.learnIPVerdict(pktInfo{dst: dst, dstPort: 8080}, "ads.example.com", true)
	if _, ok := d3.ipVerdicts().lookup(dst, time.Now()); ok {
		t.Fatal("plain-HTTP port learned an IP verdict")
	}
	d3.learnIPVerdict(pktInfo{dst: dst, dstPort: 443}, "ads.example.com", true)
	if _, ok := d3.ipVerdicts().lookup(dst, time.Now()); !ok {
		t.Fatal("HTTPS port did not learn an IP verdict")
	}
}

// Rule generation covers the r50 ports.
func TestR50RulePorts(t *testing.T) {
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
		"-p tcp --dport 8000 -j NFQUEUE --queue-num 1",
		"-p tcp --dport 3128 -j NFQUEUE --queue-num 1",
		"-p udp ! -d 224.0.0.0/4 --dport 5355 -j NFQUEUE --queue-num 0",
	} {
		if indexOf(mangle, want) < 0 {
			t.Errorf("mangle missing %q", want)
		}
	}
	rej := joinCmds(rejectCommands(cfg, []int{0}, false, false))
	for _, want := range []string{
		"-p udp --dport 784 -j NFQUEUE --queue-num 2", // DoQ alt under DOT
		"-p tcp --dport 2053 -d 8.8.8.8/32 -j REJECT", // CIDR alt-HTTPS
		"-p tcp --dport 8080 -d 8.8.8.8/32 -j REJECT", // CIDR HTTPDNS alt
		"-p udp --dport 8443 -d 8.8.8.8/32 -j REJECT", // CIDR DoH3 alt
		"-p udp --dport 784 -d 8.8.8.8/32 -j REJECT",  // CIDR DoQ alt
	} {
		if indexOf(rej, want) < 0 {
			t.Errorf("filter missing %q", want)
		}
	}
	// SNI off + DOH on queues every SNI port (handler judges DoH only).
	cfg.SNIFilter = false
	mangle = joinCmds(setupCommands(cfg, []int{0}, false))
	for _, port := range sniPorts {
		want := fmt.Sprintf("-p tcp --dport %d -j NFQUEUE --queue-num 1", port)
		if indexOf(mangle, want) < 0 {
			t.Errorf("DOH-only mangle missing %q", want)
		}
	}
	// Mode 1 must not blanket-REJECT DoQ 784 (like 853).
	cfg.QUICMode = 1
	rej = joinCmds(rejectCommands(cfg, []int{0}, false, false))
	if strings.Contains(strings.Join(rej, "\n"), "--dport 784 -j REJECT") &&
		indexOf(rej, "-p udp --dport 784 -d 8.8.8.8/32 -j REJECT") < 0 {
		t.Errorf("mode1 must not blanket-REJECT DoQ 784: %v", rej)
	}
}

// Combined decisions match the individual calls they replace,
// including safety/whitelist priority.
func TestR50CombinedDecisionsMatch(t *testing.T) {
	d := r50Daemon(t)
	d.lists.safetyWhite.Add("safe.example.com")
	d.lists.block.Add("safe.example.com") // safety must still win
	d.lists.dohHosts.Add("dns.example.net")
	d.lists.dohHosts.Add("safe.example.com")
	for _, name := range []string{"ads.example.com", "safe.example.com", "dns.example.net", "good.example.com", "*.ads.example.com"} {
		blocked, dohOnly, dohMatch := d.lists.DecideDNS(name, true, true)
		rule := d.lists.Blocked(name)
		wantDohOnly := !rule && d.lists.BlockedDoH(name)
		if blocked != (rule || wantDohOnly) || dohOnly != wantDohOnly || dohMatch != d.lists.MatchDoH(name) {
			t.Errorf("DecideDNS(%q) = %v/%v/%v, want %v/%v/%v",
				name, blocked, dohOnly, dohMatch, rule || wantDohOnly, wantDohOnly, d.lists.MatchDoH(name))
		}
		r2, doh2 := d.lists.BlockedAndDoH(name, true, true)
		if r2 != rule || doh2 != d.lists.BlockedDoH(name) {
			t.Errorf("BlockedAndDoH(%q) = %v/%v, want %v/%v", name, r2, doh2, rule, d.lists.BlockedDoH(name))
		}
	}
	if d.lists.Blocked("safe.example.com") {
		t.Fatal("safety whitelist lost priority")
	}
}

func BenchmarkR50DNSParseEach(b *testing.B) {
	msg := buildDNSQuery("ads.example.com")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parseDNSQueryNamesEach(msg, func(name string) bool { return name == "" })
	}
}

func BenchmarkR50DNSJudge(b *testing.B) {
	lm := NewListManager(b.TempDir())
	for i := 0; i < 148000; i++ {
		lm.block.Add(fmt.Sprintf("ads%d.example%d.com", i, i%5000))
	}
	lm.safetyWhite.Add("kuaishou.com")
	msg := buildDNSQuery("ads123.example7.com")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parseDNSQueryNamesEach(msg, func(name string) bool {
			blocked, _, _ := lm.DecideDNS(name, false, true)
			return !blocked
		})
	}
}
