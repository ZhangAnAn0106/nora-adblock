package main

import (
	"fmt"
	"testing"
	"time"
)

// TestSNIFragmented: a ClientHello split across two packets must still
// be decided on its SNI once the second segment arrives (§7). This
// drives the probe buffer + parser exactly the way handleSNI wires
// them; the queue itself needs a live NFQUEUE and is covered on-device.
func TestSNIFragmented(t *testing.T) {
	hello := buildClientHello("ads.example.com")
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	cut := len(hello) / 2
	buf, giveUp := pb.appendFlow(key, 1000, hello[:cut], true)
	if giveUp {
		t.Fatal("first half gave up")
	}
	if _, ok := parseTLSServerName(buf); ok {
		t.Fatal("half a ClientHello parsed")
	}
	buf, giveUp = pb.appendFlow(key, 1000+uint32(cut), hello[cut:], true)
	if giveUp {
		t.Fatal("second half gave up")
	}
	name, ok := parseTLSServerName(buf)
	if !ok || name != "ads.example.com" {
		t.Fatalf("reassembled hello: name=%q ok=%v", name, ok)
	}
	// A decision consumes the probe entry: a fresh first half after
	// the drop must not resurrect the old bytes.
	pb.drop(key)
	buf, _ = pb.appendFlow(key, 1000, hello[:cut], true)
	if _, ok := parseTLSServerName(buf); ok {
		t.Fatal("dropped probe still returned a complete hello")
	}
	// A single-packet hello still parses on the first append.
	pb2 := newProbeBuffer()
	buf, _ = pb2.appendFlow(key, 1000, hello, true)
	if name, ok := parseTLSServerName(buf); !ok || name != "ads.example.com" {
		t.Fatalf("single-packet hello: name=%q ok=%v", name, ok)
	}
}

func TestProbeBufferBound(t *testing.T) {
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	// 3KB of non-TLS bytes: the buffer must stop at probeMaxBytes.
	big := make([]byte, probeMaxBytes+1000) // fix54r33 cap 8192
	for i := range big {
		big[i] = 'A'
	}
	buf, giveUp := pb.appendFlow(key, 1000, big, true)
	if giveUp {
		t.Fatal("oversize first segment gave up")
	}
	if len(buf) != probeMaxBytes {
		t.Fatalf("buffer len=%d, want %d", len(buf), probeMaxBytes)
	}
	// A further contiguous append must not grow it past the cap.
	buf, _ = pb.appendFlow(key, 1000+probeMaxBytes, []byte("more"), true)
	if len(buf) != probeMaxBytes {
		t.Fatalf("buffer grew past cap: %d", len(buf))
	}
	// Flow cap: the table stays bounded at probeMaxFlows even when
	// more distinct flows arrive (the oldest entry is evicted).
	for i := 0; i < probeMaxFlows+10; i++ {
		pb.appendFlow(fmt.Sprintf("flow-%d", i), 1000, []byte("x"), true)
	}
	pb.mu.Lock()
	n := len(pb.m)
	pb.mu.Unlock()
	if n > probeMaxFlows {
		t.Fatalf("probe table grew to %d flows, want <= %d", n, probeMaxFlows)
	}
	// sweep drops expired entries.
	pb2 := newProbeBuffer()
	pb2.appendFlow("old", 1000, []byte("x"), true)
	pb2.mu.Lock()
	e := pb2.m["old"]
	e.exp = time.Now().Add(-time.Second)
	pb2.mu.Unlock()
	pb2.sweep(time.Now())
	pb2.mu.Lock()
	_, still := pb2.m["old"]
	pb2.mu.Unlock()
	if still {
		t.Fatal("sweep did not drop an expired entry")
	}
}

// splitHello cuts a ClientHello into three segments with their TCP
// sequence numbers (base 1000).
func splitHello(hello []byte) (s1, s2, s3 []byte, q1, q2, q3 uint32) {
	c1 := len(hello) / 3
	c2 := 2 * len(hello) / 3
	return hello[:c1], hello[c1:c2], hello[c2:], 1000, 1000 + uint32(c1), 1000 + uint32(c2)
}

// (a) three segments in order reassemble to the right SNI.
func TestProbeThreeSegmentsOrdered(t *testing.T) {
	hello := buildClientHello("ads.example.com")
	s1, s2, s3, q1, q2, q3 := splitHello(hello)
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	if _, giveUp := pb.appendFlow(key, q1, s1, true); giveUp {
		t.Fatal("segment 1 gave up")
	}
	if _, giveUp := pb.appendFlow(key, q2, s2, true); giveUp {
		t.Fatal("segment 2 gave up")
	}
	buf, giveUp := pb.appendFlow(key, q3, s3, true)
	if giveUp {
		t.Fatal("segment 3 gave up")
	}
	name, ok := parseTLSServerName(buf)
	if !ok || name != "ads.example.com" {
		t.Fatalf("ordered 3-segment hello: name=%q ok=%v", name, ok)
	}
}

// (b) true reordering is fail-open, never a wrong name. The buffer is
// sequence-aware by design (§4.5: a gap is given up on immediately —
// the OUTPUT path generates packets in order, so a missing segment was
// already decided or missed, not reordered). Segments 2,1,3 must never
// produce a wrong SNI, and a segment that starts past a gap (1, then
// 3) must giveUp instead of stitching a hole shut.
func TestProbeOutOfOrderFailsOpen(t *testing.T) {
	hello := buildClientHello("ads.example.com")
	s1, s2, s3, q1, q2, q3 := splitHello(hello)
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	// 2, then 1 (ignored as old), then 3: the buffer holds seg2+seg3
	// with seg1 missing — the length fields misalign, so no SNI may
	// ever parse out of it.
	pb.appendFlow(key, q2, s2, true)
	pb.appendFlow(key, q1, s1, true)
	buf, giveUp := pb.appendFlow(key, q3, s3, true)
	if giveUp {
		t.Fatal("reordered segments gave up early (seg3 is contiguous with seg2)")
	}
	if name, ok := parseTLSServerName(buf); ok && name != "ads.example.com" {
		t.Fatalf("reordered hello parsed to %q — a wrong SNI is a false block", name)
	}
	// 1, then 3: segment 3 starts past the gap left by segment 2.
	pb2 := newProbeBuffer()
	pb2.appendFlow(key, q1, s1, true)
	if _, giveUp := pb2.appendFlow(key, q3, s3, true); !giveUp {
		t.Fatal("segment past a gap must giveUp, not stitch the hole shut")
	}
}

// (c) a retransmitted middle segment is cut out, SNI still correct.
func TestProbeRetransmitDuplicate(t *testing.T) {
	hello := buildClientHello("ads.example.com")
	s1, s2, s3, q1, q2, q3 := splitHello(hello)
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	pb.appendFlow(key, q1, s1, true)
	pb.appendFlow(key, q2, s2, true)
	// seg2 retransmitted whole: entirely old, must be ignored.
	buf, giveUp := pb.appendFlow(key, q2, s2, true)
	if giveUp {
		t.Fatal("pure retransmit gave up")
	}
	if name, ok := parseTLSServerName(buf); ok {
		t.Fatalf("hello parsed before segment 3 arrived: %q", name)
	}
	buf, giveUp = pb.appendFlow(key, q3, s3, true)
	if giveUp {
		t.Fatal("segment 3 gave up")
	}
	name, ok := parseTLSServerName(buf)
	if !ok || name != "ads.example.com" {
		t.Fatalf("hello with retransmit: name=%q ok=%v", name, ok)
	}
}

// (d) skipping 100 bytes is a gap: giveUp, and no wrong domain is ever
// produced — including for a segment longer than the gap (the old
// draft appended payload[diff:] here, which stitched the hole shut).
func TestProbeGapGivesUp(t *testing.T) {
	hello := buildClientHello("ads.example.com")
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	cut := len(hello) / 2
	pb.appendFlow(key, 1000, hello[:cut], true)
	// second half starts 100 bytes past where it should.
	_, giveUp := pb.appendFlow(key, 1000+uint32(cut)+100, hello[cut:], true)
	if !giveUp {
		t.Fatal("100-byte gap must giveUp")
	}
	// same, but the segment is longer than the gap (200 bytes of junk
	// after a 100-byte skip): still giveUp, never a partial stitch.
	pb2 := newProbeBuffer()
	pb2.appendFlow(key, 1000, []byte("0123456789"), true)
	junk := make([]byte, 200)
	for i := range junk {
		junk[i] = 'B'
	}
	if _, giveUp := pb2.appendFlow(key, 1000+10+100, junk, true); !giveUp {
		t.Fatal("gap with a longer segment must still giveUp")
	}
}

// (e) 2049 bytes truncate at the cap, got=false, no panic.
func TestProbeTruncation2049(t *testing.T) {
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	big := make([]byte, probeMaxBytes+1) // fix54r33
	for i := range big {
		big[i] = 'C'
	}
	buf, giveUp := pb.appendFlow(key, 1000, big, true)
	if giveUp {
		t.Fatal("single oversize segment gave up")
	}
	if len(buf) != probeMaxBytes {
		t.Fatalf("buffer len=%d, want %d", len(buf), probeMaxBytes)
	}
	if _, ok := parseTLSServerName(buf); ok {
		t.Fatal("truncated junk parsed as a hello")
	}
}

// (f) 512 concurrent flows + a 513th: the table stays bounded and the
// evicted entry is the oldest one (by first-seen time), not a random
// map pick.
func TestProbeEvictsOldest(t *testing.T) {
	pb := newProbeBuffer()
	for i := 0; i < probeMaxFlows; i++ {
		pb.appendFlow(fmt.Sprintf("flow-%d", i), 1000, []byte("x"), true)
	}
	// Pin flow-0 as unambiguously the oldest.
	pb.mu.Lock()
	pb.m["flow-0"].first = time.Now().Add(-time.Hour)
	pb.mu.Unlock()
	pb.appendFlow("flow-new", 1000, []byte("x"), true)
	pb.mu.Lock()
	n := len(pb.m)
	_, flow0 := pb.m["flow-0"]
	_, flowNew := pb.m["flow-new"]
	pb.mu.Unlock()
	if n > probeMaxFlows {
		t.Fatalf("probe table grew to %d flows, want <= %d", n, probeMaxFlows)
	}
	if flow0 {
		t.Fatal("eviction dropped a newer flow instead of the oldest (flow-0)")
	}
	if !flowNew {
		t.Fatal("the new flow itself was evicted")
	}
}

// Legacy mode (SNI_REASM=0) keeps the 1.3.0 arrival-order behaviour:
// the first packet is buffered whole, later packets append in arrival
// order, no seq logic — used for fast rollback and A/B comparison.
func TestProbeLegacyMode(t *testing.T) {
	hello := buildClientHello("ads.example.com")
	pb := newProbeBuffer()
	key := "10.0.0.2:44000>1.2.3.4:443/4"
	cut := len(hello) / 2
	buf, giveUp := pb.appendFlow(key, 9999, hello[:cut], false)
	if giveUp {
		t.Fatal("legacy first half gave up")
	}
	buf, giveUp = pb.appendFlow(key, 5555, hello[cut:], false)
	if giveUp {
		t.Fatal("legacy second half gave up")
	}
	name, ok := parseTLSServerName(buf)
	if !ok || name != "ads.example.com" {
		t.Fatalf("legacy reassembly: name=%q ok=%v", name, ok)
	}
}
