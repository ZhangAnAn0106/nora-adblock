package main

import (
	"encoding/binary"
	"errors"
	"testing"
)

// fix54r3 P0-1: IPv4 total length smaller than ihl (or than 20), or
// larger than the captured packet, must be rejected with ok=false
// instead of panicking in p[16:20] / p[ihl:] after p[:total].
func TestParsePacketIPv4TotalLessThanIHLFix54r3(t *testing.T) {
	base := buildIPv4Packet(protoUDP, "10.0.0.2", "223.5.5.5", 53000, 53,
		buildDNSQuery("ads.example.com"))
	for _, total := range []int{1, 10, 19} {
		p := append([]byte{}, base...)
		binary.BigEndian.PutUint16(p[2:4], uint16(total)) // ihl stays 20
		if _, ok := parsePacket(p); ok {
			t.Errorf("total=%d ihl=20: parsed, want ok=false", total)
		}
	}
	// ihl larger than total (options present): ihl=24, total=20.
	p := append([]byte{}, base...)
	p[0] = 0x46
	binary.BigEndian.PutUint16(p[2:4], 20)
	if _, ok := parsePacket(p); ok {
		t.Error("total=20 ihl=24: parsed, want ok=false")
	}
	// total beyond the captured packet is malformed too.
	p = append([]byte{}, base...)
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)+100))
	if _, ok := parsePacket(p); ok {
		t.Error("total>len(p): parsed, want ok=false")
	}
	// Sanity: the untouched packet and a total that merely trims
	// trailing padding still parse.
	if pi, ok := parsePacket(base); !ok || !pi.udp || pi.dstPort != 53 {
		t.Fatalf("valid packet: %+v ok=%v", pi, ok)
	}
	padded := append(append([]byte{}, base...), 0, 0, 0, 0)
	if pi, ok := parsePacket(padded); !ok || len(pi.payload) != len(base)-28 {
		t.Fatalf("padded packet: payload=%d ok=%v", len(pi.payload), ok)
	}
}

// fix54r3 P0-2: real-wire Initial vectors, pn=0 with pnLen 1 and 2
// (first-byte low 2 bits = pnLen-1, pn bytes header-protected), must
// decode the SNI. pnLen 3/4 included for completeness; the default
// buildInitial already covers 4.
func TestQUICInitialPNLenFix54r3(t *testing.T) {
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	for _, pnLen := range []int{1, 2, 3, 4} {
		pkt := buildInitialWithPNLen(t, dcid,
			buildQUICClientHello("ads.example.com"), pnLen)
		got, err := ParseInitialSNI(pkt)
		if err != nil {
			t.Errorf("pnLen=%d pn=0: ParseInitialSNI: %v", pnLen, err)
			continue
		}
		if got != "ads.example.com" {
			t.Errorf("pnLen=%d pn=0: SNI=%q, want ads.example.com", pnLen, got)
		}
	}
}

// fix54r3 P2: a forged SNI (spaces/newlines/empty label/empty) must be
// rejected with ErrNoSNI, both directly and through ParseInitialSNI,
// so it cannot reach matching or the stats/log files.
func TestQUICSNIRejectsForgedNameFix54r3(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, name := range []string{
		"ads.exa mple.com",
		"ads.exa\nmple.com",
		".ads.example.com",
		"ads..example.com",
		"",
	} {
		if got, err := sniFromClientHello(buildQUICClientHello(name)); !errors.Is(err, ErrNoSNI) {
			t.Errorf("sniFromClientHello(%q) = %q, %v; want ErrNoSNI", name, got, err)
		}
		pkt := buildInitialWithPNLen(t, dcid, buildQUICClientHello(name), 1)
		if got, err := ParseInitialSNI(pkt); !errors.Is(err, ErrNoSNI) {
			t.Errorf("ParseInitialSNI SNI=%q = %q, %v; want ErrNoSNI", name, got, err)
		}
	}
	// A normal name still passes the guard.
	if got, err := sniFromClientHello(buildQUICClientHello("Ads.Example.COM")); err != nil || got != "ads.example.com" {
		t.Fatalf("valid SNI: got=%q err=%v", got, err)
	}
}
