package main

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildNXDOMAINResponseIPv4(t *testing.T) {
	dns := buildDNSQuery("ads.example.com")
	pkt := buildIPv4Packet(protoUDP, "10.0.0.2", "223.5.5.5", 53000, 53, dns)
	pi, ok := parsePacket(pkt)
	if !ok {
		t.Fatal("query packet did not parse")
	}
	resp, ok := buildNXDOMAINResponse(pkt, pi)
	if !ok {
		t.Fatal("NXDOMAIN response not built")
	}
	rpi, ok := parsePacket(resp)
	if !ok || !rpi.udp || rpi.srcPort != 53 || rpi.dstPort != 53000 {
		t.Fatalf("response packet: %+v ok=%v", rpi, ok)
	}
	if rpi.src.String() != "223.5.5.5" || rpi.dst.String() != "10.0.0.2" {
		t.Fatalf("response addresses swapped wrong: src=%v dst=%v", rpi.src, rpi.dst)
	}
	// IPv4 header checksum must verify (sum over header == 0xFFFF).
	if onesComplementChecksum(resp[:20]) != 0 {
		t.Error("IPv4 header checksum does not verify")
	}
	msg := rpi.payload
	if len(msg) < 12 {
		t.Fatal("response DNS too short")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags != 0x8183 {
		t.Fatalf("DNS flags = %#04x, want 0x8183 (QR+RD+RA+RCODE=3)", flags)
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 || binary.BigEndian.Uint16(msg[6:8]) != 0 {
		t.Fatalf("QDCOUNT/ANCOUNT wrong: %d/%d", binary.BigEndian.Uint16(msg[4:6]), binary.BigEndian.Uint16(msg[6:8]))
	}
	name, ok := parseDNSQueryName(msg)
	if !ok || name != "ads.example.com" {
		t.Fatalf("response question name=%q ok=%v", name, ok)
	}
	// ID must match the query.
	if binary.BigEndian.Uint16(msg[0:2]) != 0x1234 {
		t.Fatalf("response ID = %#04x, want 0x1234", binary.BigEndian.Uint16(msg[0:2]))
	}
}

func buildIPv6UDPPacket(t *testing.T, src, dst string, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	udp = append(udp, payload...)
	pkt := make([]byte, 40)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(udp)))
	pkt[6] = protoUDP
	pkt[7] = 64
	copy(pkt[8:24], net.ParseIP(src).To16())
	copy(pkt[24:40], net.ParseIP(dst).To16())
	return append(pkt, udp...)
}

func TestBuildNXDOMAINResponseIPv6(t *testing.T) {
	dns := buildDNSQuery("ads.example.com")
	pkt := buildIPv6UDPPacket(t, "2001:db8::2", "2001:db8::1", 53000, 53, dns)
	pi, ok := parsePacket(pkt)
	if !ok {
		t.Fatal("query packet did not parse")
	}
	resp, ok := buildNXDOMAINResponse(pkt, pi)
	if !ok {
		t.Fatal("NXDOMAIN response not built")
	}
	rpi, ok := parsePacket(resp)
	if !ok || !rpi.udp || rpi.srcPort != 53 || rpi.dstPort != 53000 {
		t.Fatalf("response packet: %+v ok=%v", rpi, ok)
	}
	if rpi.src.String() != "2001:db8::1" || rpi.dst.String() != "2001:db8::2" {
		t.Fatalf("response addresses swapped wrong: src=%v dst=%v", rpi.src, rpi.dst)
	}
	// IPv6 UDP checksum must verify (pseudo-header sum == 0xFFFF).
	if udpChecksumIPv6(rpi.src, rpi.dst, resp[40:]) != 0 {
		t.Error("IPv6 UDP checksum does not verify")
	}
	msg := rpi.payload
	if binary.BigEndian.Uint16(msg[2:4]) != 0x8183 {
		t.Fatalf("DNS flags = %#04x, want 0x8183", binary.BigEndian.Uint16(msg[2:4]))
	}
}

func TestBuildNXDOMAINResponseTCPFallsBack(t *testing.T) {
	// TCP DNS cannot be answered this way: build must report false so
	// the caller drops (old behaviour).
	dns := buildDNSQuery("ads.example.com")
	framed := make([]byte, 2)
	binary.BigEndian.PutUint16(framed, uint16(len(dns)))
	framed = append(framed, dns...)
	pkt := buildIPv4Packet(protoTCP, "10.0.0.2", "223.5.5.5", 53000, 53, framed)
	pi, ok := parsePacket(pkt)
	if !ok {
		t.Fatal("query packet did not parse")
	}
	if _, ok := buildNXDOMAINResponse(pkt, pi); ok {
		t.Fatal("TCP DNS should not build an NXDOMAIN response")
	}
}
