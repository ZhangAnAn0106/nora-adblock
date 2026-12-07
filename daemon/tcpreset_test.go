package main

import (
	"encoding/binary"
	"net"
	"testing"
)

// buildTCPQuery builds an IPv4/IPv6 TCP packet carrying a (framed)
// DNS query, with explicit seq/ack/flags, for buildTCPReset tests.
func buildTCPQuery(t *testing.T, family int, src, dst string, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	t.Helper()
	trans := make([]byte, 20)
	binary.BigEndian.PutUint16(trans[0:2], sport)
	binary.BigEndian.PutUint16(trans[2:4], dport)
	binary.BigEndian.PutUint32(trans[4:8], seq)
	binary.BigEndian.PutUint32(trans[8:12], ack)
	trans[12] = 5 << 4
	trans[13] = flags
	trans = append(trans, payload...)
	switch family {
	case 4:
		pkt := make([]byte, 20)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(20+len(trans)))
		pkt[8] = 64
		pkt[9] = protoTCP
		copy(pkt[12:16], net.ParseIP(src).To4())
		copy(pkt[16:20], net.ParseIP(dst).To4())
		return append(pkt, trans...)
	case 6:
		pkt := make([]byte, 40)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(len(trans)))
		pkt[6] = protoTCP
		pkt[7] = 64
		copy(pkt[8:24], net.ParseIP(src).To16())
		copy(pkt[24:40], net.ParseIP(dst).To16())
		return append(pkt, trans...)
	}
	t.Fatalf("unknown family %d", family)
	return nil
}

func framedDNS(t *testing.T, name string) []byte {
	t.Helper()
	raw := buildDNSQuery(name)
	framed := make([]byte, 2)
	binary.BigEndian.PutUint16(framed, uint16(len(raw)))
	return append(framed, raw...)
}

// tcpHeader returns the TCP header of a raw packet (v4/v6).
func tcpHeader(t *testing.T, pkt []byte) []byte {
	t.Helper()
	if len(pkt) < 1 {
		t.Fatal("empty packet")
	}
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		return pkt[ihl:]
	case 6:
		return pkt[40:]
	}
	t.Fatal("not an IP packet")
	return nil
}

func TestBuildTCPResetIPv4(t *testing.T) {
	dns := framedDNS(t, "ads.example.com")
	// Mid-connection PSH+ACK carrying the query.
	pkt := buildTCPQuery(t, 4, "10.0.0.2", "223.5.5.5", 53000, 53, 1000, 5000, 0x18, dns)
	pi, ok := parsePacket(pkt)
	if !ok || !pi.tcp {
		t.Fatal("query packet did not parse")
	}
	rst, ok := buildTCPReset(pkt, pi)
	if !ok {
		t.Fatal("RST not built")
	}
	rpi, ok := parsePacket(rst)
	if !ok || !rpi.tcp || rpi.srcPort != 53 || rpi.dstPort != 53000 {
		t.Fatalf("reset packet: %+v ok=%v", rpi, ok)
	}
	if rpi.src.String() != "223.5.5.5" || rpi.dst.String() != "10.0.0.2" {
		t.Fatalf("reset addresses swapped wrong: src=%v dst=%v", rpi.src, rpi.dst)
	}
	th := tcpHeader(t, rst)
	if th[13] != 0x14 {
		t.Fatalf("TCP flags = %#02x, want 0x14 (RST|ACK)", th[13])
	}
	if got := binary.BigEndian.Uint32(th[4:8]); got != 5000 {
		t.Fatalf("RST seq = %d, want incoming ack 5000", got)
	}
	// ack = incoming seq + payload length (PSH+ACK: no SYN/FIN +1).
	if got := binary.BigEndian.Uint32(th[8:12]); got != 1000+uint32(len(dns)) {
		t.Fatalf("RST ack = %d, want %d", got, 1000+len(dns))
	}
	// IPv4 header checksum must verify.
	if onesComplementChecksum(rst[:20]) != 0 {
		t.Error("IPv4 header checksum does not verify")
	}
	// TCP checksum must verify (pseudo-header sum == 0xFFFF).
	if tcpChecksum(rpi.src, rpi.dst, 4, rst[20:]) != 0 {
		t.Error("TCP checksum does not verify")
	}
}

func TestBuildTCPResetIPv6(t *testing.T) {
	dns := framedDNS(t, "ads.example.com")
	pkt := buildTCPQuery(t, 6, "2001:db8::2", "2001:db8::1", 53000, 53, 777, 888, 0x18, dns)
	pi, ok := parsePacket(pkt)
	if !ok || !pi.tcp {
		t.Fatal("query packet did not parse")
	}
	rst, ok := buildTCPReset(pkt, pi)
	if !ok {
		t.Fatal("RST not built")
	}
	rpi, ok := parsePacket(rst)
	if !ok || !rpi.tcp || rpi.srcPort != 53 || rpi.dstPort != 53000 {
		t.Fatalf("reset packet: %+v ok=%v", rpi, ok)
	}
	if rpi.src.String() != "2001:db8::1" || rpi.dst.String() != "2001:db8::2" {
		t.Fatalf("reset addresses swapped wrong: src=%v dst=%v", rpi.src, rpi.dst)
	}
	th := tcpHeader(t, rst)
	if th[13] != 0x14 {
		t.Fatalf("TCP flags = %#02x, want 0x14 (RST|ACK)", th[13])
	}
	if got := binary.BigEndian.Uint32(th[4:8]); got != 888 {
		t.Fatalf("RST seq = %d, want incoming ack 888", got)
	}
	if got := binary.BigEndian.Uint32(th[8:12]); got != 777+uint32(len(dns)) {
		t.Fatalf("RST ack = %d, want %d", got, 777+len(dns))
	}
	if tcpChecksum(rpi.src, rpi.dst, 6, rst[40:]) != 0 {
		t.Error("TCP checksum does not verify")
	}
}

func TestBuildTCPResetSYN(t *testing.T) {
	// Bare SYN (no payload, no ACK): ack = seq + 1.
	pkt := buildTCPQuery(t, 4, "10.0.0.2", "223.5.5.5", 53000, 53, 4242, 0, 0x02, nil)
	pi, ok := parsePacket(pkt)
	if !ok || !pi.tcp {
		t.Fatal("SYN packet did not parse")
	}
	rst, ok := buildTCPReset(pkt, pi)
	if !ok {
		t.Fatal("RST not built for SYN")
	}
	th := tcpHeader(t, rst)
	if got := binary.BigEndian.Uint32(th[8:12]); got != 4243 {
		t.Fatalf("RST ack for SYN = %d, want seq+1 = 4243", got)
	}
}

func TestBuildTCPResetRejectsNonTCP(t *testing.T) {
	dns := buildDNSQuery("ads.example.com")
	pkt := buildIPv4Packet(protoUDP, "10.0.0.2", "223.5.5.5", 53000, 53, dns)
	pi, ok := parsePacket(pkt)
	if !ok {
		t.Fatal("query packet did not parse")
	}
	if _, ok := buildTCPReset(pkt, pi); ok {
		t.Fatal("UDP packet must not build a TCP reset")
	}
	// Truncated TCP header must not build either (hand-built pi, since
	// parsePacket itself rejects a short header).
	short := buildTCPQuery(t, 4, "10.0.0.2", "223.5.5.5", 53000, 53, 1, 1, 0x18, dns)
	piTCP := pktInfo{family: 4, tcp: true, src: net.ParseIP("10.0.0.2"), dst: net.ParseIP("223.5.5.5"), srcPort: 53000, dstPort: 53}
	if _, ok := buildTCPReset(short[:25], piTCP); ok {
		t.Fatal("truncated packet must not build a TCP reset")
	}
}
