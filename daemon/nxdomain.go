package main

import (
	"encoding/binary"
	"net"
)

// NXDOMAIN fast fail (v1.2.0): a blocked DNS query used to be dropped
// (NfDrop), so the app waited out the full resolver timeout (~5s) for
// every blocked domain. Now the daemon crafts an NXDOMAIN response and
// hands it back with SetVerdictModPacket(NfAccept): the resolver fails
// immediately instead of timing out.
//
// How it works: the queued packet is an *outgoing* query. The response
// is built by swapping src/dst (IP + UDP ports), rewriting the DNS
// header (QR=1, RA=1, RCODE=3/NXDOMAIN, no answers) and keeping the
// question section verbatim, then fixing IP/UDP lengths and checksums.
// TCP DNS falls back to Drop — a correct TCP response needs seq/ack
// tracking, and TCP queries are rare (most resolvers use UDP first).
//
// This could not be verified end-to-end in the build VM (no Android
// kernel / NFQUEUE there): the packet construction is unit-tested
// below, but the on-device check is "blocked domain fails instantly
// instead of ~5s" after flashing 1.2.0.

func dnsQuestionLen(msg []byte, qd int) (int, bool) {
	if len(msg) < 12 || qd < 1 || qd > 16 {
		return 0, false
	}
	off := 12
	for qi := 0; qi < qd; qi++ {
		for {
			if off >= len(msg) {
				return 0, false
			}
			l := int(msg[off])
			off++
			if l == 0 {
				break
			}
			if l > 63 || off+l > len(msg) {
				return 0, false
			}
			off += l
		}
		if off+4 > len(msg) {
			return 0, false
		}
		off += 4 // QTYPE + QCLASS
	}
	return off - 12, true
}

func onesComplementChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(^sum)
}

func udpChecksumIPv6(src, dst net.IP, udp []byte) uint16 {
	// Pseudo-header: src(16) + dst(16) + length(4) + zeros(3) + next(1).
	pseudo := make([]byte, 0, 40+len(udp))
	pseudo = append(pseudo, src.To16()...)
	pseudo = append(pseudo, dst.To16()...)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(udp)))
	pseudo = append(pseudo, lb[:]...)
	pseudo = append(pseudo, 0, 0, 0, protoUDP)
	pseudo = append(pseudo, udp...)
	return onesComplementChecksum(pseudo)
}

// buildNXDOMAINResponse crafts an NXDOMAIN reply for an outgoing UDP
// DNS query. ok=false means "cannot build" — the caller must Drop.
func buildNXDOMAINResponse(orig []byte, pi pktInfo) ([]byte, bool) {
	if !pi.udp || (pi.dstPort != 53 && pi.dstPort != 5353) || len(pi.payload) < 12 { // r49 alt DNS port
		return nil, false
	}
	msg := pi.payload
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	qlen, ok := dnsQuestionLen(msg, qd)
	if !ok {
		return nil, false
	}
	dnsLen := 12 + qlen
	// DNS response: same ID, QR=1, copy RD + opcode, RA=1, RCODE=3.
	respDNS := make([]byte, dnsLen)
	copy(respDNS[0:2], msg[0:2])
	flags := uint16(0x8000) | (binary.BigEndian.Uint16(msg[2:4]) & 0x0100) |
		(uint16(binary.BigEndian.Uint16(msg[2:4])) & 0x7800) | 0x0080 | 0x0003
	binary.BigEndian.PutUint16(respDNS[2:4], flags)
	binary.BigEndian.PutUint16(respDNS[4:6], uint16(qd))
	binary.BigEndian.PutUint16(respDNS[6:8], 0)
	binary.BigEndian.PutUint16(respDNS[8:10], 0)
	binary.BigEndian.PutUint16(respDNS[10:12], 0)
	copy(respDNS[12:], msg[12:12+qlen])

	udpLen := 8 + dnsLen
	udp := make([]byte, udpLen)
	binary.BigEndian.PutUint16(udp[0:2], pi.dstPort) // r49: answer from the queried port (53/5353)
	binary.BigEndian.PutUint16(udp[2:4], pi.srcPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	binary.BigEndian.PutUint16(udp[6:8], 0)
	copy(udp[8:], respDNS)

	switch pi.family {
	case 4:
		if len(orig) < 20 {
			return nil, false
		}
		pkt := make([]byte, 20+udpLen)
		pkt[0] = 0x45
		pkt[1] = orig[1] // TOS
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		copy(pkt[4:6], orig[4:6])                    // ID
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
		pkt[8] = 64
		pkt[9] = protoUDP
		// checksum field zero while computing
		copy(pkt[12:16], pi.dst.To4())
		copy(pkt[16:20], pi.src.To4())
		binary.BigEndian.PutUint16(pkt[10:12], onesComplementChecksum(pkt[:20]))
		copy(pkt[20:], udp)
		// IPv4 UDP checksum is optional; 0 is accepted.
		return pkt, true
	case 6:
		pkt := make([]byte, 40+udpLen)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
		pkt[6] = protoUDP
		pkt[7] = 64
		copy(pkt[8:24], pi.dst.To16())
		copy(pkt[24:40], pi.src.To16())
		copy(pkt[40:], udp)
		cs := udpChecksumIPv6(pi.dst, pi.src, pkt[40:])
		if cs == 0 {
			cs = 0xFFFF
		}
		binary.BigEndian.PutUint16(pkt[40+6:40+8], cs)
		return pkt, true
	}
	return nil, false
}
