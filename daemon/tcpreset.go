package main

import (
	"encoding/binary"
	"net"
)

// TCP RST fast fail (v1.3.0, §8): a blocked TCP DNS query cannot be
// answered NXDOMAIN (that needs seq/ack tracking), but a reset makes
// the resolver fail immediately instead of waiting out a ~5s timeout.
// ok=false means "cannot build" — the caller must Drop.
//
// The reset swaps src/dst (IP + TCP ports), sets flags RST|ACK,
// seq = incoming ack, ack = incoming seq + TCP payload length (+1 if
// SYN or FIN, per RFC 793). IP/TCP checksums are recomputed. Only a
// 20-byte header is built (no options are copied).
//
// This could not be verified end-to-end in the build VM (no Android
// kernel / NFQUEUE there): the packet construction is unit-tested in
// tcpreset_test.go, but the on-device check is "blocked TCP query
// fails instantly with connection reset" after flashing 1.3.0.
func buildTCPReset(orig []byte, pi pktInfo) ([]byte, bool) {
	if !pi.tcp {
		return nil, false
	}
	// Locate the TCP header in the original packet.
	var ipLen int
	switch pi.family {
	case 4:
		if len(orig) < 20 {
			return nil, false
		}
		ipLen = int(orig[0]&0x0f) * 4
		if ipLen < 20 || len(orig) < ipLen+20 {
			return nil, false
		}
	case 6:
		if len(orig) < 40 {
			return nil, false
		}
		ipLen = 40
		if len(orig) < ipLen+20 {
			return nil, false
		}
	default:
		return nil, false
	}
	tcp := orig[ipLen:]
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || len(tcp) < doff {
		return nil, false
	}
	seq := binary.BigEndian.Uint32(tcp[4:8])
	ack := binary.BigEndian.Uint32(tcp[8:12])
	flags := tcp[13]
	payloadLen := len(tcp) - doff
	// RST ack covers the incoming sequence space: seq + payload,
	// plus one for each of SYN/FIN.
	rstAck := seq + uint32(payloadLen)
	if flags&0x02 != 0 || flags&0x01 != 0 {
		rstAck++
	}
	rst := make([]byte, 20)
	binary.BigEndian.PutUint16(rst[0:2], pi.dstPort)
	binary.BigEndian.PutUint16(rst[2:4], pi.srcPort)
	binary.BigEndian.PutUint32(rst[4:8], ack)
	binary.BigEndian.PutUint32(rst[8:12], rstAck)
	rst[12] = 5 << 4
	rst[13] = 0x14                            // RST|ACK
	binary.BigEndian.PutUint16(rst[14:16], 0) // window: no receive window
	// Checksum field stays zero while computing (below).

	switch pi.family {
	case 4:
		pkt := make([]byte, 20+20)
		pkt[0] = 0x45
		pkt[1] = orig[1] // TOS
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		copy(pkt[4:6], orig[4:6])                    // ID
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
		pkt[8] = 64
		pkt[9] = protoTCP
		copy(pkt[12:16], pi.dst.To4())
		copy(pkt[16:20], pi.src.To4())
		binary.BigEndian.PutUint16(pkt[10:12], onesComplementChecksum(pkt[:20]))
		copy(pkt[20:], rst)
		cs := tcpChecksum(pi.dst, pi.src, 4, pkt[20:])
		if cs == 0 {
			cs = 0xFFFF
		}
		binary.BigEndian.PutUint16(pkt[20+16:20+18], cs)
		return pkt, true
	case 6:
		pkt := make([]byte, 40+20)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(20))
		pkt[6] = protoTCP
		pkt[7] = 64
		copy(pkt[8:24], pi.dst.To16())
		copy(pkt[24:40], pi.src.To16())
		copy(pkt[40:], rst)
		cs := tcpChecksum(pi.dst, pi.src, 6, pkt[40:])
		if cs == 0 {
			cs = 0xFFFF
		}
		binary.BigEndian.PutUint16(pkt[40+16:40+18], cs)
		return pkt, true
	}
	return nil, false
}

// tcpChecksum computes the TCP checksum over the pseudo-header +
// segment (src/dst are the packet's source/destination). A zero
// result is transmitted as 0xFFFF: a zero checksum field means "no
// checksum" for TCP and must never be sent. When verifying a received
// packet, a correct checksum makes this return 0.
func tcpChecksum(src, dst net.IP, family int, tcp []byte) uint16 {
	var pseudo []byte
	if family == 6 {
		pseudo = make([]byte, 0, 40+len(tcp))
		pseudo = append(pseudo, src.To16()...)
		pseudo = append(pseudo, dst.To16()...)
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(tcp)))
		pseudo = append(pseudo, lb[:]...)
		pseudo = append(pseudo, 0, 0, 0, protoTCP)
	} else {
		pseudo = make([]byte, 0, 12+len(tcp))
		pseudo = append(pseudo, src.To4()...)
		pseudo = append(pseudo, dst.To4()...)
		pseudo = append(pseudo, 0, protoTCP)
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(tcp)))
		pseudo = append(pseudo, lb[:]...)
	}
	pseudo = append(pseudo, tcp...)
	return onesComplementChecksum(pseudo)
}
