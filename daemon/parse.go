package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
)

// pktInfo is the minimal L3/L4 view of one queued packet.
type pktInfo struct {
	family  int // 4 or 6
	proto   uint8
	src     net.IP
	dst     net.IP
	srcPort uint16
	dstPort uint16
	seq     uint32 // TCP sequence number of the first payload byte (0 for UDP)
	payload []byte // L4 payload (after TCP/UDP header)
	tcp     bool
	udp     bool
	// frag (r49): IP fragmentation in play (v4 MF / v6 Fragment
	// header with M=1 on the first fragment). Only the first
	// fragment carries the L4 header and matches the queue rules,
	// so a fragmented ClientHello can never be reassembled here:
	// callers must not pin an allow verdict / connmark on it, or
	// every later segment of the flow skips judging entirely.
	frag bool
}

const (
	protoTCP = 6
	protoUDP = 17
)

// parsePacket decodes an IPv4/IPv6 packet as delivered by NFQUEUE.
// ok=false means "cannot parse" and callers must ACCEPT.
func parsePacket(p []byte) (pktInfo, bool) {
	var pi pktInfo
	if len(p) < 1 {
		return pi, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return pi, false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return pi, false
		}
		total := int(binary.BigEndian.Uint16(p[2:4]))
		// fix54r3: a non-zero total length smaller than the header
		// (total < ihl, hence also total < 20) or larger than the
		// captured packet is malformed. Reject it before slicing:
		// truncating to p[:total] first made p[16:20] / p[ihl:]
		// panic on e.g. total=10, ihl=20. total == 0 keeps the
		// previous behaviour (use the captured length).
		if total > 0 && (total < ihl || total > len(p)) {
			return pi, false
		}
		if total > 0 && total < len(p) {
			p = p[:total]
		}
		pi.family = 4
		pi.proto = p[9]
		pi.src = net.IP(p[12:16])
		pi.dst = net.IP(p[16:20])
		// r49: fragmentation. A non-first fragment has no L4
		// header — parsing its payload as TCP/UDP would judge
		// garbage bytes as ports/SNI. Fail open (ok=false); the
		// dport queue rules do not match it anyway. A first
		// fragment parses, but is flagged so undecided verdicts
		// are not pinned (see pktInfo.frag).
		fragField := binary.BigEndian.Uint16(p[6:8])
		if fragField&0x1fff != 0 {
			return pi, false
		}
		pi.frag = fragField&0x2000 != 0
		return parseTransport(&pi, p[ihl:])
	case 6:
		if len(p) < 40 {
			return pi, false
		}
		pi.family = 6
		pi.proto = p[6]
		pi.src = net.IP(p[8:24])
		pi.dst = net.IP(p[24:40])
		plen := int(binary.BigEndian.Uint16(p[4:6]))
		body := p[40:]
		if plen > 0 && plen < len(body) {
			body = body[:plen]
		}
		// Walk IPv6 extension headers (Hop-by-Hop / Routing / Dest
		// Options / AH / Fragment) to reach TCP/UDP. ESP (50)
		// cannot be parsed: fail open, as before. r49: a first
		// Fragment (offset 0) is walked through and flagged; a
		// non-first fragment has no L4 header, fail open.
		off := 0
		proto := pi.proto
		for proto != protoTCP && proto != protoUDP {
			switch proto {
			case 44: // Fragment: next(1) reserved(1) offset/M(2) id(4)
				if off+8 > len(body) {
					return pi, false
				}
				fragField := binary.BigEndian.Uint16(body[off+2 : off+4])
				if fragField>>3 != 0 {
					return pi, false // non-first fragment
				}
				pi.frag = fragField&0x1 != 0
				proto = body[off]
				off += 8
			case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
				if off+2 > len(body) {
					return pi, false
				}
				hlen := (int(body[off+1]) + 1) * 8
				if hlen < 8 || off+hlen > len(body) {
					return pi, false
				}
				proto = body[off]
				off += hlen
			case 51: // Authentication Header: (len+2)*4
				if off+2 > len(body) {
					return pi, false
				}
				hlen := (int(body[off+1]) + 2) * 4
				if hlen < 8 || off+hlen > len(body) {
					return pi, false
				}
				proto = body[off]
				off += hlen
			default:
				return pi, false
			}
		}
		pi.proto = proto
		return parseTransport(&pi, body[off:])
	}
	return pi, false
}

func parseTransport(pi *pktInfo, t []byte) (pktInfo, bool) {
	switch pi.proto {
	case protoUDP:
		if len(t) < 8 {
			return *pi, false
		}
		pi.udp = true
		pi.srcPort = binary.BigEndian.Uint16(t[0:2])
		pi.dstPort = binary.BigEndian.Uint16(t[2:4])
		pi.payload = t[8:]
		return *pi, true
	case protoTCP:
		if len(t) < 20 {
			return *pi, false
		}
		pi.tcp = true
		pi.srcPort = binary.BigEndian.Uint16(t[0:2])
		pi.dstPort = binary.BigEndian.Uint16(t[2:4])
		// seq is the sequence number of the first byte in pi.payload;
		// the probe buffer uses it to drop retransmitted bytes.
		pi.seq = binary.BigEndian.Uint32(t[4:8])
		doff := int(t[12]>>4) * 4
		if doff < 20 || len(t) < doff {
			return *pi, false
		}
		pi.payload = t[doff:]
		return *pi, true
	}
	return *pi, false
}

// parseDNSQueryName extracts the first QNAME from a DNS message.
// For TCP transport the 2-byte length prefix must already be stripped by the caller.
func parseDNSQueryName(msg []byte) (string, bool) {
	names, ok := parseDNSQueryNames(msg)
	if !ok || len(names) == 0 {
		return "", false
	}
	return names[0], true
}

// dnsLabelClass classifies one QNAME byte for the r50 fast scan:
// 0 = already-normalised [a-z0-9-_], 1 = uppercase (lowercase it),
// 2 = dot byte inside a label (empty-label check applies),
// 3 = '*' (only as a whole leading "*." wildcard label, r50),
// 4 = invalid.
var dnsLabelClass [256]uint8

func init() {
	for i := range dnsLabelClass {
		dnsLabelClass[i] = 4
	}
	for c := byte('a'); c <= 'z'; c++ {
		dnsLabelClass[c] = 0
	}
	for c := byte('0'); c <= '9'; c++ {
		dnsLabelClass[c] = 0
	}
	dnsLabelClass['-'] = 0
	dnsLabelClass['_'] = 0
	for c := byte('A'); c <= 'Z'; c++ {
		dnsLabelClass[c] = 1
	}
	dnsLabelClass['.'] = 2
	dnsLabelClass['*'] = 3
}

// parseDNSQueryNames extracts every QNAME in a DNS message (QDCOUNT
// questions). fix54r37: questions are judged independently — a
// structurally parseable but invalid question (bad chars, empty
// labels) is skipped and later questions are still returned, instead
// of one illegal first question letting the whole packet through.
// A structurally broken question (truncation / label >63) cannot be
// resynchronised, so parsing stops there but names already
// collected are kept. ok reports at least one usable name was found.
//
// r50 additions, all judge-more / fail-open-preserving:
//   - QDCOUNT cap 16 -> 64 (the 17th question was a free pass).
//   - Compression pointers in QNAME are followed (bounded jumps,
//     loop-safe): some stacks accept them in the question section,
//     and a pointer to a name parked in the additional section
//     previously read as "broken, accept everything".
//   - A leading "*." wildcard label is kept ("*.ads.example.com"
//     resolves through the wildcard; Blocked strips "*."), instead
//     of the '*' byte invalidating the whole question.
//   - A name whose labels are complete but whose QTYPE/QCLASS tail
//     is truncated (IP-fragmented first fragment) is still
//     returned: dropping that packet stops reassembly, while
//     discarding the name let the reassembled query through.
func parseDNSQueryNames(msg []byte) ([]string, bool) {
	var names []string
	parseDNSQueryNamesEach(msg, func(name string) bool {
		names = append(names, name)
		return true
	})
	return names, len(names) > 0
}

// parseDNSQueryNamesEach is parseDNSQueryNames without the slice
// allocation (r50): fn is called per usable name and may return
// false to stop early (a blocked name needs no further parsing).
// The DNS handler is the hot caller; the slice form stays for
// tests and one-off callers.
func parseDNSQueryNamesEach(msg []byte, fn func(name string) bool) {
	if len(msg) < 12 {
		return
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	if qd < 1 {
		return
	}
	if qd > 64 {
		qd = 64 // judge the first 64; a huge QDCOUNT is malformed anyway
	}
	off := 12
	// r47: build each name in one stack buffer, lowercasing and
	// validating as labels are copied. r50: a label that is
	// already lowercase-valid is memcpy'd after a class-table
	// scan instead of a per-byte branch chain; only labels with
	// uppercase/dot/star bytes take the transform loop.
	var buf [253]byte
	for qi := 0; qi < qd; qi++ {
		n := 0 // bytes in buf for this question
		labels := 0
		valid := true
		dotInLabel := false
		starBad := false
		broken := false
		next := -1 // offset after the question name (set at a pointer)
		pos := off
		jumps := 0
		for {
			if pos >= len(msg) {
				broken = true
				break
			}
			l := int(msg[pos])
			pos++
			if l == 0 {
				break
			}
			if l >= 0xc0 { // compression pointer (r50)
				if pos >= len(msg) || jumps >= 8 {
					broken = true
					break
				}
				ptr := (l&0x3f)<<8 | int(msg[pos])
				pos++
				if next < 0 {
					next = pos
				}
				if ptr >= len(msg) {
					broken = true
					break
				}
				pos = ptr
				jumps++
				continue
			}
			if l > 63 || pos+l > len(msg) {
				broken = true // truncation / reserved label types
				break
			}
			labels++
			if labels > 32 {
				broken = true
				break
			}
			if valid {
				if n > 0 {
					if n+1+l > len(buf) {
						valid = false
					} else {
						buf[n] = '.'
						n++
					}
				}
				if valid && n+l > len(buf) {
					valid = false
				}
				if valid {
					// r50 single pass over the label with the
					// class table (clean bytes store as-is).
					for _, c := range msg[pos : pos+l] {
						switch dnsLabelClass[c] {
						case 0:
						case 1:
							c += 'a' - 'A'
						case 2:
							dotInLabel = true
						case 3:
							// '*' only as the whole first label.
							if labels != 1 || l != 1 {
								starBad = true
							}
						default:
							valid = false
						}
						if !valid {
							break
						}
						buf[n] = c
						n++
					}
				}
			}
			pos += l
		}
		if next >= 0 {
			off = next
		} else {
			off = pos
		}
		if broken {
			break
		}
		usable := labels > 0 && valid && !starBad && n > 0 &&
			!(dotInLabel && (buf[0] == '.' || buf[n-1] == '.' || bytes.Contains(buf[:n], []byte(".."))))
		// Skip QTYPE (2) + QCLASS (2) before the next question.
		// r50: a missing tail no longer discards a complete name
		// (fragmented first fragment); it just ends parsing.
		tailOK := off+4 <= len(msg)
		if tailOK {
			off += 4
		}
		if usable {
			if !fn(string(buf[:n])) {
				return
			}
		}
		if !tailOK {
			break
		}
	}
}

// validParsedName sanity-checks a name extracted from a packet before it
// is matched against the lists or written into a stats/log file. Wire
// labels can carry arbitrary bytes (spaces, even newlines); an unchecked
// name could forge extra lines in the "domain count time" stats files.
// Real hostnames (punycode included) are letters/digits/hyphen plus dot
// and underscore separators, at most 253 chars, with no empty labels.
func validParsedName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".") && !strings.Contains(name, "..")
}

// stripTCPFrame removes the RFC 7766 2-byte length prefix of DNS-over-TCP.
func stripTCPFrame(b []byte) []byte {
	frames := splitTCPFrames(b)
	if len(frames) > 0 {
		return frames[0]
	}
	return b
}

// splitTCPFrames splits a DNS-over-TCP payload into its length-
// prefixed frames (fix54r37): a pipelined second query in the same
// packet used to slip through unjudged. An incomplete trailing frame
// (stream split across packets) is dropped — it cannot be judged
// whole here; a payload with no complete frame yields nil.
func splitTCPFrames(b []byte) [][]byte {
	var frames [][]byte
	for len(b) >= 2 {
		n := int(binary.BigEndian.Uint16(b[0:2]))
		if n == 0 || n > len(b)-2 {
			break
		}
		frames = append(frames, b[2:2+n])
		b = b[2+n:]
		if len(frames) >= 16 {
			break
		}
	}
	return frames
}

// sniState is the tri-state result of ClientHello parsing (fix54r37).
type sniState int

const (
	sniNeedMore sniState = iota // incomplete record/handshake: wait for more bytes
	sniNone                     // complete ClientHello (or non-TLS) with no usable SNI
	sniFound                    // server_name extracted
	// fix54r46: encrypted_client_hello extension (0xfe0d) present.
	// The outer server_name is only the public name — judging or
	// learning it mis-attributes the flow (a blocked public name
	// kills unrelated ECH sites; an allowed one whitewashes the
	// IP). Callers must not judge/learn it; IP fallback decides.
	sniECH
)

// echExtensionType is TLS encrypted_client_hello (RFC 9849).
const echExtensionType = 0xfe0d

// parseTLSServerName extracts the SNI from a TLS ClientHello that is fully
// contained in b. Incomplete records report ok=false so callers ACCEPT.
func parseTLSServerName(b []byte) (string, bool) {
	name, st := parseTLSServerNameState(b)
	return name, st == sniFound
}

// parseTLSServerNameState distinguishes "not enough bytes yet" from
// "complete hello, definitively no SNI" (ECH outer hello, no
// server_name extension, malformed-but-complete). The old boolean
// conflated them, so an ECH flow was buffered packet by packet up to
// the 8KB probe cap before the IP fallback ever ran. Handshake bytes
// are reassembled across TLS records, so a hello split over records
// (not just TCP segments) also parses.
func parseTLSServerNameState(b []byte) (string, sniState) {
	name, _, st := parseTLSServerNamesState(b)
	return name, st
}

// parseTLSServerNamesState is parseTLSServerNameState plus every
// additional distinct server_name candidate (r49 parser-differential
// guard: duplicate server_name extensions / multiple host_name
// entries are illegal TLS, but stacks disagree on first-vs-last —
// judging only one lets the other through. Callers block when ANY
// candidate is blocked; extra is nil on the normal single-name path,
// so the hot path allocates nothing new).
func parseTLSServerNamesState(b []byte) (string, []string, sniState) {
	if len(b) < 5 {
		if len(b) == 0 || b[0] == 0x16 {
			return "", nil, sniNeedMore
		}
		return "", nil, sniNone
	}
	if b[0] != 0x16 {
		return "", nil, sniNone
	}
	// Fast path: whole handshake in the first record (the norm) —
	// slice it, no copy. Only multi-record hellos pay for assembly.
	if recLen := int(binary.BigEndian.Uint16(b[3:5])); recLen <= 18432 && len(b)-5 >= recLen && recLen >= 4 {
		total := 4 + (int(b[6])<<16 | int(b[7])<<8 | int(b[8]))
		if total <= recLen {
			name, extra, st := parseClientHelloSNIs(b[5 : 5+total])
			// r50: a second complete ClientHello record in the
			// same flight (renegotiation-shaped / parser
			// differential) contributes its candidates too;
			// judging only the first let the second name ride.
			rest := b[5+recLen:]
			for len(rest) >= 5 && rest[0] == 0x16 {
				rl := int(binary.BigEndian.Uint16(rest[3:5]))
				if rl > 18432 || len(rest)-5 < rl || rl < 4 {
					break
				}
				t2 := 4 + (int(rest[6])<<16 | int(rest[7])<<8 | int(rest[8]))
				if t2 > rl {
					break
				}
				n2, ex2, st2 := parseClientHelloSNIs(rest[5 : 5+t2])
				if st2 == sniECH && st != sniECH {
					// ECH anywhere: outer names are block-only.
					st = sniECH
				}
				name, extra = addCandidate(name, extra, n2)
				for _, e := range ex2 {
					name, extra = addCandidate(name, extra, e)
				}
				if st == sniNone && name != "" {
					st = sniFound
				}
				rest = rest[5+rl:]
			}
			return name, extra, st
		}
	}
	// Reassemble the handshake payload across records.
	var hs []byte
	for len(b) >= 5 {
		// r49: a TLS 1.3 middlebox-compat ChangeCipherSpec record
		// (0x14, 1 byte) interleaved between ClientHello fragments
		// used to end reassembly as sniNone (allow pin). Skip it;
		// it carries no handshake bytes.
		if b[0] == 0x14 {
			recLen := int(binary.BigEndian.Uint16(b[3:5]))
			if recLen > 18432 {
				return "", nil, sniNone
			}
			if len(b)-5 < recLen {
				return "", nil, sniNeedMore
			}
			b = b[5+recLen:]
			continue
		}
		if b[0] != 0x16 {
			return "", nil, sniNone
		}
		recLen := int(binary.BigEndian.Uint16(b[3:5]))
		if recLen > 18432 {
			return "", nil, sniNone
		}
		if len(b)-5 < recLen {
			return "", nil, sniNeedMore
		}
		hs = append(hs, b[5:5+recLen]...)
		b = b[5+recLen:]
		if len(hs) >= 4 {
			total := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if total > 65536 {
				return "", nil, sniNone
			}
			if len(hs) >= total {
				hs = hs[:total]
				break
			}
		}
		if len(b) == 0 {
			return "", nil, sniNeedMore
		}
	}
	if len(hs) < 4 {
		return "", nil, sniNeedMore
	}
	total := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
	if len(hs) < total {
		return "", nil, sniNeedMore
	}
	return parseClientHelloSNIs(hs[:total])
}

// parseClientHelloSNI parses a complete ClientHello handshake message.
func parseClientHelloSNI(b []byte) (string, sniState) {
	name, _, st := parseClientHelloSNIs(b)
	return name, st
}

// parseClientHelloSNIs is parseClientHelloSNI plus additional
// distinct server_name candidates (r49, see parseTLSServerNamesState).
func parseClientHelloSNIs(b []byte) (string, []string, sniState) {
	// Handshake: type(1) length(3) version(2) random(32). From here
	// the hello is complete, so every structural failure is sniNone,
	// never needMore.
	if len(b) < 4+2+32 || b[0] != 0x01 {
		return "", nil, sniNone
	}
	off := 4 + 2 + 32
	if off+1 > len(b) {
		return "", nil, sniNone
	}
	sidLen := int(b[off])
	off += 1 + sidLen
	if off+2 > len(b) {
		return "", nil, sniNone
	}
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2 + csLen
	if off+1 > len(b) {
		return "", nil, sniNone
	}
	cmLen := int(b[off])
	off += 1 + cmLen
	if off+2 > len(b) {
		return "", nil, sniNone
	}
	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	end := off + extTotal
	if end > len(b) {
		// r49: extension block claims more than the (complete)
		// handshake holds. The old code returned sniNone even
		// when a whole server_name extension sat inside the
		// bytes present. Clamp and scan what is there; a name
		// fully inside is judged, a truncated one is not.
		end = len(b)
	}
	// fix54r46: scan ALL extensions — ECH (0xfe0d) may come after
	// server_name, and its presence invalidates the outer name.
	name := ""
	var extra []string
	ech := false
	for off+4 <= end {
		etype := binary.BigEndian.Uint16(b[off : off+2])
		elen := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if off+elen > end {
			break // r48: malformed tail must not discard a name already read
		}
		switch etype {
		case echExtensionType:
			ech = true // r48: keep scanning; outer name returned for block-only judging
		case 0: // server_name
			n, ex := parseServerNameListAll(b[off : off+elen])
			name, extra = addCandidate(name, extra, n)
			for _, e := range ex {
				name, extra = addCandidate(name, extra, e)
			}
		}
		off += elen
	}
	if ech {
		// r48 GREASE ECH: without ECH config clients send a GREASE
		// extension and the outer name IS the real name. Return it
		// with sniECH so callers judge block-only (never allow/learn
		// on it; unblocked still goes to IP fallback).
		return name, extra, sniECH
	}
	if name != "" {
		return name, extra, sniFound
	}
	return "", nil, sniNone // complete hello, no SNI (IP literal / ...)
}

// addCandidate folds n into (first, extra), dropping duplicates and
// capping the candidate count (a hello stuffed with server_name
// extensions must not turn judging into a list-scan amplifier).
func addCandidate(first string, extra []string, n string) (string, []string) {
	if n == "" || n == first {
		return first, extra
	}
	if first == "" {
		return n, extra
	}
	for _, e := range extra {
		if e == n {
			return first, extra
		}
	}
	if len(extra) >= 7 {
		return first, extra
	}
	return first, append(extra, n)
}

func parseServerNameList(b []byte) (string, bool) {
	name, _ := parseServerNameListAll(b)
	return name, name != ""
}

// parseServerNameListAll returns every valid host_name entry in a
// server_name extension (r49: the old parser returned the first and,
// worse, an invalid first entry hid a valid later one).
func parseServerNameListAll(b []byte) (string, []string) {
	// list length(2), then entries: type(1) name length(2) name
	if len(b) < 2 {
		return "", nil
	}
	listLen := int(binary.BigEndian.Uint16(b[0:2]))
	b = b[2:]
	if listLen < len(b) {
		b = b[:listLen]
	}
	first := ""
	var extra []string
	for len(b) >= 3 {
		ntype := b[0]
		nlen := int(binary.BigEndian.Uint16(b[1:3]))
		b = b[3:]
		if nlen > len(b) {
			break
		}
		if ntype == 0 {
			// r50: byte-clean in a stack buffer (the old
			// ToLower(string(...)) allocated twice per name),
			// and normalise the differentials some stacks
			// route by: root trailing dots (r46), a leading
			// "*." and a ":port" suffix — all three used to
			// make the candidate unusable and unjudged.
			if name, ok := cleanSNIName(b[:nlen]); ok {
				first, extra = addCandidate(first, extra, name)
				if len(extra) >= 7 {
					break
				}
			}
		}
		b = b[nlen:]
	}
	return first, extra
}

// cleanSNIName normalises one server_name entry: lowercases,
// strips a leading "*.", a ":digits" port suffix and root trailing
// dots, validates. One allocation (the returned string).
func cleanSNIName(v []byte) (string, bool) {
	if len(v) >= 2 && v[0] == '*' && v[1] == '.' {
		v = v[2:]
	}
	// ":port" suffix (digits only, not inside a bracketed literal).
	if i := bytes.LastIndexByte(v, ':'); i > 0 && bytes.IndexByte(v, ']') < 0 {
		digits := i+1 < len(v)
		for _, c := range v[i+1:] {
			if c < '0' || c > '9' {
				digits = false
				break
			}
		}
		if digits {
			v = v[:i]
		}
	}
	for len(v) > 0 && v[len(v)-1] == '.' {
		v = v[:len(v)-1]
	}
	if len(v) == 0 || len(v) > 253 {
		return "", false
	}
	var buf [253]byte
	prevDot := true // leading dot is an empty label
	for i, c := range v {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return "", false
		}
		if c == '.' && prevDot {
			return "", false // empty label
		}
		prevDot = c == '.'
		buf[i] = c
	}
	if prevDot {
		return "", false
	}
	return string(buf[:len(v)]), true
}

// httpHostState is the tri-state result of HTTP Host parsing (r47),
// mirroring sniState: a request whose headers are split across TCP
// segments used to fail parseHTTPHost on the first packet and the
// flow was cached allow (+connmark) for 120s — Host in segment two
// was never judged. httpNeedMore buffers like a split ClientHello.
type httpHostState int

const (
	httpNone     httpHostState = iota // not HTTP, or complete headers with no usable host
	httpNeedMore                      // looks like HTTP, headers incomplete, no Host yet
	httpFound
)

// r50: +WebDAV / extension methods an ad SDK or HTTPDNS client may
// use; an unknown method read as not-HTTP and pinned allow. Hot
// methods stay first for the linear scan.
var httpMethods = []string{"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
	"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "QUERY", "NOTIFY", "SUBSCRIBE", "POLL"}

// parseHTTPHost extracts the Host header (without port) from an HTTP request
// whose headers are contained in b.
func parseHTTPHost(b []byte) (string, bool) {
	name, st := parseHTTPHostState(b)
	return name, st == httpFound
}

// parseHTTPHostState parses b as the start of an HTTP request.
func parseHTTPHostState(b []byte) (string, httpHostState) {
	name, _, st := parseHTTPHostsState(b)
	if st != httpFound {
		return "", st
	}
	return name, st
}

// parseHTTPHostsState is parseHTTPHostState plus additional distinct
// host candidates (r49 parser-differential guard). Byte-based (r47).
// Candidates, in order: the request-target authority (CONNECT
// authority-form / absolute-form — a proxy routes by it and RFC 9112
// says Host must be ignored when absolute-form is present), then
// every Host header (duplicates are illegal; stacks disagree on
// first-vs-last). The old parser judged exactly one of these —
// Host if present, else the target — so a request carrying an
// allowed Host and a blocked absolute-form authority (or the
// reverse, or duplicate Hosts) slipped the blocked name through.
// Callers block when ANY candidate is blocked. Judging now waits
// for the header block to complete (usually the same packet) so a
// duplicate Host in the next segment cannot hide; the 8KB cap
// still forces a decision on what was collected.
//
// r50 differentials: TAB as request-line separator, whitespace
// before the Host colon ("Host : x"), obs-fold continuation of a
// Host header, longer absolute-form schemes ("websocket://..."),
// and pipelined requests in the same buffer (a second request
// behind an allowed first one; Content-Length bodies are skipped,
// chunked bodies are not scanned). Pipelined requests must carry
// an HTTP/ version token, so an upload body that merely starts
// with "GET " is not judged as a request.
func parseHTTPHostsState(b []byte) (string, []string, httpHostState) {
	const maxHead = 8192
	truncated := len(b) > maxHead
	if truncated {
		b = b[:maxHead]
	}
	first := ""
	var extra []string
	for req := 0; req < 4; req++ {
		// Request line: METHOD SP/HT target [SP/HT HTTP/x.y]
		sp := -1
		for i := 0; i < len(b) && i < 32; i++ {
			if b[i] == ' ' || b[i] == '\t' {
				sp = i
				break
			}
			if b[i] == '\n' {
				break
			}
		}
		if sp <= 0 {
			if req == 0 && !truncated && looksHTTPPrefix(b) {
				return "", nil, httpNeedMore
			}
			break
		}
		method := b[:sp]
		known := false
		switch string(method) { // exact hot methods, no alloc
		case "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE":
			known = true
		default:
			for _, m := range httpMethods {
				if equalFoldBytes(method, m) {
					known = true
					break
				}
			}
		}
		if !known {
			break
		}
		rest := b[sp:]
		for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			rest = rest[1:]
		}
		lineEnd := bytes.IndexByte(rest, '\n')
		sep := -1
		for i := 0; i < len(rest); i++ {
			if rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\n' {
				if rest[i] != '\n' {
					sep = i
				}
				break
			}
		}
		var target []byte
		switch {
		case sep >= 0 && (lineEnd < 0 || sep < lineEnd):
			target = rest[:sep]
			if req > 0 {
				// Pipelined: require the version token.
				ver := bytes.TrimLeft(rest[sep:], " \t")
				if lineEnd >= 0 {
					ver = ver[:bytes.IndexByte(ver, '\n')]
				}
				if !bytes.HasPrefix(bytes.TrimSuffix(ver, []byte("\r")), []byte("HTTP/")) {
					return first, extra, httpStateOf(first)
				}
			}
		case lineEnd >= 0 && req == 0:
			// r49: HTTP/0.9-style request line (no version).
			target = bytes.TrimSuffix(rest[:lineEnd], []byte("\r"))
		default:
			if req == 0 && !truncated {
				return "", nil, httpNeedMore // target still arriving
			}
			return first, extra, httpStateOf(first)
		}
		if lineEnd < 0 {
			if req == 0 && !truncated {
				return "", nil, httpNeedMore
			}
			return first, extra, httpStateOf(first)
		}
		// Request-target candidate first.
		if equalFoldBytes(method, "CONNECT") {
			if host, ok := cleanHTTPHost(target); ok {
				first, extra = addCandidate(first, extra, host)
			}
		} else if len(target) > 0 && target[0] != '/' {
			// Absolute-form only; origin-form ("/path") skips the scan.
			if i := bytes.Index(target, []byte("://")); i > 0 && i <= 16 && validScheme(target[:i]) {
				authority := target[i+3:]
				if j := bytes.IndexAny(authority, "/?#"); j >= 0 {
					authority = authority[:j]
				}
				if at := bytes.LastIndexByte(authority, '@'); at >= 0 {
					authority = authority[at+1:]
				}
				if host, ok := cleanHTTPHost(authority); ok {
					first, extra = addCandidate(first, extra, host)
				}
			}
		}
		// Header lines until the empty line; collect every Host.
		head := rest[lineEnd+1:]
		complete := false
		prevHost := false
		contentLen := -1
		chunked := false
		for len(head) > 0 {
			nl := bytes.IndexByte(head, '\n')
			var line []byte
			if nl < 0 {
				line, head = head, nil
			} else {
				line, head = head[:nl], head[nl+1:]
			}
			line = bytes.TrimSuffix(line, []byte("\r"))
			if len(line) == 0 {
				complete = true
				break
			}
			if line[0] == ' ' || line[0] == '\t' {
				// r50 obs-fold: a continuation of the Host
				// header carries the value some stacks route
				// by ("Host:\r\n ads.example.com").
				if prevHost {
					if host, ok := cleanHTTPHost(line); ok {
						first, extra = addCandidate(first, extra, host)
					}
				}
			} else if v, ok := hostHeaderValue(line); ok {
				prevHost = true
				if host, ok := cleanHTTPHost(v); ok {
					first, extra = addCandidate(first, extra, host)
				}
				// An unusable Host value no longer ends judging:
				// another candidate may still be the routed name.
			} else {
				prevHost = false
				if line[0] == 'c' || line[0] == 'C' {
					if v, ok := headerValue(line, "content-length"); ok {
						contentLen = atoiBytes(v)
					}
				} else if line[0] == 't' || line[0] == 'T' {
					if v, ok := headerValue(line, "transfer-encoding"); ok &&
						bytes.Contains(bytes.ToLower(v), []byte("chunked")) {
						chunked = true
					}
				}
			}
			if nl < 0 {
				break // partial last line, headers may continue
			}
		}
		if !complete {
			if req == 0 && !truncated {
				// Candidates collected so far ride along: the
				// caller waits for more segments normally, but
				// at its buffer cap it judges what was
				// collected instead of pinning allow.
				return first, extra, httpNeedMore
			}
			return first, extra, httpStateOf(first)
		}
		// Pipelined next request in the same buffer (r50).
		if chunked || len(head) == 0 {
			break
		}
		if contentLen > 0 {
			if contentLen >= len(head) {
				break // body fills the rest; next request is a later segment
			}
			head = head[contentLen:]
		}
		b = head
	}
	return first, extra, httpStateOf(first)
}

func httpStateOf(first string) httpHostState {
	if first != "" {
		return httpFound
	}
	return httpNone
}

// validScheme reports whether s is an RFC 3986 scheme.
func validScheme(s []byte) bool {
	if len(s) == 0 || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') {
		return false
	}
	for _, c := range s[1:] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// hostHeaderValue returns the value of a Host header line, allowing
// whitespace before the colon (r50: "Host : x" is rejected by the
// RFC but accepted by some origin stacks).
func hostHeaderValue(line []byte) ([]byte, bool) {
	if len(line) < 5 || (line[0] != 'H' && line[0] != 'h') || !equalFoldBytes(line[:4], "host") {
		return nil, false
	}
	rest := bytes.TrimLeft(line[4:], " \t")
	if len(rest) == 0 || rest[0] != ':' {
		return nil, false
	}
	return rest[1:], true
}

// headerValue returns the value of header name (lowercase) in line.
func headerValue(line []byte, name string) ([]byte, bool) {
	if len(line) <= len(name) || !equalFoldBytes(line[:len(name)], name) {
		return nil, false
	}
	rest := bytes.TrimLeft(line[len(name):], " \t")
	if len(rest) == 0 || rest[0] != ':' {
		return nil, false
	}
	return bytes.TrimSpace(rest[1:]), true
}

func atoiBytes(v []byte) int {
	n := 0
	if len(v) == 0 {
		return -1
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
		if n > 1<<30 {
			return -1
		}
	}
	return n
}

// equalFoldBytes is ASCII case-insensitive equality without the
// string conversion strings.EqualFold(string(b), s) allocates.
func equalFoldBytes(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c, d := b[i], s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if 'A' <= d && d <= 'Z' {
			d += 'a' - 'A'
		}
		if c != d {
			return false
		}
	}
	return true
}

// looksHTTPPrefix reports whether b could still grow into an HTTP
// request line (a method prefix, or method + partial target with
// no second space yet). Anything else is definitively not HTTP.
// r49: case-insensitive, matching parseHTTPHostsState.
func looksHTTPPrefix(b []byte) bool {
	if len(b) == 0 || len(b) > 8192 {
		return false
	}
	for _, m := range httpMethods {
		if len(b) <= len(m) && strings.EqualFold(string(b), m[:len(b)]) {
			return true
		}
		if len(b) > len(m) && (b[len(m)] == ' ' || b[len(m)] == '\t') && strings.EqualFold(string(b[:len(m)]), m) {
			return true
		}
	}
	return false
}

// cleanHTTPHost normalises a Host/authority value: trims space,
// strips :port (not inside [v6]), brackets and root trailing dots,
// lowercases, validates. Shared by the Host header and the r47
// request-target fallbacks so all three judge identically.
func cleanHTTPHost(v []byte) (string, bool) {
	// r49 byte-based: the old version allocated three strings
	// (TrimSpace/ToLower/TrimRight) per Host header.
	v = bytes.TrimSpace(v)
	if len(v) >= 2 && v[0] == '*' && v[1] == '.' { // r50 wildcard host
		v = v[2:]
	}
	// r49: userinfo-shaped Host ("x@ads.example.com") is invalid,
	// but stacks that split on '@' route by the part after it;
	// judge that part instead of declaring the host unusable.
	if at := bytes.LastIndexByte(v, '@'); at >= 0 {
		v = v[at+1:]
	}
	if i := bytes.LastIndexByte(v, ':'); i > 0 && bytes.IndexByte(v, ']') < 0 {
		v = v[:i]
	}
	v = bytes.Trim(v, "[]")
	v = bytes.TrimRight(v, ".") // fix54r46 尾点
	if len(v) == 0 || len(v) > 253 {
		return "", false
	}
	var buf [253]byte
	prevDot := true
	for i, c := range v {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return "", false
		}
		if c == '.' && prevDot {
			return "", false
		}
		prevDot = c == '.'
		buf[i] = c
	}
	if prevDot {
		return "", false
	}
	return string(buf[:len(v)]), true
}
