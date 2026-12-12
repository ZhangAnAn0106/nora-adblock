package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// ---- 假 DNS 服务器 ----

type fakeAnswer struct {
	IP  string
	TTL uint32
}

// handler 返回 rcode 与答案；delay 模拟慢上游。
type fakeHandler func(domain string, qtype uint16) (rcode int, answers []fakeAnswer, delay time.Duration)

// startFakeDNS 注入进程内假上游（见 dns.go exchangeFn 注释），
// 返回一个可写进 config 的假上游地址。响应仍走真实报文
// 构造 buildResponse + 解析 parseAnswers。
func startFakeDNS(t *testing.T, h fakeHandler) string {
	t.Helper()
	old := exchangeFn
	exchangeFn = func(upstream netip.AddrPort, domain string, qtype uint16, deadline time.Time) (dnsResponse, error) {
		rcode, answers, delay := h(domain, qtype)
		if delay > 0 {
			if wait := time.Until(deadline); delay > wait {
				if wait > 0 {
					time.Sleep(wait)
				}
				return dnsResponse{}, errTimeout
			}
			time.Sleep(delay)
		}
		id := newQueryID()
		query := buildQuery(id, domain, qtype)
		return parseAnswers(buildResponse(query, rcode, answers), id, domain, qtype)
	}
	t.Cleanup(func() { exchangeFn = old })
	return "127.0.0.1:5353"
}

func parseQuestion(query []byte) (string, uint16) {
	off := 12
	var labels []string
	for off < len(query) && query[off] != 0 {
		l := int(query[off])
		labels = append(labels, string(query[off+1:off+1+l]))
		off += 1 + l
	}
	off++
	qtype := binary.BigEndian.Uint16(query[off : off+2])
	return strings.Join(labels, "."), qtype
}

func buildResponse(query []byte, rcode int, answers []fakeAnswer) []byte {
	// 问题区原样拷贝
	qEnd := 12
	for query[qEnd] != 0 {
		qEnd += 1 + int(query[qEnd])
	}
	qEnd += 1 + 4
	resp := make([]byte, 0, 512)
	hdr := make([]byte, 12)
	copy(hdr[0:2], query[0:2])
	binary.BigEndian.PutUint16(hdr[2:4], uint16(0x8180|rcode))
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(answers)))
	resp = append(resp, hdr...)
	resp = append(resp, query[12:qEnd]...)
	// 答案 qtype 由 IP 家族决定
	for _, a := range answers {
		ip := netip.MustParseAddr(a.IP)
		resp = append(resp, 0xC0, 0x0C) // 压缩指针指向问题名
		var fixed [10]byte
		if ip.Is4() {
			binary.BigEndian.PutUint16(fixed[0:2], qtypeA)
			b := ip.As4()
			binary.BigEndian.PutUint16(fixed[2:4], qclassIN)
			binary.BigEndian.PutUint32(fixed[4:8], a.TTL)
			binary.BigEndian.PutUint16(fixed[8:10], 4)
			resp = append(resp, fixed[:]...)
			resp = append(resp, b[:]...)
		} else {
			binary.BigEndian.PutUint16(fixed[0:2], qtypeAAAA)
			b := ip.As16()
			binary.BigEndian.PutUint16(fixed[2:4], qclassIN)
			binary.BigEndian.PutUint32(fixed[4:8], a.TTL)
			binary.BigEndian.PutUint16(fixed[8:10], 16)
			resp = append(resp, fixed[:]...)
			resp = append(resp, b[:]...)
		}
	}
	return resp
}

// ---- 报文构造/解析 ----

func TestBuildQuery(t *testing.T) {
	q := buildQuery(0x1234, "ads.example.com", qtypeAAAA)
	if binary.BigEndian.Uint16(q[0:2]) != 0x1234 {
		t.Error("id")
	}
	if binary.BigEndian.Uint16(q[2:4]) != 0x0100 {
		t.Error("RD flag")
	}
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Error("qdcount")
	}
	domain, qtype := parseQuestion(q)
	if domain != "ads.example.com" || qtype != qtypeAAAA {
		t.Errorf("question = %s/%d", domain, qtype)
	}
	// fix54r37: EDNS0 OPT 在尾部（ARCOUNT=1, type41, UDP 4096）
	if binary.BigEndian.Uint16(q[10:12]) != 1 {
		t.Error("arcount want 1 (OPT)")
	}
	opt := q[len(q)-11:]
	if opt[0] != 0 || binary.BigEndian.Uint16(opt[1:3]) != 41 ||
		binary.BigEndian.Uint16(opt[3:5]) != 4096 {
		t.Errorf("OPT RR = %v", opt)
	}
}

func TestParseAnswersCNAMEAndCompression(t *testing.T) {
	// 手工拼：问题 example.com A；答案 CNAME + A(指针名) + AAAA(指针名)
	var msg []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0xabcd)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], 3)
	msg = append(msg, hdr...)
	msg = append(msg, 7)
	msg = append(msg, "example"...)
	msg = append(msg, 3)
	msg = append(msg, "com"...)
	msg = append(msg, 0, 0, 1, 0, 1)
	// CNAME 记录：name=指针，type=5，ttl=300，rdata=cdn.example.net
	cnameRdata := []byte{3, 'c', 'd', 'n', 0xC0, 0x0C}
	msg = append(msg, 0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 1, 0x2C,
		byte(len(cnameRdata)>>8), byte(len(cnameRdata)))
	msg = append(msg, cnameRdata...)
	// A 记录 ttl=60
	msg = append(msg, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
	// AAAA 记录 ttl=120
	ip6 := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946").As16()
	msg = append(msg, 0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 120, 0, 16)
	msg = append(msg, ip6[:]...)

	resp, err := parseAnswers(msg, 0xabcd, "example.com", qtypeA)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != 0 || len(resp.Answers) != 2 {
		t.Fatalf("resp = %+v, want 2 answers（CNAME 本身不收）", resp)
	}
	if resp.Answers[0].IP.String() != "93.184.216.34" || resp.Answers[0].TTL != 60 {
		t.Errorf("A answer = %+v", resp.Answers[0])
	}
	if resp.Answers[1].IP.String() != "2606:2800:220:1:248:1893:25c8:1946" || resp.Answers[1].TTL != 120 {
		t.Errorf("AAAA answer = %+v", resp.Answers[1])
	}
}

func TestParseAnswersRejects(t *testing.T) {
	if _, err := parseAnswers([]byte{1, 2, 3}, 1, "example.com", qtypeA); err == nil {
		t.Error("short response 应报错")
	}
	q := buildQuery(0x1111, "example.com", qtypeA)
	if _, err := parseAnswers(q, 0x2222, "example.com", qtypeA); err == nil {
		t.Error("id mismatch 应报错")
	}
	if _, err := parseAnswers(q, 0x1111, "example.com", qtypeA); err == nil {
		t.Error("非响应（QR=0）应报错")
	}
	// 截断的答案区
	resp := buildResponse(q, 0, []fakeAnswer{{IP: "1.2.3.4", TTL: 60}})
	if _, err := parseAnswers(resp[:len(resp)-2], 0x1111, "example.com", qtypeA); err == nil {
		t.Error("截断 rdata 应报错")
	}
}

func TestParseUpstream(t *testing.T) {
	ok := map[string]string{
		"223.5.5.5":        "223.5.5.5:53",
		"127.0.0.1:5353":   "127.0.0.1:5353",
		"::1":              "[::1]:53",
		"[2001:db8::1]:53": "[2001:db8::1]:53",
	}
	for in, want := range ok {
		got, err := parseUpstream(in)
		if err != nil || got.String() != want {
			t.Errorf("parseUpstream(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"notanip", "example.com", "1.2.3.4:0", "1.2.3.4:99999", "1.2.3.4:abc", ""} {
		if _, err := parseUpstream(in); err == nil {
			t.Errorf("parseUpstream(%q) 应报错", in)
		}
	}
	_, err := parseUpstream("notanip")
	if err == nil || err.Error() != `bad upstream "notanip"` {
		t.Errorf("bad upstream 错误文案 = %v", err)
	}
}

func TestValidDomain(t *testing.T) {
	for _, d := range []string{"example.com", "bad_domain", "com", "a-b_c.example.com"} {
		if !validDomain(d) {
			t.Errorf("validDomain(%q) = false, want true（原版宽容）", d)
		}
	}
	for _, d := range []string{"", ".example.com", "exa mple.com", "example..com",
		strings.Repeat("a", 64) + ".com", "exam ple.com", "例子.com"} {
		if validDomain(d) {
			t.Errorf("validDomain(%q) = true, want false", d)
		}
	}
}

// ---- queryDomain 集成 ----

func TestQueryDomainSuccessAndNoData(t *testing.T) {
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		switch domain {
		case "ads.example.com":
			if qtype == qtypeA {
				return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 60}}, 0
			}
			return 0, []fakeAnswer{{IP: "2606:2800::1", TTL: 120}}, 0
		case "nx.example.com":
			return 3, nil, 0
		default:
			return 0, nil, 0 // NODATA
		}
	})
	deadline := time.Now().Add(10 * time.Second)

	res := queryDomain([]string{up}, "ads.example.com", deadline)
	if res.Status != statusOK || len(res.Answers) != 2 {
		t.Fatalf("ads = %+v", res)
	}
	res = queryDomain([]string{up}, "nx.example.com", deadline)
	if res.Status != statusNoData || !errors.Is(res.Err, errNXDomain) {
		t.Errorf("nx = %+v", res)
	}
	res = queryDomain([]string{up}, "empty.example.com", deadline)
	if res.Status != statusNoData || !errors.Is(res.Err, errNoData) {
		t.Errorf("nodata = %+v", res)
	}
}

func TestQueryDomainFailover(t *testing.T) {
	good := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		if qtype == qtypeA {
			return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 60}}, 0
		}
		return 0, nil, 0
	})
	deadline := time.Now().Add(10 * time.Second)
	// 第一个上游坏写法、第二个可用 → 成功
	res := queryDomain([]string{"notanip", good}, "example.com", deadline)
	if res.Status != statusOK {
		t.Errorf("failover = %+v", res)
	}
	// 全部坏 → fail
	res = queryDomain([]string{"notanip"}, "example.com", deadline)
	if res.Status != statusFail {
		t.Errorf("all bad = %+v", res)
	}
	// 非法域名不发包直接 fail
	res = queryDomain([]string{good}, "exa mple.com", deadline)
	if res.Status != statusFail {
		t.Errorf("bad domain = %+v", res)
	}
}

func TestCheckUpstream(t *testing.T) {
	up := startFakeDNS(t, func(domain string, qtype uint16) (int, []fakeAnswer, time.Duration) {
		if qtype == qtypeA {
			return 0, []fakeAnswer{{IP: "93.184.216.34", TTL: 60}}, 0
		}
		return 0, []fakeAnswer{{IP: "2606:2800::1", TTL: 60}}, 0
	})
	ips, err := checkUpstream(up)
	if err != nil || len(ips) != 2 || ips[0].String() != "93.184.216.34" {
		t.Errorf("checkUpstream = %v, %v", ips, err)
	}
	if _, err := checkUpstream("notanip"); err == nil ||
		err.Error() != `bad upstream "notanip"` {
		t.Errorf("checkUpstream bad = %v", err)
	}
}
