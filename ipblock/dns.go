package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// 手写 UDP DNS（纯标准库，不用 net.Resolver：要指定上游、要拿到 TTL、
// 要区分 NXDOMAIN/NODATA 与网络失败）。

const (
	qtypeA    = 1
	qtypeAAAA = 28
	qclassIN  = 1

	// 单次 UDP 查询超时。实测 -check 超时 ms≈2000。
	queryTimeout = 2 * time.Second
)

var (
	errNXDomain  = errors.New("nxdomain")
	errNoData    = errors.New("nodata")
	errTimeout   = errors.New("timeout")
	errTruncated = errors.New("truncated response")
)

// parseUpstream 解析上游写法：裸 IP（端口默认 53）或 ip:port
// （IPv6 带端口须写 [::1]:53）。主机名不接受——原版实测
// upstream=notanip 时报 bad upstream "notanip"。
func parseUpstream(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	if ip, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(ip, 53), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			if port, err := strconv.Atoi(portStr); err == nil && port >= 1 && port <= 65535 {
				return netip.AddrPortFrom(ip, uint16(port)), nil
			}
		}
	}
	return netip.AddrPort{}, fmt.Errorf("bad upstream %q", s)
}

// validDomain 查询前的基本校验。保持原版宽容：bad_domain、com
// 这种照查（下划线、单标签都放行），只挡长度/字符明显非法的，
// 挡下的计 query_fail，不发包。
func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
				c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func newQueryID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint16(b[:])
	}
	return uint16(time.Now().UnixNano())
}

// buildQuery 构造一问的 DNS 查询报文（RD=1，QCLASS=IN）。
// 调用前须 validDomain。fix54r37: 带 EDNS0 OPT（UDP 4096），
// 大答案（多 A/AAAA + CNAME 链）不再被 512 字节截断成 TC 失败。
func buildQuery(id uint16, domain string, qtype uint16) []byte {
	buf := make([]byte, 0, 12+len(domain)+6+11)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(hdr[10:12], 1)    // ARCOUNT: OPT
	buf = append(buf, hdr[:]...)
	for _, label := range strings.Split(domain, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclassIN)
	buf = append(buf, tail[:]...)
	// OPT RR: root name, type 41, class = UDP size 4096, ttl 0, rdlen 0.
	buf = append(buf, 0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0)
	return buf
}

type dnsAnswer struct {
	IP  netip.Addr
	TTL uint32
	// fix54r46: SharedCDN marks answers whose CNAME chain tail (or
	// A/AAAA owner) sits under a shared CDN suffix — the edge IP
	// serves countless unrelated tenants, so it must not enter the
	// block IP table. Allow-side answers keep it (veto value).
	SharedCDN bool
}

// fix54r46: shared CDN suffixes (chain-tail test, suffix match).
var sharedCDNSuffixes = []string{
	"cloudfront.net", "akamai.net", "akamaiedge.net", "akamaized.net",
	"edgesuite.net", "edgekey.net", "fastly.net", "azureedge.net",
	"azurefd.net", "cloudflare.net", "cdn77.org", "keycdn.com",
	"b-cdn.net", "llnwd.net", "cdngc.net", "googleusercontent.com",
	"amazonaws.com", "githubusercontent.com",
}

func isSharedCDNName(name string) bool {
	name = strings.TrimRight(strings.ToLower(name), ".")
	for _, suf := range sharedCDNSuffixes {
		if name == suf || strings.HasSuffix(name, "."+suf) {
			return true
		}
	}
	return false
}

type dnsResponse struct {
	Rcode     int
	Truncated bool
	Answers   []dnsAnswer // A/AAAA 记录（含 CNAME 链带回的），其余类型跳过
}

// skipName 跳过一个域名（处理压缩指针），返回其后偏移。
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errors.New("name out of bounds")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0: // 压缩指针，占 2 字节，名字到此结束
			if off+2 > len(msg) {
				return 0, errors.New("pointer out of bounds")
			}
			return off + 2, nil
		case l&0xC0 != 0:
			return 0, errors.New("bad label type")
		default:
			off += 1 + l
			if off > len(msg) {
				return 0, errors.New("label out of bounds")
			}
		}
	}
}

// readName 读一个域名（处理压缩指针，防指针环），返回小写点分名
// 与名字之后（首个指针之后）的偏移。
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	for jumps := 0; ; {
		if off >= len(msg) {
			return "", 0, errors.New("name out of bounds")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		case l&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return "", 0, errors.New("pointer out of bounds")
			}
			if next < 0 {
				next = off + 2
			}
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("pointer loop")
			}
			off = int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
		case l&0xC0 != 0:
			return "", 0, errors.New("bad label type")
		default:
			off++
			if off+l > len(msg) {
				return "", 0, errors.New("label out of bounds")
			}
			labels = append(labels, string(msg[off:off+l]))
			off += l
			if len(labels) > 32 {
				return "", 0, errors.New("too many labels")
			}
		}
	}
}

var errQuestionMismatch = errors.New("question mismatch")

// parseAnswers 解析响应报文：校验 ID/QR 与 question（域名/qtype/
// qclass 必须与查询一致，fix54r37——旧版只认 ID，串话/伪造响应
// 的答案会直接进 IP 清单），收集答案区 A/AAAA。CNAME 记录本身
// 不收集，但同一答案区里跟随的 A/AAAA 会收。
func parseAnswers(msg []byte, wantID uint16, wantDomain string, wantQtype uint16) (dnsResponse, error) {
	var resp dnsResponse
	if len(msg) < 12 {
		return resp, errors.New("short response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != wantID {
		return resp, errors.New("id mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return resp, errors.New("not a response")
	}
	resp.Truncated = flags&0x0200 != 0
	resp.Rcode = int(flags & 0x000F)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))

	if qd < 1 {
		return resp, errQuestionMismatch
	}
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		var qname string
		qname, off, err = readName(msg, off)
		if err != nil {
			return resp, err
		}
		if off+4 > len(msg) {
			return resp, errors.New("question out of bounds")
		}
		qtype := binary.BigEndian.Uint16(msg[off : off+2])
		qclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		off += 4
		if i == 0 && wantDomain != "" {
			if qname != strings.ToLower(strings.TrimSuffix(wantDomain, ".")) ||
				qtype != wantQtype || qclass != qclassIN {
				return resp, errQuestionMismatch
			}
		}
	}
	// fix54r46: track owners + CNAME chain so shared-CDN chain
	// tails can be marked (previously CNAMEs were skipped and the
	// edge IPs entered the block table blind).
	cnames := map[string]string{}
	type rawAns struct {
		owner string
		ans   dnsAnswer
	}
	var raw []rawAns
	for i := 0; i < an; i++ {
		var owner string
		owner, off, err = readName(msg, off)
		if err != nil {
			return resp, err
		}
		if off+10 > len(msg) {
			return resp, errors.New("rr header out of bounds")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return resp, errors.New("rdata out of bounds")
		}
		rdata := msg[off : off+rdlen]
		switch {
		case rtype == 5: // CNAME
			if target, _, e := readName(msg, off); e == nil && target != "" {
				cnames[owner] = target
			}
		case rtype == qtypeA && rdlen == 4:
			raw = append(raw, rawAns{owner, dnsAnswer{
				IP: netip.AddrFrom4([4]byte(rdata)), TTL: ttl}})
		case rtype == qtypeAAAA && rdlen == 16:
			raw = append(raw, rawAns{owner, dnsAnswer{
				IP: netip.AddrFrom16([16]byte(rdata)).Unmap(), TTL: ttl}})
		}
		off += rdlen
	}
	// Chain tail from the queried name (loop-guarded).
	tail := strings.TrimRight(strings.ToLower(wantDomain), ".")
	for i := 0; i < 16; i++ {
		next, ok := cnames[tail]
		if !ok {
			break
		}
		tail = next
	}
	tailShared := isSharedCDNName(tail)
	for _, r := range raw {
		r.ans.SharedCDN = tailShared || isSharedCDNName(r.owner)
		resp.Answers = append(resp.Answers, r.ans)
	}
	return resp, nil
}

// exchange 向一个上游发一次查询。deadline 是这次交换的硬截止
// （调用方取 min(now+queryTimeout, 预算截止)）。ID/question 不符
// 的包忽略并继续等到截止。fix54r37: UDP 响应 TC=1 时同上游
// 改 TCP 重查（EDNS0 已把截断概率压低，TCP 是最后兜底）。
// selfMark mirrors daemon SelfMark (fix54r45): stamped via SO_MARK so
// our own blocklist-domain queries RETURN before the daemon's DNS
// capture queue instead of being NXDOMAINed by it (639k judged flood).
const selfMark = 0x4E520020

func markControl(network, address string, c syscall.RawConn) error {
	_ = c.Control(func(fd uintptr) {
		// SO_MARK=36 on Linux/Android; needs CAP_NET_ADMIN (builder
		// runs as root on device). Best-effort: a failure must not
		// kill the query itself.
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 36, selfMark)
	})
	return nil
}

// r50: UDP retransmit schedule. A single dropped query/response
// packet used to hold the worker for the whole queryTimeout even
// though the upstream answers in tens of ms. Resend the same
// packet (same ID, so a late answer to any copy still matches)
// after 400ms, then after another 800ms; at most 2 resends and
// never past the caller's deadline. Extra packets only occur
// when no valid answer arrived, so a healthy upstream sees no
// added load. Package vars so tests can shrink them.
var (
	retransmitFirst = 400 * time.Millisecond
	retransmitMax   = 2
)

func exchange(upstream netip.AddrPort, domain string, qtype uint16, deadline time.Time) (dnsResponse, error) {
	dialer := net.Dialer{Deadline: deadline, Control: markControl}
	conn, err := dialer.Dial("udp", upstream.String())
	if err != nil {
		return dnsResponse{}, err
	}
	defer conn.Close()
	return exchangeConn(conn, upstream, domain, qtype, deadline)
}

// exchangeConn is the send/retransmit/receive loop over an
// already-dialled UDP conn (split out so tests can drive it
// with a fake conn — sandboxes may block real UDP replies).
func exchangeConn(conn net.Conn, upstream netip.AddrPort, domain string, qtype uint16, deadline time.Time) (dnsResponse, error) {
	var resp dnsResponse
	id := newQueryID()
	query := buildQuery(id, domain, qtype)
	if _, err := conn.Write(query); err != nil {
		return resp, wrapTimeout(err)
	}
	resendAt := time.Now().Add(retransmitFirst)
	resendWait := retransmitFirst
	resends := 0
	buf := make([]byte, 4096)
	for {
		readDeadline := deadline
		if resends < retransmitMax && resendAt.Before(readDeadline) {
			readDeadline = resendAt
		}
		if err := conn.SetReadDeadline(readDeadline); err != nil {
			return resp, err
		}
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(wrapTimeout(err), errTimeout) &&
				resends < retransmitMax && time.Now().Before(deadline) {
				resends++
				resendWait *= 2
				resendAt = time.Now().Add(resendWait)
				if _, werr := conn.Write(query); werr != nil {
					return resp, wrapTimeout(werr)
				}
				continue
			}
			return resp, wrapTimeout(err)
		}
		r, err := parseAnswers(buf[:n], id, domain, qtype)
		if err != nil {
			if (err.Error() == "id mismatch" || errors.Is(err, errQuestionMismatch)) && time.Now().Before(deadline) {
				continue
			}
			return resp, err
		}
		if r.Truncated {
			return exchangeTCP(upstream, domain, qtype, deadline)
		}
		return r, nil
	}
}

// exchangeTCP 是 TC 后的 TCP 重查：2 字节长度前缀帧。
func exchangeTCP(upstream netip.AddrPort, domain string, qtype uint16, deadline time.Time) (dnsResponse, error) {
	var resp dnsResponse
	d := net.Dialer{Deadline: deadline, Control: markControl}
	conn, err := d.Dial("tcp", upstream.String())
	if err != nil {
		return resp, wrapTimeout(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	id := newQueryID()
	q := buildQuery(id, domain, qtype)
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := conn.Write(frame); err != nil {
		return resp, wrapTimeout(err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return resp, wrapTimeout(err)
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < 12 || n > 65535 {
		return resp, errors.New("bad tcp dns frame length")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return resp, wrapTimeout(err)
	}
	return parseAnswers(msg, id, domain, qtype)
}

// exchangeFn 可替换点：单元测试注入进程内假上游（部分沙箱环境
// 禁止 unconnected UDP sendto，假 DNS 服务器回不了包）。
var exchangeFn = exchange

func wrapTimeout(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errTimeout
	}
	if errors.Is(err, net.ErrClosed) {
		return err
	}
	return err
}

type queryStatus int

const (
	statusOK     queryStatus = iota
	statusNoData             // NXDOMAIN 或 NODATA：上游明确说没有
	statusFail               // 网络失败 / SERVFAIL 等 / 域名非法
)

type domainResult struct {
	Status    queryStatus
	Answers   []dnsAnswer // Status==statusOK 时非空（已按 IP 去重，TTL 取小者）
	BudgetHit bool        // 因总预算截止而失败/截断
	Err       error       // 失败原因（-check 输出用）
}

// r43: hedged upstream racing. The old code tried upstreams strictly
// sequentially: a slow/dead first upstream (223.5.5.5 on a bad route)
// burned the full 2s queryTimeout for every domain before the second
// upstream was even asked, so a whole refresh round crawled. Now the
// next upstream starts after hedgeDelay if the previous has not
// produced a conclusive answer (IPs or definitive NXDOMAIN/NODATA);
// first conclusive answer wins. Failures launch the next upstream
// immediately. Upstream order is by measured EWMA RTT (fastest
// first), so after a few domains the healthy upstream leads.
// hedgeDelay is the cap; r50 makes the actual hedge adaptive
// (hedgeFor) below it. Var so tests can shrink it.
var hedgeDelay = 250 * time.Millisecond

var upstreamRTT = struct {
	sync.Mutex
	ewma map[string]time.Duration
}{ewma: map[string]time.Duration{}}

func noteUpstreamRTT(up string, d time.Duration) {
	upstreamRTT.Lock()
	defer upstreamRTT.Unlock()
	if old, ok := upstreamRTT.ewma[up]; ok {
		upstreamRTT.ewma[up] = old*3/4 + d/4
	} else {
		upstreamRTT.ewma[up] = d
	}
}

func upstreamEWMA(up string) (time.Duration, bool) {
	upstreamRTT.Lock()
	defer upstreamRTT.Unlock()
	v, ok := upstreamRTT.ewma[up]
	return v, ok
}

func clampDur(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// r50: adaptive per-upstream query timeout. With a measured EWMA
// of e.g. 30ms, waiting the full 2s queryTimeout for a domain
// that will never answer is the single biggest coverage sink:
// at 96 workers a 20% timeout rate caps a 240s round near 47k
// domains. 8x EWMA (floor 600ms, cap queryTimeout) still leaves
// generous jitter headroom, and a cut-off query is only a
// statusFail — never negative-cached, stale IPs stay — so the
// domain is simply retried next round. No sample yet (cold
// start) keeps the full queryTimeout.
func adaptiveTimeout(up string) time.Duration {
	ewma, ok := upstreamEWMA(up)
	if !ok {
		return queryTimeout
	}
	return clampDur(8*ewma, 600*time.Millisecond, queryTimeout)
}

// r50: adaptive hedge. A healthy upstream (EWMA 30ms) that has
// not answered in ~90ms has likely lost the packet, so race the
// second upstream then instead of at a flat 250ms; a known-dead
// upstream (EWMA >= 750ms) is raced almost immediately. Unknown
// keeps hedgeDelay.
func hedgeFor(up string) time.Duration {
	ewma, ok := upstreamEWMA(up)
	if !ok {
		return hedgeDelay
	}
	if ewma >= 750*time.Millisecond {
		return 50 * time.Millisecond
	}
	return clampDur(3*ewma, 75*time.Millisecond, hedgeDelay)
}

func orderUpstreams(ups []string) []string {
	// r50: dedupe — the same upstream configured twice would
	// otherwise be raced against itself, doubling packets for
	// zero diversity.
	seen := make(map[string]bool, len(ups))
	out := make([]string, 0, len(ups))
	for _, u := range ups {
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	upstreamRTT.Lock()
	defer upstreamRTT.Unlock()
	// stable insertion sort (n is tiny); unknown RTT sorts as 500ms
	rtt := func(u string) time.Duration {
		if v, ok := upstreamRTT.ewma[u]; ok {
			return v
		}
		return 500 * time.Millisecond
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && rtt(out[j]) < rtt(out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// answerGrace is how long queryUpstream waits for the second
// address family after the first one is already conclusive (IPs
// found, or NXDOMAIN). r49: the old code wg.Wait()ed both families
// unconditionally, so a resolver path that silently drops AAAA
// (or A) held the worker for the full 2s queryTimeout on every
// domain even though the other family answered in ~20ms — dead
// weight that directly caps how many domains fit in the refresh
// budget. Both families normally answer within a few ms of each
// other, so a 200ms grace collects the slow family whenever it
// is merely slow, and only a hanging family is cut off. The
// abandoned exchange still dies at its socket deadline and writes
// to a buffered channel, so nothing leaks past queryTimeout.
// Package var so tests can shrink it.
var answerGrace = 200 * time.Millisecond

// r50: adaptive grace. Both families are sent together, so the
// second normally lands within a few ms of the first; with a
// 30ms EWMA an 80ms grace collects it whenever it is merely
// slow, and a hanging family costs 80ms instead of 200ms per
// domain. answerGrace stays the cap (and the cold-start value).
func graceFor(up string) time.Duration {
	ewma, ok := upstreamEWMA(up)
	if !ok {
		return answerGrace
	}
	g := clampDur(3*ewma, 80*time.Millisecond, answerGrace)
	if g > answerGrace {
		g = answerGrace // tests may shrink answerGrace below the floor
	}
	return g
}

// queryUpstream runs one upstream attempt (A+AAAA parallel).
// conclusive=true means IPs or definitive nodata: racing may stop.
func queryUpstream(up, domain string, budgetDeadline time.Time, exch func(netip.AddrPort, string, uint16, time.Time) (dnsResponse, error)) (res domainResult, conclusive bool) {
	addr, err := parseUpstream(up)
	if err != nil {
		return domainResult{Status: statusFail, Err: err}, false
	}
	t0 := time.Now()
	// r50: EWMA sample is the latency to the first conclusive
	// family answer, not the total including answerGrace —
	// otherwise a hanging AAAA inflates EWMA by the grace on
	// every domain and the adaptive timeout/hedge/grace all
	// stay pinned at their caps.
	var firstConclusive time.Duration
	defer func() {
		switch {
		case conclusive && firstConclusive > 0:
			noteUpstreamRTT(up, firstConclusive)
		case conclusive:
			noteUpstreamRTT(up, time.Since(t0))
		case res.Err != nil:
			// Penalise a dead/failing upstream for ordering,
			// but by what was actually waited (bounded below
			// so an instant SERVFAIL does not look fast, and
			// no longer a flat queryTimeout that poisons the
			// adaptive timeout after a single loss).
			noteUpstreamRTT(up, clampDur(time.Since(t0),
				500*time.Millisecond, queryTimeout))
		}
	}()
	var answers []dnsAnswer
	definitive := 0
	nxdomain := false
	var upErr error
	budgetHit := false
	type qres struct {
		resp dnsResponse
		err  error
	}
	qtypes := []uint16{qtypeA, qtypeAAAA}
	now0 := time.Now()
	if !now0.Before(budgetDeadline) {
		return domainResult{Status: statusFail, Err: errTimeout, BudgetHit: true}, false
	}
	deadline := now0.Add(adaptiveTimeout(up)) // r50
	if budgetDeadline.Before(deadline) {
		deadline = budgetDeadline
	}
	graceDur := graceFor(up) // r50, sampled before this query skews EWMA
	results := make(chan qres, len(qtypes))
	for _, qtype := range qtypes {
		go func(qtype uint16) {
			r, e := exch(addr, domain, qtype, deadline)
			results <- qres{r, e}
		}(qtype)
	}
	// r49: collect with a grace timer. Once one family is
	// conclusive on its own — IPs, or NXDOMAIN (a name-level
	// answer that applies to every qtype) — the other family
	// only gets answerGrace more; a hanging family no longer
	// holds the worker for the full queryTimeout. NODATA and
	// failures are qtype-/path-specific, so they never arm the
	// timer: the other family may still produce IPs.
	var grace <-chan time.Time
	for received := 0; received < len(qtypes); {
		select {
		case <-grace:
			goto collected
		case qr := <-results:
			received++
			resp, err := qr.resp, qr.err
			if err != nil {
				if errors.Is(err, errTimeout) && !time.Now().Before(budgetDeadline) {
					budgetHit = true
				}
				upErr = err
				continue
			}
			switch {
			case resp.Truncated:
				upErr = errTruncated
			case resp.Rcode == 3:
				definitive++
				nxdomain = true
				upErr = errNXDomain
				if firstConclusive == 0 {
					firstConclusive = time.Since(t0)
				}
				if grace == nil && received < len(qtypes) {
					grace = time.After(graceDur)
				}
			case resp.Rcode != 0:
				upErr = rcodeError(resp.Rcode)
			case len(resp.Answers) == 0:
				definitive++
				upErr = errNoData
			default:
				answers = append(answers, resp.Answers...)
				if firstConclusive == 0 {
					firstConclusive = time.Since(t0)
				}
				if grace == nil && received < len(qtypes) {
					grace = time.After(graceDur)
				}
			}
		}
	}
collected:
	if len(answers) > 0 {
		return domainResult{Status: statusOK, Answers: dedupAnswers(answers), BudgetHit: budgetHit}, true
	}
	// NXDOMAIN from either family is definitive for the name
	// (the grace window above already gave the other family its
	// chance to produce IPs, covering broken resolvers that
	// NXDOMAIN only AAAA). Plain NODATA still needs both.
	if nxdomain || definitive == 2 {
		return domainResult{Status: statusNoData, Err: upErr, BudgetHit: budgetHit}, true
	}
	if upErr == nil {
		upErr = errNoData
	}
	return domainResult{Status: statusFail, Err: upErr, BudgetHit: budgetHit}, false
}

// queryDomain 查一个域名的 A+AAAA，上游竞速（r43，见上）：
//   - 任一上游给出 IP 或明确 NXDOMAIN/NODATA 即定性，不再等其他；
//   - 网络失败/SERVFAIL/REFUSED/截断不算定性，立即启动下一个上游；
//   - 未定性超过 hedgeFor（r50 自适应，上限 250ms）也启动下
//     一个上游竞速，慢上游不再拖满超时。
func queryDomain(upstreams []string, domain string, budgetDeadline time.Time) domainResult {
	if !validDomain(domain) {
		return domainResult{Status: statusFail,
			Err: fmt.Errorf("bad domain %q", domain)}
	}
	ups := orderUpstreams(upstreams)
	exch := exchangeFn // capture in caller goroutine
	type outcome struct {
		res        domainResult
		conclusive bool
	}
	results := make(chan outcome, len(ups))
	launched, finished := 0, 0
	launch := func() {
		up := ups[launched]
		launched++
		go func() {
			r, c := queryUpstream(up, domain, budgetDeadline, exch)
			results <- outcome{r, c}
		}()
	}
	if len(ups) == 0 {
		return domainResult{Status: statusFail, Err: errNoData}
	}
	launch()
	var last domainResult
	budgetHit := false
	for finished < launched || launched < len(ups) {
		var timer <-chan time.Time
		if launched < len(ups) && !budgetHit {
			// r50: hedge off the most recently launched
			// upstream's measured EWMA.
			timer = time.After(hedgeFor(ups[launched-1]))
		}
		select {
		case <-timer:
			launch()
		case o := <-results:
			finished++
			if o.conclusive {
				return o.res
			}
			last = o.res
			if o.res.BudgetHit {
				budgetHit = true
			}
			if launched < len(ups) && !budgetHit {
				launch() // failure: next upstream now, no hedge wait
			}
			if finished == launched && launched >= len(ups) {
				goto done
			}
			if budgetHit && finished == launched {
				goto done
			}
		}
	}
done:
	if last.Err == nil {
		last = domainResult{Status: statusFail, Err: errNoData}
	}
	last.BudgetHit = last.BudgetHit || budgetHit
	return last
}

func rcodeError(rcode int) error {
	switch rcode {
	case 1:
		return errors.New("formerr")
	case 2:
		return errors.New("servfail")
	case 5:
		return errors.New("refused")
	default:
		return fmt.Errorf("rcode %d", rcode)
	}
}

func dedupAnswers(in []dnsAnswer) []dnsAnswer {
	byIP := make(map[netip.Addr]dnsAnswer)
	var order []netip.Addr
	for _, a := range in {
		ip := a.IP.Unmap()
		if old, ok := byIP[ip]; ok {
			if a.TTL < old.TTL {
				old.TTL = a.TTL
			}
			// fix54r46: a non-shared sighting of the same IP wins —
			// only purely shared-CDN answers stay marked.
			old.SharedCDN = old.SharedCDN && a.SharedCDN
			byIP[ip] = old
			continue
		}
		a.IP = ip
		byIP[ip] = a
		order = append(order, ip)
	}
	out := make([]dnsAnswer, 0, len(order))
	for _, ip := range order {
		out = append(out, byIP[ip])
	}
	return out
}

// checkUpstream 给 -check 用：向单个上游查 example.com 的 A+AAAA
// （并行，整体约一个 queryTimeout），返回 IP 列表（v4 在前、数值序）。
func checkUpstream(upstream string) ([]netip.Addr, error) {
	addr, err := parseUpstream(upstream)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(queryTimeout)
	type outcome struct {
		resp dnsResponse
		err  error
	}
	results := make(chan outcome, 2)
	for _, qtype := range []uint16{qtypeA, qtypeAAAA} {
		go func(qtype uint16) {
			resp, err := exchangeFn(addr, "example.com", qtype, deadline)
			results <- outcome{resp, err}
		}(qtype)
	}
	var answers []dnsAnswer
	var lastErr error
	for i := 0; i < 2; i++ {
		o := <-results
		if o.err != nil {
			lastErr = o.err
			continue
		}
		switch {
		case o.resp.Truncated:
			lastErr = errTruncated
		case o.resp.Rcode == 3:
			lastErr = errNXDomain
		case o.resp.Rcode != 0:
			lastErr = rcodeError(o.resp.Rcode)
		case len(o.resp.Answers) == 0:
			lastErr = errNoData
		default:
			answers = append(answers, o.resp.Answers...)
		}
	}
	if len(answers) == 0 {
		if lastErr == nil {
			lastErr = errNoData
		}
		return nil, lastErr
	}
	ips := make([]netip.Addr, 0, len(answers))
	for _, a := range dedupAnswers(answers) {
		ips = append(ips, a.IP)
	}
	sortIPs(ips)
	return ips, nil
}
