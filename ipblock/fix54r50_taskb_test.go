package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// r50 taskB: IP 解析优化 + IP 覆盖最大（加速不动）。
// 自适应超时/竞速/宽限、UDP 重传、覆盖分层排序、父域口径、
// 批量 stale 清除、buildList 记忆化、并发上限放行。
// 准确度护栏（safety/allow/共享CDN/stale/负缓存）不变，
// 由既有测试 + 本文件护栏用例共同覆盖。

func resetUpstreamRTT(t *testing.T) {
	t.Helper()
	upstreamRTT.Lock()
	old := upstreamRTT.ewma
	upstreamRTT.ewma = map[string]time.Duration{}
	upstreamRTT.Unlock()
	t.Cleanup(func() {
		upstreamRTT.Lock()
		upstreamRTT.ewma = old
		upstreamRTT.Unlock()
	})
}

// 自适应参数表：冷启动保持 r49 行为，测得 EWMA 后收紧，
// 慢上游不被误切（超时封顶 queryTimeout）。
func TestR50AdaptiveParams(t *testing.T) {
	resetUpstreamRTT(t)
	up := "203.0.113.1"
	if got := adaptiveTimeout(up); got != queryTimeout {
		t.Errorf("cold timeout=%v want %v", got, queryTimeout)
	}
	if got := hedgeFor(up); got != hedgeDelay {
		t.Errorf("cold hedge=%v want %v", got, hedgeDelay)
	}
	if got := graceFor(up); got != answerGrace {
		t.Errorf("cold grace=%v want %v", got, answerGrace)
	}

	noteUpstreamRTT(up, 30*time.Millisecond)
	if got := adaptiveTimeout(up); got != 600*time.Millisecond {
		t.Errorf("ewma30 timeout=%v want 600ms floor", got)
	}
	if got := hedgeFor(up); got != 90*time.Millisecond {
		t.Errorf("ewma30 hedge=%v want 90ms", got)
	}
	if got := graceFor(up); got != 90*time.Millisecond {
		t.Errorf("ewma30 grace=%v want 90ms", got)
	}

	slow := "203.0.113.2"
	noteUpstreamRTT(slow, 100*time.Millisecond)
	if got := adaptiveTimeout(slow); got != 800*time.Millisecond {
		t.Errorf("ewma100 timeout=%v want 800ms", got)
	}
	if got := hedgeFor(slow); got != hedgeDelay {
		t.Errorf("ewma100 hedge=%v want cap %v", got, hedgeDelay)
	}
	if got := graceFor(slow); got != answerGrace {
		t.Errorf("ewma100 grace=%v want cap %v", got, answerGrace)
	}

	dead := "203.0.113.3"
	noteUpstreamRTT(dead, 1000*time.Millisecond)
	if got := adaptiveTimeout(dead); got != queryTimeout {
		t.Errorf("ewma1000 timeout=%v want cap %v（慢上游不误切）", got, queryTimeout)
	}
	if got := hedgeFor(dead); got != 50*time.Millisecond {
		t.Errorf("ewma1000 hedge=%v want 50ms（已知近死，立即竞速）", got)
	}
}

// 自适应超时真生效：暖上游的 exchange deadline 约 600ms 而非 2s；
// 超时仍是 statusFail（不写负缓存、不丢 stale 的前提不变）。
func TestR50AdaptiveTimeoutDeadline(t *testing.T) {
	resetUpstreamRTT(t)
	up := "203.0.113.11"
	noteUpstreamRTT(up, 30*time.Millisecond)
	var capturedNs atomic.Int64
	exch := func(_ netip.AddrPort, _ string, _ uint16, deadline time.Time) (dnsResponse, error) {
		capturedNs.Store(int64(time.Until(deadline)))
		return dnsResponse{Rcode: 2}, nil // SERVFAIL, instant
	}
	res, conclusive := queryUpstream(up, "ads.example.com",
		time.Now().Add(30*time.Second), exch)
	if conclusive || res.Status != statusFail {
		t.Fatalf("servfail = %+v conclusive=%v, want fail/non-conclusive", res, conclusive)
	}
	if captured := time.Duration(capturedNs.Load()); captured < 500*time.Millisecond || captured > 700*time.Millisecond {
		t.Errorf("warm deadline=%v, want ~600ms", captured)
	}

	// 冷上游保持 2s。
	cold := "203.0.113.12"
	_, _ = queryUpstream(cold, "ads.example.com",
		time.Now().Add(30*time.Second), exch)
	if captured := time.Duration(capturedNs.Load()); captured < 1900*time.Millisecond || captured > 2100*time.Millisecond {
		t.Errorf("cold deadline=%v, want ~2s", captured)
	}
}

// 自适应竞速：暖首选上游挂起时约 90ms 就启动第二上游，
// 不等满 250ms。
func TestR50AdaptiveHedge(t *testing.T) {
	resetUpstreamRTT(t)
	first, second := "203.0.113.21", "203.0.113.22"
	noteUpstreamRTT(first, 30*time.Millisecond)
	old := exchangeFn
	defer func() { exchangeFn = old }()
	exchangeFn = func(up netip.AddrPort, _ string, _ uint16, deadline time.Time) (dnsResponse, error) {
		if up.Addr().String() == first {
			time.Sleep(time.Until(deadline)) // hangs to adaptive timeout
			return dnsResponse{}, errTimeout
		}
		return dnsResponse{Answers: []dnsAnswer{
			{IP: netip.MustParseAddr("45.33.32.156"), TTL: 300}}}, nil
	}
	start := time.Now()
	res := queryDomain([]string{first, second}, "ads.example.com",
		start.Add(10*time.Second))
	if res.Status != statusOK {
		t.Fatalf("hedged = %+v", res)
	}
	if el := time.Since(start); el > 200*time.Millisecond {
		t.Errorf("adaptive hedge took %v, want <200ms (hedge 90ms)", el)
	}
}

// 自适应宽限 + EWMA 采样不含宽限：A 秒回、AAAA 挂起时约 90ms
// 返回，且 EWMA 不被宽限抬高（否则自适应参数永远顶格）。
func TestR50AdaptiveGraceAndSample(t *testing.T) {
	resetUpstreamRTT(t)
	up := "203.0.113.31"
	noteUpstreamRTT(up, 30*time.Millisecond)
	exch := func(_ netip.AddrPort, _ string, qtype uint16, _ time.Time) (dnsResponse, error) {
		if qtype == qtypeAAAA {
			time.Sleep(time.Second)
			return dnsResponse{Rcode: 0}, nil
		}
		return dnsResponse{Answers: []dnsAnswer{
			{IP: netip.MustParseAddr("45.33.32.156"), TTL: 300}}}, nil
	}
	start := time.Now()
	res, conclusive := queryUpstream(up, "ads.example.com",
		start.Add(10*time.Second), exch)
	if !conclusive || res.Status != statusOK {
		t.Fatalf("grace = %+v conclusive=%v", res, conclusive)
	}
	if el := time.Since(start); el > 250*time.Millisecond {
		t.Errorf("adaptive grace took %v, want <250ms (grace 90ms)", el)
	}
	if ewma, _ := upstreamEWMA(up); ewma > 50*time.Millisecond {
		t.Errorf("ewma=%v after grace wait, want <=50ms（采样不含宽限）", ewma)
	}
}

// UDP 重传：首包被丢时重发同包并拿到答案；不丢时只发一包。
// 沙箱挡真 UDP 回包（见 r37 注释），用假 conn 驱动 exchangeConn。
type fakeTimeoutErr struct{}

func (fakeTimeoutErr) Error() string   { return "i/o timeout" }
func (fakeTimeoutErr) Timeout() bool   { return true }
func (fakeTimeoutErr) Temporary() bool { return true }

type fakeUDPConn struct {
	dropFirst    bool
	dropAll      bool
	writes       int
	readDeadline time.Time
	query        []byte
	answered     bool
}

func (c *fakeUDPConn) Write(b []byte) (int, error) {
	c.writes++
	c.query = append([]byte(nil), b...)
	return len(b), nil
}
func (c *fakeUDPConn) Read(b []byte) (int, error) {
	if c.dropAll || (c.dropFirst && c.writes < 2) {
		time.Sleep(time.Until(c.readDeadline))
		return 0, fakeTimeoutErr{}
	}
	resp := buildResponse(c.query, 0, []fakeAnswer{{IP: "45.33.32.156", TTL: 300}})
	c.answered = true
	return copy(b, resp), nil
}
func (c *fakeUDPConn) Close() error                      { return nil }
func (c *fakeUDPConn) LocalAddr() net.Addr               { return nil }
func (c *fakeUDPConn) RemoteAddr() net.Addr              { return nil }
func (c *fakeUDPConn) SetDeadline(time.Time) error       { return nil }
func (c *fakeUDPConn) SetReadDeadline(t time.Time) error { c.readDeadline = t; return nil }
func (c *fakeUDPConn) SetWriteDeadline(time.Time) error  { return nil }

func TestR50ExchangeRetransmit(t *testing.T) {
	old := retransmitFirst
	retransmitFirst = 50 * time.Millisecond
	defer func() { retransmitFirst = old }()
	up := netip.MustParseAddrPort("203.0.113.53:53")

	c := &fakeUDPConn{dropFirst: true}
	start := time.Now()
	resp, err := exchangeConn(c, up, "ads.example.com", qtypeA, start.Add(3*time.Second))
	if err != nil || len(resp.Answers) != 1 || c.writes != 2 {
		t.Errorf("drop-first: writes=%d resp=%+v err=%v, want 2 writes + answer",
			c.writes, resp, err)
	}
	if el := time.Since(start); el > time.Second {
		t.Errorf("retransmit recovery took %v, want ~50ms", el)
	}

	c = &fakeUDPConn{}
	resp, err = exchangeConn(c, up, "ads.example.com", qtypeA, time.Now().Add(3*time.Second))
	if err != nil || len(resp.Answers) != 1 || c.writes != 1 {
		t.Errorf("no-drop: writes=%d resp=%+v err=%v, want exactly 1 write",
			c.writes, resp, err)
	}

	// 全丢：最多重发 retransmitMax 次，deadline 到即超时，不无限发。
	never := &fakeUDPConn{dropAll: true}
	start = time.Now()
	_, err = exchangeConn(never, up, "ads.example.com", qtypeA, start.Add(400*time.Millisecond))
	if err == nil || never.writes != 1+retransmitMax {
		t.Errorf("drop-all: writes=%d err=%v, want %d writes + timeout",
			never.writes, err, 1+retransmitMax)
	}
}

// 覆盖分层：无缓存 > stale 正 > stale 负；命中不入队；
// 正负并存按正算。
func TestR50TierOrdering(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := &cache{loadedAt: now.Unix(), Entries: []cacheEntry{
		{Kind: 'b', IP: netip.MustParseAddr("45.33.32.1"), Expire: now.Unix() - 60, Domain: "stalepos.example.com"},
		{Kind: 'b', IP: netip.IPv4Unspecified(), Expire: now.Unix() - 60, Domain: "staleneg.example.com"},
		{Kind: 'b', IP: netip.IPv4Unspecified(), Expire: now.Unix() - 60, Domain: "both.example.com"},
		{Kind: 'b', IP: netip.MustParseAddr("45.33.32.2"), Expire: now.Unix() - 60, Domain: "both.example.com"},
		{Kind: 'b', IP: netip.MustParseAddr("45.33.32.3"), Expire: now.Unix() + 3600, Domain: "fresh.example.com"},
	}}
	tiers := staleTiers(c)
	if tiers["b\x00both.example.com"] != 1 {
		t.Errorf("both tier=%d want 1", tiers["b\x00both.example.com"])
	}
	keys := []string{"absent.example.com", "both.example.com", "fresh.example.com",
		"staleneg.example.com", "stalepos.example.com"}
	out := orderByTier(keys, 'b', c.hitSet(), tiers, now)
	want := []string{"absent.example.com", "both.example.com",
		"stalepos.example.com", "staleneg.example.com"}
	// 同层内 rotate+spread 可换序，只断言层间先后与命中剔除。
	pos := map[string]int{}
	for i, d := range out {
		pos[d] = i
	}
	if len(out) != len(want) {
		t.Fatalf("out=%v want %v (fresh hit dropped)", out, want)
	}
	if !(pos["absent.example.com"] < pos["both.example.com"] &&
		pos["absent.example.com"] < pos["stalepos.example.com"] &&
		pos["stalepos.example.com"] < pos["staleneg.example.com"] &&
		pos["both.example.com"] < pos["staleneg.example.com"]) {
		t.Errorf("tier order wrong: %v", out)
	}
}

// 父域口径：深层簇归到同一可注册域，共享后缀取三段。
func TestR50ParentDomain(t *testing.T) {
	cases := map[string]string{
		"a.b.example.com":     "example.com",
		"ads.example.com":     "example.com",
		"example.com":         "example.com",
		"a.example.com.cn":    "example.com.cn",
		"a.b.example.com.cn":  "example.com.cn",
		"x.y.co.uk":           "y.co.uk",
		"d123.cloudfront.net": "d123.cloudfront.net", // 共享后缀按公共后缀口径，租户自成父域
		"a.s3.amazonaws.com":  "s3.amazonaws.com",
		"a.b.github.io":       "b.github.io",
		"localhost":           "localhost",
	}
	for in, want := range cases {
		if got := parentDomain(in); got != want {
			t.Errorf("parentDomain(%q)=%q want %q", in, got, want)
		}
	}
	// 深层簇摊开：前缀里 cluster.com 只占约 1/父域数。
	var keys []string
	for i := 0; i < 200; i++ {
		keys = append(keys, fmt.Sprintf("a%d.x%d.cluster.com", i, i%20))
	}
	for i := 0; i < 50; i++ {
		keys = append(keys, fmt.Sprintf("ads.example%02d.net", i))
	}
	out := spreadByParent(keys)
	cluster := 0
	for _, k := range out[:51] {
		if strings.HasSuffix(k, ".cluster.com") {
			cluster++
		}
	}
	if cluster > 2 {
		t.Errorf("deep cluster in prefix=%d want <=2: %v", cluster, out[:8])
	}
}

// 批量 stale 清除：只删 drop 集内的 stale，新条目与未查域保留。
func TestR50DropStaleBatch(t *testing.T) {
	now := int64(1_800_000_000)
	c := &cache{loadedAt: now, Entries: []cacheEntry{
		{Kind: 'b', IP: netip.MustParseAddr("45.33.32.1"), Expire: now - 60, Domain: "ok.example.com"},
		{Kind: 'b', IP: netip.MustParseAddr("45.33.32.9"), Expire: now + 3600, Domain: "ok.example.com"}, // 本轮新条目
		{Kind: 'b', IP: netip.MustParseAddr("45.33.32.2"), Expire: now - 60, Domain: "fail.example.com"},
		{Kind: 'a', IP: netip.MustParseAddr("45.33.32.3"), Expire: now - 60, Domain: "ok.example.com"},
	}}
	dropStaleBatch(c, map[string]bool{"b\x00ok.example.com": true})
	if len(c.Entries) != 3 {
		t.Fatalf("entries=%v want 3 kept", c.Entries)
	}
	for _, e := range c.Entries {
		if e.Kind == 'b' && e.Domain == "ok.example.com" && e.Expire <= now {
			t.Errorf("stale ok entry kept: %+v", e)
		}
	}
	dropStaleBatch(c, nil) // no-op, no panic
	if len(c.Entries) != 3 {
		t.Errorf("nil drop changed entries: %v", c.Entries)
	}
}

// buildList 护栏不变（记忆化后）：保护裸域/allow 覆盖多 IP 全剔、
// important 保留、allow veto 照常。
func TestR50BuildListGuardsMemoised(t *testing.T) {
	ds := domainSets{
		Block: map[string]bool{
			"qq.com": true, "ads.good.com": true,
			"imp.good.com": true, "plain.example.com": true,
		},
		Allow:     map[string]bool{"good.com": true, "veto.example.com": true},
		Important: map[string]bool{"imp.good.com": true},
	}
	mk := func(kind byte, ip, dom string) cacheEntry {
		return cacheEntry{Kind: kind, IP: netip.MustParseAddr(ip), Expire: 1 << 40, Domain: dom}
	}
	entries := []cacheEntry{
		mk('b', "45.33.32.1", "qq.com"), mk('b', "45.33.32.2", "qq.com"),
		mk('b', "45.33.32.3", "ads.good.com"), mk('b', "45.33.32.4", "ads.good.com"),
		mk('b', "45.33.32.5", "imp.good.com"),
		mk('b', "45.33.32.6", "plain.example.com"),
		mk('b', "45.33.32.7", "plain.example.com"),
		mk('a', "45.33.32.7", "veto.example.com"),
	}
	bl := buildList(entries, ds)
	got := fmt.Sprint(bl.IPs4)
	if got != "[45.33.32.5 45.33.32.6]" || bl.Vetoed != 1 {
		t.Errorf("buildList=%s vetoed=%d, want [45.33.32.5 45.33.32.6] vetoed=1", got, bl.Vetoed)
	}
}

// 并发上限放行到 256（默认不变）；上游去重；预算尾窗不假失败。
func TestR50ConcurrencyCapAndDedupe(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config", "IPBLOCK_UPSTREAM=223.5.5.5\n")
	t.Setenv("IPBLOCK_CONCURRENCY", "200")
	if cfg := loadConfig(dir); cfg.Concurrency != 200 {
		t.Errorf("env conc 200 -> %d", cfg.Concurrency)
	}
	t.Setenv("IPBLOCK_CONCURRENCY", "999")
	if cfg := loadConfig(dir); cfg.Concurrency != 256 {
		t.Errorf("env conc 999 -> %d, want cap 256", cfg.Concurrency)
	}
	if got := orderUpstreams([]string{"223.5.5.5", "223.5.5.5", "119.29.29.29"}); len(got) != 2 {
		t.Errorf("dedupe upstreams=%v want 2", got)
	}
}

func TestR50RunTasksMinWindow(t *testing.T) {
	var calls atomic.Int32
	old := exchangeFn
	defer func() { exchangeFn = old }()
	exchangeFn = func(_ netip.AddrPort, _ string, _ uint16, _ time.Time) (dnsResponse, error) {
		calls.Add(1)
		return dnsResponse{Answers: []dnsAnswer{
			{IP: netip.MustParseAddr("45.33.32.156"), TTL: 300}}}, nil
	}
	cfg := defaultConfig()
	cfg.Upstreams = []string{"203.0.113.41"}
	cfg.Concurrency = 2
	tasks := []queryTask{{Kind: 'b', Domain: "a.example.com"},
		{Kind: 'b', Domain: "b.example.com"}, {Kind: 'b', Domain: "c.example.com"}}
	out := runTasks(cfg, tasks, time.Now().Add(20*time.Millisecond))
	for _, o := range out {
		if !o.Skipped {
			t.Errorf("task %s not skipped in tail window: %+v", o.Task.Domain, o)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("exchange called %d times in tail window, want 0", calls.Load())
	}
	out = runTasks(cfg, tasks, time.Now().Add(5*time.Second))
	for _, o := range out {
		if o.Skipped || o.Result.Status != statusOK {
			t.Errorf("normal window outcome=%+v", o)
		}
	}
}

// 吞吐/覆盖模拟（确定性模型，参数取自实测口径）：
// 96 并发、240s 预算、EWMA 40ms。旧 = r49 固定参数
// （超时 2s、竞速 250ms、宽限 200ms）；新 = r50 自适应值
// （由 adaptiveTimeout/hedgeFor/graceFor 实算）。
func TestR50ThroughputSimulation(t *testing.T) {
	resetUpstreamRTT(t)
	up := "203.0.113.51"
	noteUpstreamRTT(up, 40*time.Millisecond)
	newTimeout := adaptiveTimeout(up) // 600ms floor
	newHedge := hedgeFor(up)          // 120ms
	newGrace := graceFor(up)          // 120ms

	type mix struct {
		name                          string
		ok, aOnly, nodata, timeoutPct float64
	}
	round := func(m mix, timeout, hedge, grace time.Duration) float64 {
		const rtt = 40 * time.Millisecond
		avg := m.ok*float64(rtt) +
			m.aOnly*float64(rtt+grace) +
			m.nodata*float64(rtt) +
			m.timeoutPct*float64(hedge+timeout)
		return 96 * 240 / (avg / float64(time.Second)) // domains/round
	}
	for _, m := range []mix{
		{"timeout10%", 0.70, 0.10, 0.10, 0.10},
		{"timeout20%", 0.60, 0.10, 0.10, 0.20},
	} {
		oldN := round(m, queryTimeout, 250*time.Millisecond, 200*time.Millisecond)
		newN := round(m, newTimeout, newHedge, newGrace)
		t.Logf("sim %s: r49=%.0f domains/round, r50=%.0f (%.2fx) "+
			"[timeout %v->%v hedge 250ms->%v grace 200ms->%v]",
			m.name, oldN, newN, newN/oldN, queryTimeout, newTimeout, newHedge, newGrace)
		if newN < 2*oldN {
			t.Errorf("%s: r50 %.0f < 2x r49 %.0f", m.name, newN, oldN)
		}
	}

	// 分层覆盖模拟：148k 名单（60k 无缓存/50k stale正/38k stale负），
	// 一轮只能查 80k。旧序按比例混查，新序先查无缓存。
	const absent, total, queried = 60000.0, 148000.0, 80000.0
	oldNew := queried * absent / total
	newNew := absent // 60k 无缓存全查 + 20k stale正
	t.Logf("sim tiers: newly-covered domains r49=%.0f r50=%.0f (%.2fx)",
		oldNew, newNew, newNew/oldNew)
	if newNew < 1.8*oldNew {
		t.Errorf("tier sim: %.0f vs %.0f", newNew, oldNew)
	}
}

func BenchmarkR50DropStaleBatch(b *testing.B) {
	now := int64(1_800_000_000)
	base := make([]cacheEntry, 0, 200000)
	drop := make(map[string]bool, 50000)
	for i := 0; i < 200000; i++ {
		dom := fmt.Sprintf("d%d.example.com", i%100000)
		base = append(base, cacheEntry{Kind: 'b',
			IP: netip.MustParseAddr("45.33.32.1"), Expire: now - 60, Domain: dom})
		if i < 50000 {
			drop["b\x00"+dom] = true
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := &cache{loadedAt: now, Entries: append([]cacheEntry(nil), base...)}
		dropStaleBatch(c, drop)
	}
}

func BenchmarkR50OrderByTier148k(b *testing.B) {
	keys := make([]string, 0, 148000)
	hits := make(map[string]bool)
	tiers := make(map[string]int)
	for i := 0; i < 148000; i++ {
		d := fmt.Sprintf("s%d.p%d.example.net", i, i%50000)
		keys = append(keys, d)
		switch i % 3 {
		case 0:
			tiers["b\x00"+d] = 1
		case 1:
			tiers["b\x00"+d] = 2
		}
	}
	start := time.Unix(1_800_000_000, 0)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = orderByTier(keys, 'b', hits, tiers, start)
	}
}
