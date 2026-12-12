package main

import (
	"strings"
	"testing"
)

// join 把 setupCommandsFor 的输出拍平成一串，便于做子串断言。
func join(cmds [][]string) string {
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString(strings.Join(c, " "))
		b.WriteString("\n")
	}
	return b.String()
}

func quicCfg(mode int) Config {
	return Config{
		Enabled:            true,
		DNSFilter:          false,
		SNIFilter:          false,
		QUICFilter:         true,
		QUICMode:           mode,
		QUICExemptPkgs:     nil,
		DOTFilter:          false,
		DOHFilter:          false,
		ProxyMarks:         nil,
		CloudIntervalHours: 24,
	}
}

// 模式 0：完全不下发 UDP/443 规则。
func TestQUICMode0NoRules(t *testing.T) {
	out := join(rejectCommands(quicCfg(0), nil, false, false))
	if strings.Contains(out, "udp --dport 443") {
		t.Fatalf("mode 0 must not touch udp/443, got:\n%s", out)
	}
}

// 模式 1：保持 1.3.x 行为——REJECT，不进队列。
func TestQUICMode1StillReject(t *testing.T) {
	out := join(rejectCommands(quicCfg(1), nil, false, false))
	if !strings.Contains(out, "udp --dport 443 -j REJECT") {
		t.Fatalf("mode 1 must keep REJECT, got:\n%s", out)
	}
	if strings.Contains(out, "--queue-num 2") {
		t.Fatalf("mode 1 must not queue udp/443, got:\n%s", out)
	}
}

// 模式 2：进 QueueQUIC，且必须带 --queue-bypass（fail-open）。
func TestQUICMode2QueuesWithBypass(t *testing.T) {
	out := join(rejectCommands(quicCfg(2), nil, false, false))
	if !strings.Contains(out, "udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass") {
		t.Fatalf("mode 2 must queue udp/443 to queue 2 with --queue-bypass, got:\n%s", out)
	}
	if strings.Contains(out, "udp --dport 443 -j REJECT") {
		t.Fatalf("mode 2 must not REJECT udp/443, got:\n%s", out)
	}
}

// needReject 只看模式 1 与 DoH：模式 2 没有 filter 表 REJECT 规则。
func TestNeedRejectModes(t *testing.T) {
	if needReject(quicCfg(1)) != true {
		t.Fatal("mode 1 should need the REJECT chain")
	}
	if needReject(quicCfg(2)) != true {
		t.Fatal("mode 2 must build the filter chain (NFQUEUE lives there)")
	}
	if needReject(quicCfg(0)) != false {
		t.Fatal("mode 0 should not need the REJECT chain")
	}
}

// 解析失败必须 fail-open：任意非 Initial 载荷返回 error，handler 据此放行。
func TestQUICParseFailOpen(t *testing.T) {
	for _, p := range [][]byte{
		nil,
		{0x00},
		{0x45, 0x00, 0x00, 0x14},          // 不是 QUIC 长头
		{0xc0, 0x00, 0x00, 0x00, 0x01, 0}, // 截断
	} {
		if _, err := ParseInitialSNI(p); err == nil {
			t.Fatalf("payload %v should fail to parse (handler then accepts)", p)
		}
	}
}
