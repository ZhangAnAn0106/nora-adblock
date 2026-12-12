package main

import (
	"encoding/binary"
	"testing"

	"github.com/florianl/go-nfqueue"
)

// fix55-taskA: 真机 layer_quic_judged=0（档位 2、Box eBPF+redir-host、
// ipset 后端）排查修复的回归钉子：
//  1. 档位 2 的 NFQUEUE 必须排在 Box fwmark RETURN 之前（Box 在
//     mangle 给 App 包打标，filter 在 mangle 之后；mark 豁免在前
//     等于豁免全部被代理 App UDP/443），uid 豁免仍在队列前。
//  2. 档位 1 的 REJECT 仍在 mark 豁免之后（被代理流量不全拒）。
//  3. handleQUIC 只按 uid 豁免（mark+App uid 照常判定并计数），
//     解析失败计 judged、flow 缓存命中不重复计。
//  4. IPBLK_MODE 在场时派生 QUICMode，stale QUIC_MODE 不压档位。

func TestTaskAQUICQueueBeforeMarkExemption(t *testing.T) {
	cfg := DefaultConfig()
	cfg.QUICMode = 2
	cfg.DOHFilter = true
	rej := joinCmds(rejectCommands(cfg, []int{0, 10381}, true, false))
	q := indexOf(rej, "-p udp --dport 443 -j NFQUEUE --queue-num 2 --queue-bypass")
	if q < 0 {
		t.Fatalf("mode2 NFQUEUE rule missing: %v", rej)
	}
	for _, m := range []string{"--mark 16777216/16777216 -j RETURN", "--mark 33554432/33554432 -j RETURN", "--mark 50331648/50331648 -j RETURN"} {
		if i := indexOf(rej, m); i < 0 || i < q {
			t.Errorf("mark exemption %q at %d must come AFTER queue at %d (Box marks app packets in mangle)", m, i, q)
		}
	}
	for _, u := range []string{"-o lo -j RETURN", "--uid-owner 0 -j RETURN", "--uid-owner 10381 -j RETURN"} {
		if i := indexOf(rej, u); i < 0 || i > q {
			t.Errorf("exemption %q at %d must precede queue at %d (core egress never queued)", u, i, q)
		}
	}
	// v6 同序
	rej6 := joinCmds(rejectCommands(cfg, []int{0, 10381}, true, true))
	if q6, m6 := indexOf(rej6, "-p udp --dport 443 -j NFQUEUE"), indexOf(rej6, "--mark 50331648/50331648 -j RETURN"); q6 < 0 || m6 < q6 {
		t.Errorf("v6 queue/mark order wrong: queue=%d mark=%d", q6, m6)
	}
	// 档位 1 不变：REJECT 在 mark 豁免之后
	cfg.QUICMode = 1
	rej = joinCmds(rejectCommands(cfg, []int{0, 10381}, true, false))
	r := indexOf(rej, "-p udp --dport 443 -j REJECT")
	if r < 0 {
		t.Fatalf("mode1 REJECT missing: %v", rej)
	}
	if i := indexOf(rej, "--mark 16777216/16777216 -j RETURN"); i < 0 || i > r {
		t.Errorf("mode1 mark exemption at %d must precede REJECT at %d", i, r)
	}
	if indexOf(rej, "NFQUEUE") >= 0 {
		t.Error("mode1 must not queue udp/443")
	}
}

func taskAUDPPacket(payload []byte) []byte {
	pkt := make([]byte, 20+8+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], []byte{192, 168, 5, 10})
	copy(pkt[16:20], []byte{203, 0, 113, 7})
	binary.BigEndian.PutUint16(pkt[20:22], 40000)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func TestTaskAHandleQUICMarkedAppJudgedAndCounted(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.QUICMode = 2
	d := daemonWithConfig(cfg)
	d.lists = NewListManager(dir)
	d.blog = newBlockLog(dir)
	d.flows = newFlowTable()
	d.exempt = map[int]bool{0: true, 10381: true}
	d.bpPresent.Store(true)
	hook := d.handleQUIC(nil)

	appUID := uint32(10555)
	mark := uint32(50331648) // tun_route_mark：Box 给 App 包打的标
	initial := taskAUDPPacket(buildInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, buildQUICClientHello("www.example.com")))
	hook(nfqueue.Attribute{Payload: &initial, UID: &appUID, Mark: &mark})
	if d.blog.layerJudged["quic"] != 1 {
		t.Fatalf("marked app Initial: layer_quic_judged=%d, want 1", d.blog.layerJudged["quic"])
	}
	// flow 缓存命中不重复计数
	hook(nfqueue.Attribute{Payload: &initial, UID: &appUID, Mark: &mark})
	if d.blog.layerJudged["quic"] != 1 {
		t.Fatalf("flow-cache hit double counted: judged=%d, want 1", d.blog.layerJudged["quic"])
	}
	// 解析失败（短头）的新流：fail-open 且计 judged
	short := taskAUDPPacket([]byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	// 换源端口避免命中上一条 flow 缓存
	binary.BigEndian.PutUint16(short[20:22], 40001)
	hook(nfqueue.Attribute{Payload: &short, UID: &appUID, Mark: &mark})
	if d.blog.layerJudged["quic"] != 2 || d.blog.layerBlocked["quic"] != 0 {
		t.Fatalf("parse-fail flow: judged=%d blocked=%d, want 2/0", d.blog.layerJudged["quic"], d.blog.layerBlocked["quic"])
	}
	// 核心 uid（root / Box App）仍豁免、不计数
	rootUID := uint32(0)
	boxUID := uint32(10381)
	hook(nfqueue.Attribute{Payload: &initial, UID: &rootUID, Mark: &mark})
	hook(nfqueue.Attribute{Payload: &initial, UID: &boxUID, Mark: &mark})
	if d.blog.layerJudged["quic"] != 2 {
		t.Fatalf("core uid must stay exempt: judged=%d, want 2", d.blog.layerJudged["quic"])
	}
	// 无 uid + mark：防回环兜底豁免
	if !d.isQUICExempt(nfqueue.Attribute{Mark: &mark}) {
		t.Error("mark with no uid must stay exempt (core no-loop fallback)")
	}
	if d.isQUICExempt(nfqueue.Attribute{UID: &appUID, Mark: &mark}) {
		t.Error("marked app uid must NOT be QUIC-exempt")
	}
}

func TestTaskAIPBLKModeDerivesQUICMode(t *testing.T) {
	dir := t.TempDir()
	// stale 派生键：档位 2 + QUIC_MODE=1 → 守护必须按档位走 2
	cfg := loadConfig(writeConfig(t, dir, "IPBLK_MODE=2\nQUIC_MODE=1\n"))
	if cfg.QUICMode != 2 || cfg.IPBLKMode != 2 {
		t.Fatalf("IPBLK_MODE=2 QUIC_MODE=1: got quic=%d ipblk=%d, want 2/2", cfg.QUICMode, cfg.IPBLKMode)
	}
	cfg = loadConfig(writeConfig(t, dir, "IPBLK_MODE=0\nQUIC_MODE=2\n"))
	if cfg.QUICMode != 0 {
		t.Fatalf("IPBLK_MODE=0 must derive QUICMode 0, got %d", cfg.QUICMode)
	}
	// 无 IPBLK_MODE：旧行为不变，QUIC_MODE 自行生效
	cfg = loadConfig(writeConfig(t, dir, "QUIC_MODE=2\n"))
	if cfg.QUICMode != 2 {
		t.Fatalf("QUIC_MODE=2 alone must stay 2, got %d", cfg.QUICMode)
	}
	// 非法 IPBLK_MODE 不派生
	cfg = loadConfig(writeConfig(t, dir, "IPBLK_MODE=9\nQUIC_MODE=2\n"))
	if cfg.QUICMode != 2 {
		t.Fatalf("invalid IPBLK_MODE must not override QUIC_MODE, got %d", cfg.QUICMode)
	}
}
