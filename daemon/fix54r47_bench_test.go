package main

import (
	"fmt"
	"net"
	"testing"

	nfqueue "github.com/florianl/go-nfqueue"
)

// r47 benchmarks: hot paths the r35 set did not cover (flowKey runs on
// every SNI/QUIC packet, wildcard-heavy Blocked is the on-device shape,
// recordJudged is the counting path every queue contends on).

func BenchmarkR47FlowKey(b *testing.B) {
	pi := pktInfo{family: 4, proto: 6, tcp: true,
		src: net.IP{192, 168, 5, 10}, dst: net.IP{93, 184, 216, 34},
		srcPort: 54321, dstPort: 443}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = flowKey(pi)
	}
}

func BenchmarkR47FlowKeyV6(b *testing.B) {
	pi := pktInfo{family: 6, proto: 17, udp: true,
		src: net.ParseIP("240e:368:538c:801:2a0:d9ff:fee6:d48b"),
		dst: net.ParseIP("2606:4700:4700::1111"), srcPort: 54321, dstPort: 443}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = flowKey(pi)
	}
}

func BenchmarkR47BlockedWild(b *testing.B) {
	lm := NewListManager(b.TempDir())
	for i := 0; i < 148000; i++ {
		lm.block.Add(fmt.Sprintf("ads%d.example%d.com", i, i%5000))
	}
	// On-device shape: ~147 block wildcards, a third of them dot-less
	// substring rules that land in the always-scanned "others" bucket.
	for i := 0; i < 100; i++ {
		lm.blockWild.Add(fmt.Sprintf("*ads%d.example%d.com*", i, i))
	}
	for i := 0; i < 47; i++ {
		lm.blockWild.Add(fmt.Sprintf("*tracker%dsdk*", i))
	}
	lm.safetyWhite.Add("kuaishou.com")
	names := []string{"ads123.example7.com", "www.normal-site.com", "p66-plat.wsukwai.com", "api.someservice.net"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = lm.Blocked(names[i%len(names)])
	}
}

func BenchmarkR47RecordJudged(b *testing.B) {
	bl := newBlockLog(b.TempDir())
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bl.recordJudgedLayerTimed("dns", i%7 == 0, 42)
	}
}

func BenchmarkR47HTTPHost(b *testing.B) {
	req := []byte("GET /index.html HTTP/1.1\r\nHost: tracker.example.net\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14)\r\nAccept: */*\r\n\r\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = parseHTTPHost(req)
	}
}

func BenchmarkR47IsMarkExempt(b *testing.B) {
	d := &daemon{}
	d.setConfig(DefaultConfig())
	mark := uint32(16777216)
	a := nfqueue.Attribute{Mark: &mark}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = d.isMarkExempt(a)
	}
}
