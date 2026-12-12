package main

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// fix54r35: A/AAAA 并行——两 qtype 各睡 100ms，总耗时应远小于串行 200ms。
func TestR35ParallelQtypes(t *testing.T) {
	old := exchangeFn
	defer func() { exchangeFn = old }()
	var inFlight, maxInFlight atomic.Int32
	exchangeFn = func(upstream netip.AddrPort, domain string, qtype uint16, deadline time.Time) (dnsResponse, error) {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
		inFlight.Add(-1)
		return dnsResponse{Rcode: 3}, nil
	}
	start := time.Now()
	res := queryDomain([]string{"223.5.5.5"}, "ads.example.com", start.Add(5*time.Second))
	if res.Status != statusNoData {
		t.Fatalf("status=%v want nodata", res.Status)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("qtypes not parallel, maxInFlight=%d", maxInFlight.Load())
	}
	if el := time.Since(start); el > 180*time.Millisecond {
		t.Fatalf("elapsed=%v, serial would be 200ms+", el)
	}
}
