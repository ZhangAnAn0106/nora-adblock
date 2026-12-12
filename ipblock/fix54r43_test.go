package main

import (
	"net/netip"
	"testing"
	"time"
)

// r43: slow first upstream must not burn full timeout; hedged second wins.
func TestR43HedgedUpstream(t *testing.T) {
	old := exchangeFn
	defer func() { time.Sleep(2200 * time.Millisecond); exchangeFn = old }() // loser goroutine drains
	exchangeFn = func(up netip.AddrPort, domain string, qtype uint16, deadline time.Time) (dnsResponse, error) {
		if up.Addr().String() == "223.5.5.5" {
			time.Sleep(1500 * time.Millisecond) // slow/dead route
			return dnsResponse{}, errTimeout
		}
		return dnsResponse{Rcode: 0, Answers: []dnsAnswer{{IP: netip.MustParseAddr("1.2.3.4"), TTL: 60}}}, nil
	}
	t0 := time.Now()
	r := queryDomain([]string{"223.5.5.5", "119.29.29.29"}, "example.com", t0.Add(5*time.Second))
	if r.Status != statusOK || len(r.Answers) == 0 {
		t.Fatalf("status=%v answers=%v err=%v", r.Status, r.Answers, r.Err)
	}
	if el := time.Since(t0); el > time.Second {
		t.Fatalf("hedged query took %v, want <1s (hedge 250ms)", el)
	}
}

func TestR43OrderUpstreamsFastFirst(t *testing.T) {
	noteUpstreamRTT("223.5.5.5", 2*time.Second)
	noteUpstreamRTT("119.29.29.29", 20*time.Millisecond)
	got := orderUpstreams([]string{"223.5.5.5", "119.29.29.29"})
	if got[0] != "119.29.29.29" {
		t.Fatalf("order=%v want fast first", got)
	}
}
