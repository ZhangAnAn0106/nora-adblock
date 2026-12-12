package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR48ECHOuterNameBlockOnly(t *testing.T) {
	for _, hello := range [][]byte{
		buildHelloExts(sniExt("ads.example.com"), echExt()),
		buildHelloExts(echExt(), sniExt("ads.example.com")),
	} {
		name, st := parseTLSServerNameState(hello)
		if st != sniECH || name != "ads.example.com" {
			t.Errorf("ECH outer = (%q,%v), want ads.example.com sniECH", name, st)
		}
		if _, ok := parseTLSServerName(hello); ok {
			t.Error("parseTLSServerName must not surface ECH outer as found")
		}
	}
	quicHello := buildHelloExts(sniExt("ads.example.com"), echExt())[5:]
	name, err := sniFromClientHello(quicHello)
	if name != "ads.example.com" || err == nil {
		t.Errorf("QUIC ECH outer = (%q,%v)", name, err)
	}
	d := &daemon{}
	if d.echOuterBlocked("cloudflare-ech.com", 443, Config{SNIFilter: true}) {
		t.Error("known ECH public name must never block-only judge")
	}
	if d.echOuterBlocked("", 443, Config{SNIFilter: true}) {
		t.Error("empty outer name must not block")
	}
}

func TestR48Relay1053RootOnlyAndDoHNets(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "doh_nets.txt"), []byte("4 8.8.8.8/32\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{DNSFilter: true, DNSCaptureRoot: true, DOHFilter: true, SNIFilter: true}
	found := 0
	for _, c := range setupCommands(cfg, []int{0}, false) {
		j := strings.Join(c, " ")
		if strings.Contains(j, "--sport 1053") {
			found++
			if !strings.Contains(j, "--uid-owner 0") {
				t.Errorf("1053 rule not root-scoped: %s", j)
			}
		}
	}
	if found != 2 {
		t.Errorf("1053 rules=%d want 2", found)
	}
	// DoH CIDR REJECT must precede connmark RETURN and cover 80/443/853.
	cmds := rejectCommands(cfg, []int{0}, false, false)
	connIdx, dohIdx := -1, -1
	ports := map[string]bool{}
	for i, c := range cmds {
		j := strings.Join(c, " ")
		if strings.Contains(j, "connmark") && connIdx < 0 {
			connIdx = i
		}
		if strings.Contains(j, "REJECT") && strings.Contains(j, "8.8.8.8") {
			if dohIdx < 0 {
				dohIdx = i
			}
			ports[j] = true
		}
	}
	if dohIdx < 0 || (connIdx >= 0 && dohIdx > connIdx) {
		t.Errorf("doh reject idx=%d connmark idx=%d, want doh first", dohIdx, connIdx)
	}
	for _, want := range []string{"tcp --dport 80", "tcp --dport 443", "tcp --dport 853", "udp --dport 853"} {
		ok := false
		for j := range ports {
			if strings.Contains(j, want) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("doh nets missing %s", want)
		}
	}
}
