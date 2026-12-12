package main

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	badDoHNetMu   sync.Mutex
	badDoHNetSeen = map[string]bool{}
)

// noteBadDoHNet logs a rejected doh_nets.txt line once per process. The
// file is user-editable, so a typo must be visible without flooding
// daemon.log every time the rules are re-applied.
func noteBadDoHNet(cidr string) {
	badDoHNetMu.Lock()
	seen := badDoHNetSeen[cidr]
	if len(badDoHNetSeen) < 256 { // fix54r37: hard cap
		badDoHNetSeen[cidr] = true
	} else {
		seen = true // table full: suppress rather than grow/log forever
	}
	badDoHNetMu.Unlock()
	if !seen {
		logf("doh_nets.txt: ignoring %q (IPv4 needs /24-/32, IPv6 needs /64-/128, no unspecified/loopback/link-local/multicast)", cidr)
	}
}

// warnBadDoHNets validates the user-editable CIDR table at startup even
// when DOH_FILTER is off: a typo must be visible in daemon.log right away
// instead of only when someone runs doh-check by hand.
func warnBadDoHNets() {
	loadDoHNets(false)
	loadDoHNets(true)
}

// loadDoHNets returns the CIDRs from <data>/doh_nets.txt that belong to
// the requested family. Values are re-read on every rule re-application
// (a few dozen lines, no measurable cost) so a `doh-check` save takes
// effect on the next fastTick without a daemon restart.
func loadDoHNets(v6 bool) []string {
	f, err := os.Open(filepath.Join(dataDir(), "doh_nets.txt"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] != "4" && fields[0] != "6" {
			noteBadDoHNet(fields[1])
			continue
		}
		isV6 := fields[0] == "6"
		if isV6 != v6 {
			continue
		}
		cidr := fields[1]
		if !validCIDR(cidr, isV6) {
			// doh-check rejects these too; the daemon must never abort on a
			// bad line, but it must say so once instead of failing silently.
			noteBadDoHNet(cidr)
			continue
		}
		out = append(out, cidr)
	}
	return out
}

// validCIDR is a strict check: v4 /24–/32, v6 /64–/128, plus address
// syntax. The daemon must never install a rule that doh-check would
// reject, otherwise a hand edit bypasses the script guard.
// 1.3.4 M3: implemented with netip.ParsePrefix so Go and the shell
// doh-check agree — the old hand-rolled splitter accepted "1:2:3:4:5:6:7"
// (7 groups, no "::") and a trailing colon, while the shell rejected
// them, and it rejected "::" while the shell accepts it. netip also
// rejects IPv4 leading zeros ("01.2.3.4"), which the old splitter let
// through. Known quirk (matches the shell): an IPv4-mapped address
// ("::ffff:1.2.3.4") parses as v6, so it lands in the v6 table.
func validCIDR(s string, v6 bool) bool {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	// fix54r3 (P2): never install a REJECT rule for unspecified /
	// loopback / link-local / multicast destinations. The prefix
	// floors already exclude the wide forms (0.0.0.0/0, ::/0,
	// 127.0.0.0/8, 169.254.0.0/16, fe80::/10), but narrow forms
	// inside the floors (127.0.0.1/32, ::1/128, fe80::1/128,
	// 169.254.1.0/24, 0.0.0.0/32) passed before and would break
	// local traffic. Unmap first so an IPv4-mapped loopback
	// ("::ffff:127.0.0.1") is caught too. Private LAN ranges stay
	// allowed (a LAN DoH endpoint is a legitimate target).
	a := p.Addr().Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() {
		return false
	}
	if v6 {
		if p.Addr().Is4() {
			return false
		}
		return p.Bits() >= 64 && p.Bits() <= 128
	}
	if !p.Addr().Is4() {
		return false
	}
	return p.Bits() >= 24 && p.Bits() <= 32
}

// dohRecorder writes doh_watch.log: one line per hour per endpoint, so a
// month of diagnostics stays under a few hundred KB.
type dohRecorder struct {
	mu     sync.Mutex
	path   string
	lastAt map[string]time.Time // key: name + "|" + hour bucket
}

func newDoHRecorder(dir string) *dohRecorder {
	return &dohRecorder{path: filepath.Join(dir, "doh_watch.log"), lastAt: make(map[string]time.Time)}
}

func (r *dohRecorder) record(name string, uid uint32) {
	if r == nil {
		return
	}
	now := time.Now()
	bucket := now.Truncate(time.Hour)
	key := name + "|" + strconv.FormatInt(bucket.Unix(), 10)
	// fix54r37: reserve the hour slot under the lock, file IO outside
	// it — record() runs in the packet decision path.
	r.mu.Lock()
	if _, seen := r.lastAt[key]; seen {
		r.mu.Unlock()
		return
	}
	r.lastAt[key] = now
	if len(r.lastAt) > 2048 { // month-long uptime guard, cheap rebuild
		for k, t := range r.lastAt {
			if now.Sub(t) > 48*time.Hour {
				delete(r.lastAt, k)
			}
		}
		if len(r.lastAt) > 4096 { // hard cap: still full of fresh keys
			r.lastAt = map[string]time.Time{key: now}
		}
	}
	r.mu.Unlock()
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(now.Format("2006-01-02 15:04") + " " + name + " " + strconv.FormatUint(uint64(uid), 10) + "\n")
	if st, err := f.Stat(); err == nil && st.Size() > 256*1024 {
		_ = os.Truncate(r.path, 0) // size cap: diagnostics, not an audit trail
	}
}
