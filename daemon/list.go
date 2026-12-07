package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DomainSet matches a name against a set of domains by suffix:
// an entry "example.com" matches "example.com" and any "*.example.com".
type DomainSet struct {
	set map[string]struct{}
}

func NewDomainSet() *DomainSet { return &DomainSet{set: make(map[string]struct{})} }

func (d *DomainSet) Add(name string) {
	name = normalizeDomain(name)
	if name != "" {
		d.set[name] = struct{}{}
	}
}

func (d *DomainSet) Len() int { return len(d.set) }

func (d *DomainSet) Match(name string) bool {
	name = normalizeDomain(name)
	for {
		if _, ok := d.set[name]; ok {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

func normalizeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*.")
	return s
}

// WildcardSet matches a name against glob patterns: "*" matches any
// run of characters (including dots); the pattern must match the whole
// domain. A leading "*." also matches the bare domain itself, so a
// "*.example.com" rule keeps the old "||*.example.com^" -> plain
// "example.com" behaviour of blocking the domain too.
type WildcardSet struct {
	patterns []string
}

func NewWildcardSet() *WildcardSet { return &WildcardSet{} }

func (w *WildcardSet) Add(pattern string) {
	pattern = normalizeWildcard(pattern)
	if pattern != "" && strings.Contains(pattern, "*") {
		w.patterns = append(w.patterns, pattern)
	}
}

func (w *WildcardSet) Len() int { return len(w.patterns) }

func (w *WildcardSet) Match(name string) bool {
	name = normalizeDomain(name)
	if name == "" {
		return false
	}
	for _, p := range w.patterns {
		if matchWildcard(p, name) {
			return true
		}
	}
	return false
}

// normalizeWildcard strips AdGuard rule syntax (|| / @@|| / | prefix,
// ^ / $ suffix), lowercases and trims. It keeps "*" (the glob) and
// rejects anything that is not a domain glob: regex rules ("/"),
// characters outside [a-z0-9.*-], or a pattern with no literal text.
func normalizeWildcard(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "@@||")
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimPrefix(s, "@@")
	s = strings.TrimPrefix(s, "|")
	if i := strings.IndexByte(s, '^'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '$'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || strings.Contains(s, "/") {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '*') {
			return ""
		}
	}
	lit := strings.ReplaceAll(s, "*", "")
	if lit == "" {
		return ""
	}
	hasAlnum := false
	for i := 0; i < len(lit); i++ {
		c := lit[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			hasAlnum = true
			break
		}
	}
	if !hasAlnum {
		return ""
	}
	return s
}

// matchWildcard reports whether domain matches the glob pattern.
// Segments between "*" must appear in order; a missing leading "*"
// anchors the first segment at the start, a missing trailing "*"
// anchors the last segment at the end. A pattern without "*" is an
// exact match (defensive: WildcardSet only stores patterns with "*").
func matchWildcard(pattern, domain string) bool {
	domain = normalizeDomain(domain)
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if domain == "" || pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return domain == pattern
	}
	// "*." prefix also matches the bare domain (see WildcardSet).
	if strings.HasPrefix(pattern, "*.") && domain == pattern[2:] {
		return true
	}
	segs := strings.Split(pattern, "*")
	pos := 0
	if !strings.HasPrefix(pattern, "*") {
		if !strings.HasPrefix(domain, segs[0]) {
			return false
		}
		pos = len(segs[0])
		segs = segs[1:]
	} else {
		segs = segs[1:] // leading "" from the split
	}
	trailing := ""
	if !strings.HasSuffix(pattern, "*") && len(segs) > 0 {
		trailing = segs[len(segs)-1]
		segs = segs[:len(segs)-1]
	}
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		i := strings.Index(domain[pos:], seg)
		if i < 0 {
			return false
		}
		pos += i + len(seg)
	}
	if trailing != "" {
		if !strings.HasSuffix(domain, trailing) {
			return false
		}
		if len(domain)-len(trailing) < pos {
			return false
		}
	}
	return true
}

func loadWildcardFile(path string) (*WildcardSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ws := NewWildcardSet()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		ws.Add(line)
	}
	return ws, sc.Err()
}
// rule text (AdGuard-style lines in a list file, or a downloaded
// subscription): labels of [a-z0-9-], never starting/ending with '-',
// at least one dot, total length capped.
func isValidDomain(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// parseAdGuardDomain extracts the single domain from one rule line in
// AdGuard / AdGuard Home syntax — "||domain^", "@@||domain^", a plain
// domain, or a "0.0.0.0 domain" hosts line — and reports whether the
// line yields a usable domain. Comment lines ("!"/"#") and empty lines
// yield ("", false); a line with options ("$third-party") is cut at
// "^"/"$" first, so only the domain part is kept.
func parseAdGuardDomain(line string) (string, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "!") || strings.HasPrefix(s, "#") {
		return "", false
	}
	s = strings.TrimPrefix(s, "@@||")
	s = strings.TrimPrefix(s, "||")
	s = strings.TrimPrefix(s, "@@")
	s = strings.TrimPrefix(s, "|")
	if i := strings.IndexByte(s, '^'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '$'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	// Hosts lines may carry a trailing comment ("0.0.0.0 domain # note"):
	// take fields[1] regardless of extra fields, matching the awk parser
	// (which uses $2 unconditionally). A plain domain with trailing
	// fields is still rejected, as before.
	if fields := strings.Fields(s); len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::") {
		s = fields[1]
	} else if len(fields) != 1 {
		return "", false
	}
	s = normalizeDomain(s)
	if !isValidDomain(s) {
		return "", false
	}
	return s, true
}

func loadDomainFile(path string) (*DomainSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ds := NewDomainSet()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		// AdGuard-style lines ("||domain^", "@@||domain^") carry the
		// domain with rule syntax attached: strip it, validate, keep
		// the domain. update-rules normally writes plain domains, so
		// this is a defence-in-depth path, not the main one.
		if strings.HasPrefix(line, "|") || strings.HasPrefix(line, "@") {
			if d, ok := parseAdGuardDomain(line); ok {
				ds.Add(d)
			}
			continue
		}
		// tolerate "0.0.0.0 domain" hosts-style lines, including a
		// trailing comment ("0.0.0.0 domain # note") — see
		// parseAdGuardDomain above; the awk parser keeps those too.
		if fields := strings.Fields(line); len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::") {
			line = fields[1]
		} else if len(fields) != 1 {
			continue
		}
		ds.Add(line)
	}
	return ds, sc.Err()
}

// ListManager owns the list files in the data dir and hot-reloads each
// on mtime change. Decision priority (highest first):
//
//	user_whitelist.txt > safety_whitelist.txt (local fuse, ~15 key
//	hosts: payments / OTA / time sync / Peace Elite login — never
//	downloaded, so a dead network can never false-block them) >
//	user_blocklist.txt (an explicit user block beats a cloud allow:
//	a cloud-allowlisted ad domain must still be blockable) >
//	whitelist.txt (cloud allow rules) >
//	allow_wildcard.txt (cloud allow wildcards, same level as the cloud
//	allow rules) >
//	blocklist.txt (cloud block rules) >
//	block_wildcard.txt (cloud block wildcards, same level as the cloud
//	block rules)
//
// v1.0.6: blocklist.txt / whitelist.txt are no longer a built-in
// snapshot — they are written by adblock.sh update-rules from the
// https sources in rule_sources.txt, and start life as empty
// placeholders (0 rules: nothing blocked, nothing false-blocked).
// v1.0.13: update-rules also writes block_wildcard.txt /
// allow_wildcard.txt (the "*" rules from the same sources, glob
// matched); before that, wildcard lines were silently dropped.
// v1.3.0: user_blocklist.txt moved above the cloud whitelist (it used
// to sit below it, so a cloud-allowlisted domain could never be
// blocked by the user).
type ListManager struct {
	mu          sync.RWMutex
	dir         string
	block       *DomainSet
	white       *DomainSet
	userBlock   *DomainSet
	userWhite   *DomainSet
	safetyWhite *DomainSet
	dohHosts    *DomainSet // doh_hosts.txt: DoH/HTTPDNS/DoT endpoints (opt-in, DOH_FILTER)
	blockWild   *WildcardSet
	whiteWild   *WildcardSet
	mods        map[string]time.Time
	// tempAllow (1.3.4 N3): domain -> expiry unix, from temp_allow.tsv
	// (written by adblock.sh temp-allow). A temporary user whitelist:
	// it wins over the cloud blocklist, never over an explicit user
	// block — the panel only offers it for domains the user just saw
	// blocked, so the two cannot disagree in practice. Expiry is
	// enforced at decision time as well as on reload, so a 10-minute
	// allow stops within one tick of expiring even if the file is
	// never touched again. Never persisted to user_whitelist.txt.
	tempAllow    map[string]int64
}

func NewListManager(dir string) *ListManager {
	return &ListManager{
		dir:         dir,
		block:       NewDomainSet(),
		white:       NewDomainSet(),
		userBlock:   NewDomainSet(),
		userWhite:   NewDomainSet(),
		safetyWhite: NewDomainSet(),
		dohHosts:    NewDomainSet(),
		blockWild:   NewWildcardSet(),
		whiteWild:   NewWildcardSet(),
		mods:        make(map[string]time.Time),
		tempAllow:   make(map[string]int64),
	}
}

func (lm *ListManager) path(name string) string { return filepath.Join(lm.dir, name) }

var listFiles = []string{"blocklist.txt", "whitelist.txt", "user_blocklist.txt", "user_whitelist.txt", "safety_whitelist.txt", "doh_hosts.txt"}
var wildFiles = []string{"block_wildcard.txt", "allow_wildcard.txt"}

func (lm *ListManager) setFor(name string, ds *DomainSet) {
	switch name {
	case "blocklist.txt":
		lm.block = ds
	case "whitelist.txt":
		lm.white = ds
	case "user_blocklist.txt":
		lm.userBlock = ds
	case "user_whitelist.txt":
		lm.userWhite = ds
	case "safety_whitelist.txt":
		lm.safetyWhite = ds
	case "doh_hosts.txt":
		lm.dohHosts = ds
	}
}

func (lm *ListManager) setWildFor(name string, ws *WildcardSet) {
	switch name {
	case "block_wildcard.txt":
		lm.blockWild = ws
	case "allow_wildcard.txt":
		lm.whiteWild = ws
	}
}

// reloadTempAllow re-reads temp_allow.tsv on every call and sweeps
// expired entries in the same pass (expiry is time-based, not mtime-based:
// a 10-minute allow must stop applying even if nothing rewrites the
// file). A deleted file clears the map.
func (lm *ListManager) reloadTempAllow() {
	p := lm.path("temp_allow.tsv")
	_, err := os.Stat(p)
	now := time.Now().Unix()
	lm.mu.Lock()
	defer lm.mu.Unlock()
	for d, exp := range lm.tempAllow {
		if exp <= now {
			delete(lm.tempAllow, d)
		}
	}
	if err != nil {
		lm.tempAllow = make(map[string]int64)
		return
	}
	// 不要用 mtime 做唯一变更信号：tmpfs/ext4 粗粒度时间戳下，同一秒内
	// 先写未来时间再改写为过期时间，mtime 相同，旧的早退会让过期条目
	// 永远留着（TestTempAllowExpiry 实测失败）。这个文件很小（临时放行
	// 条目通常个位数），每次 ReloadIfChanged 重读，开销可忽略且不会漏。
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	next := make(map[string]int64)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) != 2 {
			continue
		}
		exp, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || exp <= now {
			continue
		}
		if d := normalizeDomain(fields[0]); d != "" {
			next[d] = exp
		}
	}
	lm.tempAllow = next
}

// tempAllowedLocked reports whether name (or any parent domain) has a
// live temp allow. Caller must hold lm.mu (read or write).
func (lm *ListManager) tempAllowedLocked(name string) bool {
	name = normalizeDomain(name)
	now := time.Now().Unix()
	for {
		if exp, ok := lm.tempAllow[name]; ok && exp > now {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

// ReloadIfChanged re-reads any list whose file changed. A file that
// disappeared after being loaded reloads as empty, without touching
// the other lists.
func (lm *ListManager) ReloadIfChanged() bool {
	lm.reloadTempAllow()
	changed := false
	reload := func(name string, wild bool) {
		p := lm.path(name)
		st, err := os.Stat(p)
		if err != nil {
			lm.mu.Lock()
			if _, seen := lm.mods[name]; seen {
				if wild {
					lm.setWildFor(name, NewWildcardSet())
				} else {
					lm.setFor(name, NewDomainSet())
				}
				delete(lm.mods, name)
				changed = true
			}
			lm.mu.Unlock()
			return
		}
		if st.ModTime().Equal(lm.mods[name]) {
			return
		}
		if wild {
			ws, err := loadWildcardFile(p)
			if err != nil {
				return
			}
			lm.mu.Lock()
			lm.setWildFor(name, ws)
			lm.mods[name] = st.ModTime()
			lm.mu.Unlock()
			changed = true
			return
		}
		ds, err := loadDomainFile(p)
		if err != nil {
			return
		}
		lm.mu.Lock()
		lm.setFor(name, ds)
		lm.mods[name] = st.ModTime()
		lm.mu.Unlock()
		changed = true
	}
	for _, name := range listFiles {
		reload(name, false)
	}
	for _, name := range wildFiles {
		reload(name, true)
	}
	return changed
}

// Blocked applies the priority ladder: temp allow (N3, time-boxed) >
// user whitelist > safety whitelist > user blocklist > cloud whitelist
// (exact, then wildcard) > cloud blocklist (exact, then wildcard).
func (lm *ListManager) Blocked(name string) bool {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	if lm.tempAllowedLocked(name) {
		return false
	}
	if lm.userWhite.Match(name) {
		return false
	}
	if lm.safetyWhite.Match(name) {
		return false
	}
	if lm.userBlock.Match(name) {
		return true
	}
	if lm.white.Match(name) {
		return false
	}
	if lm.whiteWild.Match(name) {
		return false
	}
	if lm.block.Match(name) {
		return true
	}
	return lm.blockWild.Match(name)
}

// BlockedDoH reports whether name is a DoH/HTTPDNS/DoT endpoint the user
// asked to block (DOH_FILTER). The whitelists still win: a user or safety
// whitelist entry must be able to rescue an endpoint, otherwise blocking
// DoH could hard-break an app with no way back from the panel.
func (lm *ListManager) BlockedDoH(name string) bool {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	if lm.userWhite.Match(name) || lm.safetyWhite.Match(name) {
		return false
	}
	return lm.dohHosts.Match(name)
}

// MatchDoH is BlockedDoH without the whitelist check: DOH_WATCH uses it
// to report "this endpoint was seen", including ones the user whitelisted
// (the diagnostics page should show reality, not the effective decision).
func (lm *ListManager) MatchDoH(name string) bool {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.dohHosts.Match(name)
}

// DohCounts returns the number of DoH endpoints loaded.
func (lm *ListManager) DohCounts() int {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.dohHosts.Len()
}

// writeCounts persists the list sizes for adblock.sh status, so the
// panel no longer greps 120k lines 7 times per refresh (see §11).
// Called after every hot-reload and once after the initial load in
// run(); run() removes a stale file at startup.
func (lm *ListManager) writeCounts(dir string) {
	bc, wc, ub, uw, sc := lm.Counts()
	wb, wa := lm.WildCounts()
	body := fmt.Sprintf("block=%d\nallow=%d\nuser_block=%d\nuser_white=%d\nsafety=%d\nwild_block=%d\nwild_allow=%d\ndoh=%d\nupdated=%d\n",
		bc, wc, ub, uw, sc, wb, wa, lm.DohCounts(), time.Now().Unix())
	_ = os.WriteFile(filepath.Join(dir, "counts.env"), []byte(body), 0644)
}

// Counts returns (cloud block, cloud white, user block, user white,
// safety white) sizes. The safety count is last so existing callers
// that only need the first four keep working after adding one more
// receiver; main.go logs all five.
func (lm *ListManager) Counts() (int, int, int, int, int) {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.block.Len(), lm.white.Len(), lm.userBlock.Len(), lm.userWhite.Len(), lm.safetyWhite.Len()
}

// WildCounts returns (cloud block wildcards, cloud allow wildcards).
func (lm *ListManager) WildCounts() (int, int) {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.blockWild.Len(), lm.whiteWild.Len()
}
