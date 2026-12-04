package main

import (
	"bufio"
	"os"
	"path/filepath"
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
//	user_whitelist.txt > safety_whitelist.txt (local fuse, ~20 key
//	domains: payments / system services / Peace Elite login — never
//	downloaded, so a dead network can never false-block them) >
//	whitelist.txt (cloud allow rules) >
//	allow_wildcard.txt (cloud allow wildcards, same level as the cloud
//	allow rules) >
//	user_blocklist.txt > blocklist.txt (cloud block rules) >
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
type ListManager struct {
	mu          sync.RWMutex
	dir         string
	block       *DomainSet
	white       *DomainSet
	userBlock   *DomainSet
	userWhite   *DomainSet
	safetyWhite *DomainSet
	blockWild   *WildcardSet
	whiteWild   *WildcardSet
	mods        map[string]time.Time
}

func NewListManager(dir string) *ListManager {
	return &ListManager{
		dir:         dir,
		block:       NewDomainSet(),
		white:       NewDomainSet(),
		userBlock:   NewDomainSet(),
		userWhite:   NewDomainSet(),
		safetyWhite: NewDomainSet(),
		blockWild:   NewWildcardSet(),
		whiteWild:   NewWildcardSet(),
		mods:        make(map[string]time.Time),
	}
}

func (lm *ListManager) path(name string) string { return filepath.Join(lm.dir, name) }

var listFiles = []string{"blocklist.txt", "whitelist.txt", "user_blocklist.txt", "user_whitelist.txt", "safety_whitelist.txt"}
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

// ReloadIfChanged re-reads any list whose file changed. A file that
// disappeared after being loaded reloads as empty, without touching
// the other lists.
func (lm *ListManager) ReloadIfChanged() bool {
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

// Blocked applies the priority ladder.
func (lm *ListManager) Blocked(name string) bool {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	if lm.userWhite.Match(name) {
		return false
	}
	if lm.safetyWhite.Match(name) {
		return false
	}
	if lm.white.Match(name) {
		return false
	}
	if lm.whiteWild.Match(name) {
		return false
	}
	if lm.userBlock.Match(name) {
		return true
	}
	if lm.block.Match(name) {
		return true
	}
	return lm.blockWild.Match(name)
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
