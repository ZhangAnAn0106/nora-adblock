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
	// fix54r3 (P1-4): plain entries must pass isValidDomain. Before
	// this, a poisoned/corrupt list line like "com" (single label)
	// loaded as-is and suffix-matched the whole TLD. isValidDomain
	// matches adblock.sh validate_list (dotted labels of [a-z0-9-],
	// no underscore, no single label) plus the DNS length caps
	// (label <= 63, total <= 253) the shell regex omits.
	if name != "" && isValidDomain(name) {
		d.set[name] = struct{}{}
	}
}

func (d *DomainSet) Len() int {
	if d == nil {
		return 0
	}
	return len(d.set)
}

func (d *DomainSet) Match(name string) bool { return d.matchNorm(normalizeDomain(name)) }

// fix54r35: 已归一名字直查。Blocked 一次判定要过 8 张表，旧代码每张
// 表各 normalizeDomain 一次（ToLower 分配），DNS 热路径白付 7 次。
func (d *DomainSet) matchNorm(name string) bool {
	if d == nil || len(d.set) == 0 { // fix54r46 nil 守卫; r47 空表不走后缀扫描
		return false
	}
	// r50: one left-to-right dot scan; the old loop re-scanned
	// from the start with IndexByte for every suffix.
	if _, ok := d.set[name]; ok {
		return true
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			if _, ok := d.set[name[i+1:]]; ok {
				return true
			}
		}
	}
	return false
}

func normalizeDomain(s string) string {
	// r50 fast path: parser-produced names are already normalised
	// (lowercase, no surrounding space, no trailing dot, no "*."
	// prefix) — one scan proves it and skips four string calls on
	// every Blocked() judgement. Anything else takes the old path.
	if s != "" && s[len(s)-1] != '.' && !strings.HasPrefix(s, "*.") {
		clean := true
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' || c <= ' ' || c >= 0x7f {
				clean = false
				break
			}
		}
		if clean {
			return s
		}
	}
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimRight(s, ".") // fix54r46: 尾点归一化（SNI/Host 可带根点）
	s = strings.TrimPrefix(s, "*.")
	return s
}

// WildcardSet matches a name against glob patterns: "*" matches any
// run of characters (including dots); the pattern must match the whole
// domain. A leading "*." also matches the bare domain itself, so a
// "*.example.com" rule keeps the old "||*.example.com^" -> plain
// "example.com" behaviour of blocking the domain too.
// fix54r3 (P2 perf): patterns are pre-split once at Add time;
// Match used to strings.Split every pattern on every query.
type wildcardPattern struct {
	raw          string
	segs         []string // raw split on "*"
	leadingStar  bool
	trailingStar bool
	bare         string // "*.x" also matches "x" itself; "" otherwise
	req          string // r47: longest literal seg; must appear verbatim
}

func compileWildcard(pattern string) wildcardPattern {
	wp := wildcardPattern{
		raw:          pattern,
		segs:         strings.Split(pattern, "*"),
		leadingStar:  strings.HasPrefix(pattern, "*"),
		trailingStar: strings.HasSuffix(pattern, "*"),
	}
	if strings.HasPrefix(pattern, "*.") {
		wp.bare = pattern[2:]
	}
	for _, seg := range wp.segs {
		if len(seg) > len(wp.req) {
			wp.req = seg
		}
	}
	return wp
}

type WildcardSet struct {
	patterns []wildcardPattern
	bySuffix map[string][]wildcardPattern // fix54r33: 尾部字面后缀索引
	// r47: patterns that cannot suffix-index (trailing "*", dot-less
	// substring rules) used to be scanned in full on every Blocked()
	// — 147 patterns cost ~2.5us of the 3.1us wildcard-heavy judge.
	// They are now indexed by the first 4 bytes of their longest
	// literal segment (req): a match implies req, hence its gram,
	// is a substring of the name, so enumerating the name's 4-grams
	// finds every candidate. req shorter than 4 stays in others.
	byGram map[uint32][]wildcardPattern // r50: 4-byte gram as uint32 key (cheaper hash than string)
	others []wildcardPattern
}

func NewWildcardSet() *WildcardSet { return &WildcardSet{} }

func (w *WildcardSet) Add(pattern string) {
	pattern = normalizeWildcard(pattern)
	if pattern != "" && strings.Contains(pattern, "*") {
		wp := compileWildcard(pattern)
		w.patterns = append(w.patterns, wp)
		// fix54r33: 尾段是 .domain 字面时按后缀索引，Match 只查
		// 名字后缀命中的桶（147 条通配全扫 -> 个位数）。
		last := wp.segs[len(wp.segs)-1]
		if strings.HasPrefix(last, ".") && len(last) > 3 && !strings.Contains(last[1:], "*") {
			if w.bySuffix == nil {
				w.bySuffix = make(map[string][]wildcardPattern)
			}
			w.bySuffix[last[1:]] = append(w.bySuffix[last[1:]], wp)
		} else if len(wp.req) >= 4 {
			if w.byGram == nil {
				w.byGram = make(map[uint32][]wildcardPattern)
			}
			g := gramKey(wp.req)
			w.byGram[g] = append(w.byGram[g], wp)
		} else {
			w.others = append(w.others, wp)
		}
	}
}

func (w *WildcardSet) Len() int {
	if w == nil {
		return 0
	}
	return len(w.patterns)
}

func (w *WildcardSet) Match(name string) bool { return w.matchNorm(normalizeDomain(name)) }

func (w *WildcardSet) matchNorm(name string) bool { // fix54r35
	if w == nil || name == "" || len(w.patterns) == 0 { // fix54r46 nil 守卫; r47 空集快跳
		return false
	}
	// r50: suffix buckets first (most patterns live there; a hit
	// skips the gram scan entirely), empty indexes cost no map
	// lookups, and a gram repeated in the name checks its bucket
	// once. Any-match semantics are order-independent.
	if len(w.bySuffix) > 0 {
		n := name
		for {
			for _, p := range w.bySuffix[n] {
				if p.match(name) {
					return true
				}
			}
			i := strings.IndexByte(n, '.')
			if i < 0 {
				break
			}
			n = n[i+1:]
		}
	}
	for _, p := range w.others {
		if p.match(name) {
			return true
		}
	}
	if len(w.byGram) > 0 && len(name) >= 4 {
		var seen [16]uint32
		nSeen := 0
		for i := 0; i+4 <= len(name); i++ {
			g := gramKey(name[i:])
			dup := false
			for _, sg := range seen[:nSeen] {
				if sg == g {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			if nSeen < len(seen) {
				seen[nSeen] = g
				nSeen++
			}
			for _, p := range w.byGram[g] {
				if p.match(name) {
					return true
				}
			}
		}
	}
	return false
}

// gramKey packs the first 4 bytes of s (len >= 4) into a uint32.
func gramKey(s string) uint32 {
	return uint32(s[0])<<24 | uint32(s[1])<<16 | uint32(s[2])<<8 | uint32(s[3])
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
	if strings.Contains(s, "/") || !validWildcardPattern(s) {
		return ""
	}
	return s
}

// fix54r3 (P1-4): a wildcard must not be able to blanket-block the
// whole net. A poisoned cloud list previously could ship "*com*",
// "*.com" or "*a*" and every lookup matched. The boundary is set
// from the real cloud lists (ad-dns-rules blacklist/whitelist,
// checked 2026-12-12): of 149 accepted blacklist wildcards, 32 are
// dot-less substring rules like "*snssdk*" / "*umeng*" that are
// deliberate and cannot blanket-block, so "literal must contain a
// dot" would mis-kill them. Instead, s (already lowercased, rule
// syntax stripped) must satisfy ALL of:
//   - charset [a-z0-9.*-], length <= 253, some alnum literal;
//   - longest literal segment between "*"s >= 3 ("*a*", "*ad*qm*"
//     rejected);
//   - the literal dot-labels contain a specific label: with >= 2
//     labels, one label of length >= 3 that is not a common TLD
//     ("*.com", "*.com.cn", "*.co.uk", "*a.com" rejected;
//     "*ads.example.com*", "ads*.example.com", "p*.douyinpic.com"
//     accepted); with a single label, length >= 4 and not a common
//     TLD ("*com*", "*info*" rejected; "*snssdk*", "*kwai*"
//     accepted).
//
// On the real lists this rejects only "*ad*qm*" and "*ks.qm*.com"
// (plus "_https.*.*" which the old charset already rejected).
// parsecmd.go validWildcardAwk shares this check.
var commonTLDs = map[string]bool{
	"app": true, "arpa": true, "asia": true, "audio": true,
	"biz": true, "blog": true, "cc": true, "click": true,
	"cloud": true, "club": true, "cn": true, "com": true,
	"company": true, "corp": true, "dev": true, "digital": true,
	"download": true, "edu": true, "fun": true, "game": true,
	"games": true, "global": true, "gov": true, "group": true,
	"home": true, "host": true, "icu": true, "info": true,
	"int": true, "internal": true, "io": true, "lan": true,
	"link": true, "live": true, "local": true, "lol": true,
	"mail": true, "me": true, "media": true, "mil": true,
	"mobi": true, "name": true, "net": true, "network": true,
	"news": true, "online": true, "onion": true, "org": true,
	"photo": true, "pics": true, "play": true, "press": true,
	"pro": true, "run": true, "shop": true, "site": true,
	"space": true, "store": true, "stream": true, "systems": true,
	"tech": true, "today": true, "top": true, "tv": true,
	"video": true, "vip": true, "wang": true, "website": true,
	"wiki": true, "work": true, "world": true, "xin": true,
	"xyz": true, "zone": true,
}

func validWildcardPattern(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	hasAlnum := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '*') {
			return false
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			hasAlnum = true
		}
	}
	if !hasAlnum {
		return false
	}
	longestSeg := 0
	for _, seg := range strings.Split(s, "*") {
		if len(seg) > longestSeg {
			longestSeg = len(seg)
		}
	}
	if longestSeg < 3 {
		return false
	}
	var labels []string
	for _, lab := range strings.Split(strings.ReplaceAll(s, "*", ""), ".") {
		if lab != "" {
			labels = append(labels, lab)
		}
	}
	if len(labels) == 0 {
		return false
	}
	if len(labels) == 1 {
		return len(labels[0]) >= 4 && !commonTLDs[labels[0]]
	}
	for _, lab := range labels {
		if len(lab) >= 3 && !commonTLDs[lab] {
			return true
		}
	}
	return false
}

// matchWildcard reports whether domain matches the glob pattern.
// Segments between "*" must appear in order; a missing leading "*"
// anchors the first segment at the start, a missing trailing "*"
// anchors the last segment at the end. A pattern without "*" is an
// exact match (defensive: WildcardSet only stores patterns with "*").
// fix54r3: the matching core is wildcardPattern.match on pre-split
// segments; this wrapper keeps the old signature for callers/tests
// that hold a raw pattern string.
func matchWildcard(pattern, domain string) bool {
	domain = normalizeDomain(domain)
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if domain == "" || pattern == "" {
		return false
	}
	return compileWildcard(pattern).match(domain)
}

// match is matchWildcard's core; domain must already be normalized.
func (wp wildcardPattern) match(domain string) bool {
	if domain == "" || wp.raw == "" {
		return false
	}
	if !wp.leadingStar && !wp.trailingStar && len(wp.segs) == 1 {
		return domain == wp.raw
	}
	// "*." prefix also matches the bare domain (see WildcardSet).
	if wp.bare != "" && domain == wp.bare {
		return true
	}
	// r47: the longest literal segment must appear verbatim; one
	// SIMD substring scan rejects most non-candidates before the
	// segment walk. (bare==domain may not contain req when req is
	// the "*.x" tail, hence this check sits after the bare check.)
	if wp.req != "" && !strings.Contains(domain, wp.req) {
		return false
	}
	segs := wp.segs
	pos := 0
	lo := 1 // segs[0] is "" (leading "*") or the anchored prefix
	if !wp.leadingStar {
		if !strings.HasPrefix(domain, segs[0]) {
			return false
		}
		pos = len(segs[0])
	}
	hi := len(segs)
	trailing := ""
	if !wp.trailingStar && hi > lo {
		trailing = segs[hi-1]
		hi--
	}
	for _, seg := range segs[lo:hi] {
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

// fix54r46: loadWildcardFile also returns the $important wildcard set
// (lines parse-rules marked with a leading '!': "!*ads.example.com*")
// and, for the cloud block file (guard=true), drops wildcards that
// effectively whole-domain-match a protected domain (see
// wildcardEquivalentProtected). The allow file is unguarded: a cloud
// allow wildcard over a protected domain only exempts, and safety is
// the deliberate whole-allow path; dropping it would re-block apps.
func loadWildcardFile(path string, guard bool) (*WildcardSet, *WildcardSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	ws := NewWildcardSet()
	imp := NewWildcardSet()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		dst := ws
		if strings.HasPrefix(line, "!") {
			rest := line[1:]
			if !strings.Contains(rest, "*") || strings.ContainsAny(rest, " \t") {
				continue // "! comment" line
			}
			line, dst = rest, imp
		}
		if guard && wildcardEquivalentProtected(normalizeWildcard(line)) {
			continue
		}
		dst.Add(line)
	}
	return ws, imp, sc.Err()
}

// fix54r46: wildcardEquivalentProtected reports whether a block
// wildcard matches both a protected bare domain and an arbitrary
// subdomain of it — i.e. it is a whole-domain block in disguise
// ("*gifshow.com*", "*.qq.com", "*snssdk*"). Narrow patterns that
// only hit specific hosts ("ads*.gifshow.com", "*-plat.wsukwai.com")
// do not match the bare domain and are kept.
func wildcardEquivalentProtected(pattern string) bool {
	if pattern == "" || !strings.Contains(pattern, "*") {
		return false
	}
	wp := compileWildcard(pattern)
	for dom := range protectedBareDomains {
		if wp.match(dom) && wp.match("x."+dom) {
			return true
		}
	}
	return false
}

// fix54r46: sharedSuffixDenylist are public-suffix / shared-hosting
// suffixes a cloud list must never carry as a bare entry: suffix
// matching would block (or allow) every tenant under them
// ("||cloudfront.net^", "||github.io^", "||com.cn^"). Only the exact
// bare entry is dropped; specific tenant hosts stay blockable.
var sharedSuffixDenylist = map[string]bool{
	"cloudfront.net": true, "github.io": true, "gitlab.io": true,
	"googleapis.com": true, "googleusercontent.com": true,
	"amazonaws.com": true, "amazonaws.com.cn": true,
	"akamai.net": true, "akamaiedge.net": true, "akamaized.net": true,
	"edgesuite.net": true, "edgekey.net": true, "fastly.net": true,
	"azureedge.net": true, "azurefd.net": true, "cloudflare.net": true,
	"githubusercontent.com": true, "appspot.com": true,
	"firebaseapp.com": true, "web.app": true, "netlify.app": true,
	"vercel.app": true, "herokuapp.com": true, "s3.amazonaws.com": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true,
	"co.uk": true, "com.tw": true, "com.hk": true, "co.jp": true,
	"co.kr": true, "com.au": true, "com.br": true,
}

func isSharedSuffixBare(name string) bool {
	return sharedSuffixDenylist[normalizeDomain(name)]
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

// fix54r7: protectedBareDomains are key-app registrable domains that
// a cloud list must never block as a bare whole domain ("||gifshow.com^"
// suffix-matches every Kuaishou host and killed the app). Only the
// exact bare domain is guarded: ad subdomains under them (e.g.
// ad.partner.gifshow.com, ulogjs.gifshow.com) stay blockable, and an
// explicit user_blocklist entry is still respected (see loadDomainFile
// callers). parsecmd.go shares this table for parse-rules.
var protectedBareDomains = map[string]bool{
	// Kuaishou
	"gifshow.com": true, "ksapisrv.com": true, "kwaizt.com": true,
	"kuaishouzt.com": true, "wsukwai.com": true, "yximgs.com": true,
	"kuaishou.com": true, "kwai.com": true, "kwaishop.com": true,
	"kuaixiaodian.com": true, "k-dyn.com": true, "kwaicdn.com": true,
	// Douyin / Toutiao
	"douyin.com": true, "snssdk.com": true, "toutiao.com": true,
	"byteimg.com": true, "bytedance.com": true,
	// WeChat / QQ, Alipay, Taobao, JD, Pinduoduo, Bilibili, Weibo, Baidu
	"qq.com": true, "wechat.com": true, "alipay.com": true,
	"taobao.com": true, "tmall.com": true, "jd.com": true,
	"pinduoduo.com": true, "yangkeduo.com": true,
	"bilibili.com": true, "bilivideo.com": true,
	"weibo.com": true, "weibo.cn": true, "baidu.com": true,
}

func isProtectedBareDomain(name string) bool {
	return protectedBareDomains[normalizeDomain(name)]
}

// fix54r7: loadDomainFile gained dropProtectedBare so the caller can
// distinguish files: only the cloud blocklist.txt is filtered (an
// already-downloaded bad list is rescued on load); user_blocklist.txt
// is never filtered (explicit user block wins), and neither are the
// whitelists/safety/doh files (safety legitimately holds bare
// alipay.com / wechat.com).
// fix54r46: cloud files (blocklist/whitelist) also return their
// $important set ("!domain" lines written by parse-rules) and drop
// shared-suffix bare entries on both sides (a bare cloudfront.net
// allow exempts every tenant just as a bare block kills them).
// dropProtectedBare stays blocklist-only.
func loadDomainFile(path string, dropProtectedBare bool) (*DomainSet, *DomainSet, error) {
	ds, imp, _, err := loadListFile(path, dropProtectedBare, true, nil)
	return ds, imp, err
}

// fix54r7: safety_whitelist.txt may now hold wildcard lines (e.g.
// "*-plat.wsukwai.com" for Kuaishou's rotating plat hosts): lines
// containing '*' go to a WildcardSet, plain lines keep the old
// DomainSet suffix behaviour.
func loadSafetyFile(path string) (*DomainSet, *WildcardSet, error) {
	ds, _, ws, err := loadListFile(path, false, false, NewWildcardSet())
	return ds, ws, err
}

func loadListFile(path string, dropProtectedBare, dropSharedBare bool, wild *WildcardSet) (*DomainSet, *DomainSet, *WildcardSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, wild, err
	}
	defer f.Close()
	ds := NewDomainSet()
	imp := NewDomainSet()
	addTo := func(dst *DomainSet, d string) {
		// fix54r7: bare whole-domain guard, cloud blocklist only.
		if dropProtectedBare && isProtectedBareDomain(d) {
			return
		}
		// fix54r46: shared-suffix bare guard, cloud lists.
		if dropSharedBare && isSharedSuffixBare(d) {
			return
		}
		dst.Add(d)
	}
	add := func(d string) { addTo(ds, d) }
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// fix54r46: "!domain" is the $important marker parse-rules
		// writes into cloud lists; "! comment" (space / not a valid
		// domain) stays a comment.
		if strings.HasPrefix(line, "!") {
			rest := normalizeDomain(line[1:])
			if isValidDomain(rest) && !strings.ContainsAny(line, " \t") {
				addTo(imp, rest)
			}
			continue
		}
		// fix54r7: safety wildcard lines (wild != nil only for
		// safety_whitelist.txt); other files keep dropping '*'
		// lines via DomainSet validation, as before.
		if wild != nil && strings.Contains(line, "*") {
			wild.Add(line)
			continue
		}
		// AdGuard-style lines ("||domain^", "@@||domain^") carry the
		// domain with rule syntax attached: strip it, validate, keep
		// the domain. update-rules normally writes plain domains, so
		// this is a defence-in-depth path, not the main one.
		if strings.HasPrefix(line, "|") || strings.HasPrefix(line, "@") {
			if d, ok := parseAdGuardDomain(line); ok {
				add(d)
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
		add(line)
	}
	return ds, imp, wild, sc.Err()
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
	safetyWild  *WildcardSet // fix54r7: '*' lines from safety_whitelist.txt
	dohHosts    *DomainSet   // doh_hosts.txt: DoH/HTTPDNS/DoT endpoints (opt-in, DOH_FILTER)
	blockWild   *WildcardSet
	whiteWild   *WildcardSet
	// fix54r46: $important sets ("!domain" / "!*wild*" lines in the
	// cloud files). Block-important beats cloud allow; allow-important
	// beats block-important (AdGuard semantics). User/safety still win.
	blockImportant     *DomainSet
	whiteImportant     *DomainSet
	blockImportantWild *WildcardSet
	whiteImportantWild *WildcardSet
	// fix54r3 (P1-7): change detection is mtime+size, not mtime
	// alone (coarse timestamps + same-second rewrites were missed).
	mods map[string]fileStamp
	// warned holds warn-once keys ("<file>:missing" etc.) so a
	// vanished/unreadable list logs once per episode, not per tick.
	warned map[string]bool
	// fix54r7: per-file actual load (file read) counts. Lets tests
	// prove a small-list fast reload never re-parses the big cloud
	// lists, and gives a cheap diagnostic if reloads ever spin.
	fileLoads map[string]int
	// tempAllow (1.3.4 N3): domain -> expiry unix, from temp_allow.tsv
	// (written by adblock.sh temp-allow). A temporary user whitelist:
	// fix54r46: ladder now enforces it — wins over cloud rules
	// (incl. $important), never over an explicit user
	// block — the panel only offers it for domains the user just saw
	// blocked, so the two cannot disagree in practice. Expiry is
	// enforced at decision time as well as on reload, so a 10-minute
	// allow stops within one tick of expiring even if the file is
	// never touched again. Never persisted to user_whitelist.txt.
	tempAllow map[string]int64
	// r47: cloud-list shrink guard state (see reload): first time a
	// given stamp was rejected for collapsing, so a persistent
	// legitimately-smaller list is eventually accepted.
	shrinkSince map[string]shrinkMark
}

type shrinkMark struct {
	stamp fileStamp
	since time.Time
}

// cloudShrinkAcceptAfter bounds the r47 shrink guard: a torn or
// truncated cloud-list write completes within seconds/minutes and
// its stamp keeps moving; the identical collapsed file still being
// there after this long is a deliberate new list, not a torn write.
var cloudShrinkAcceptAfter = 2 * time.Hour

// cloudListCollapsed reports whether a freshly parsed cloud list
// shrank implausibly versus the running one (r47). Only the four
// downloaded files are guarded: user/safety/doh lists are edited
// locally and clearing one is a legitimate user action that must
// apply at once. The floor keeps a small placeholder list (fresh
// install) from ever tripping the guard.
func cloudListCollapsed(name string, oldN, newN int) bool {
	switch name {
	case "blocklist.txt", "whitelist.txt", "block_wildcard.txt", "allow_wildcard.txt":
	default:
		return false
	}
	return oldN >= 100 && newN*2 < oldN
}

func NewListManager(dir string) *ListManager {
	return &ListManager{
		dir:                dir,
		block:              NewDomainSet(),
		white:              NewDomainSet(),
		userBlock:          NewDomainSet(),
		userWhite:          NewDomainSet(),
		safetyWhite:        NewDomainSet(),
		safetyWild:         NewWildcardSet(),
		dohHosts:           NewDomainSet(),
		blockWild:          NewWildcardSet(),
		whiteWild:          NewWildcardSet(),
		blockImportant:     NewDomainSet(),
		whiteImportant:     NewDomainSet(),
		blockImportantWild: NewWildcardSet(),
		whiteImportantWild: NewWildcardSet(),
		mods:               make(map[string]fileStamp),
		warned:             make(map[string]bool),
		fileLoads:          make(map[string]int),
		tempAllow:          make(map[string]int64),
	}
}

// r29: cloud lists live in the module dir data/ (removed on uninstall);
// user/safety/doh lists stay in the runtime data dir. NORA_LIST_DIR
// overrides for tests; missing module file falls back to data dir.
func (lm *ListManager) path(name string) string {
	switch name {
	case "blocklist.txt", "whitelist.txt", "block_wildcard.txt", "allow_wildcard.txt":
		ld := os.Getenv("NORA_LIST_DIR")
		if ld == "" {
			ld = "/data/adb/modules/nora_adblock/data"
		}
		p := filepath.Join(ld, name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join(lm.dir, name)
}

var listFiles = []string{"blocklist.txt", "whitelist.txt", "user_blocklist.txt", "user_whitelist.txt", "safety_whitelist.txt", "doh_hosts.txt"}
var wildFiles = []string{"block_wildcard.txt", "allow_wildcard.txt"}

// fix54r7: smallListFiles are the user/safety lists checked on the
// fast tick (~2s): an allow/block edit takes effect within one fast
// tick instead of waiting for the 15s slow tick. The big cloud lists
// (blocklist/whitelist + both wildcard files, ~117k rules) stay on
// the slow tick only, and a small-list change never re-parses them.
// temp_allow.tsv is re-read by every reload call (reloadTempAllow).
var smallListFiles = []string{"user_blocklist.txt", "user_whitelist.txt", "safety_whitelist.txt", "doh_hosts.txt"}

// fix54r7: reloadTriggerFile is the script->daemon signal: adblock.sh
// allow/temp-allow/save-user*/list-commit writes $DATA/reload.trigger
// after changing a small list; the daemon's fast tick consumes it and
// force-reloads the small lists even if mtime+size look unchanged
// (same-second same-size rewrite). Content is ignored.
const reloadTriggerFile = "reload.trigger"

// ConsumeReloadTrigger reports (and clears) a pending trigger file.
// The file is removed BEFORE the reload it requests, so a trigger
// written during that reload survives for the next fast tick.
func (lm *ListManager) ConsumeReloadTrigger() bool {
	p := lm.path(reloadTriggerFile)
	if _, err := os.Stat(p); err != nil {
		return false
	}
	_ = os.Remove(p)
	return true
}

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
	now := time.Now().Unix()
	// fix54r37: read the file OUTSIDE lm.mu. The old code held the
	// write lock across open+scan, stalling every Blocked() decision
	// (RLock) behind file IO on each tick. Only the swap is locked.
	// 不要用 mtime 做唯一变更信号：tmpfs/ext4 粗粒度时间戳下，同一秒内
	// 先写未来时间再改写为过期时间，mtime 相同，旧的早退会让过期条目
	// 永远留着（TestTempAllowExpiry 实测失败）。这个文件很小（临时放行
	// 条目通常个位数），每次 ReloadIfChanged 重读，开销可忽略且不会漏。
	next := make(map[string]int64)
	f, err := os.Open(p)
	if err != nil {
		// Deleted/unreadable file clears the map (expiry sweep is
		// subsumed: an empty map allows nothing).
		lm.mu.Lock()
		lm.tempAllow = next
		lm.mu.Unlock()
		return
	}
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
		if d := normalizeDomain(fields[0]); d != "" && len(next) < 10000 {
			next[d] = exp
		}
	}
	f.Close()
	lm.mu.Lock()
	lm.tempAllow = next
	lm.mu.Unlock()
}

// tempAllowedLocked reports whether name (or any parent domain) has a
// live temp allow. Caller must hold lm.mu (read or write).
func (lm *ListManager) tempAllowedLocked(name string) bool {
	return lm.tempAllowedNormLocked(normalizeDomain(name))
}

func (lm *ListManager) tempAllowedNormLocked(name string) bool { // fix54r35
	if len(lm.tempAllow) == 0 { // r47: the common case costs no clock read
		return false
	}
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

// fileStamp is the fix54r3 change-detection key for one list file:
// mtime AND size must both match the loaded stamp to skip a reload.
type fileStamp struct {
	mod  time.Time
	size int64
}

func stampOf(st os.FileInfo) fileStamp { return fileStamp{mod: st.ModTime(), size: st.Size()} }

func (a fileStamp) equal(b fileStamp) bool { return a.size == b.size && a.mod.Equal(b.mod) }

// ReloadIfChanged re-reads any list whose file changed.
//
// fix54r3 (P1-7) hot-reload hardening, all inside list.go (the
// signature is unchanged; main.go needs no change):
//   - change = mtime+size both compared (was mtime only);
//   - after loading, the file is re-stat'ed; if the stamp moved
//     during the load (writer replaced/truncated it mid-read) the
//     load is retried up to 3 times, then the previous set is kept
//     and the stamp left stale so the next tick retries;
//   - a file that disappears after being loaded keeps its previous
//     set and warns once per episode (was: silently emptied, which
//     could unblock everything if an update round deleted a file);
//     a never-loaded missing file stays empty without warning;
//   - all changed files are loaded first, then swapped in under a
//     single lock hold, so Blocked never sees a half-updated group
//     (e.g. new blocklist with old whitelist).
//
// ReloadIfChanged must be called from one goroutine at a time (the
// main tick); Blocked/Counts may run concurrently. It reloads every
// list (slow tick / startup).
func (lm *ListManager) ReloadIfChanged() bool {
	return lm.reload(listFiles, wildFiles, false)
}

// ReloadSmallIfChanged is the fast-tick (~2s) path (fix54r7): it
// checks only smallListFiles plus temp_allow.tsv, so a user
// allow/block, safety or temp-allow edit is effective within one
// fast tick and the big cloud lists are not even stat'ed, let alone
// re-parsed. force (a consumed reload.trigger) re-reads the small
// files even when their mtime+size stamps look unchanged.
func (lm *ListManager) ReloadSmallIfChanged(force bool) bool {
	return lm.reload(smallListFiles, nil, force)
}

func (lm *ListManager) reload(names, wildNames []string, force bool) bool {
	lm.reloadTempAllow()
	type pending struct {
		name  string
		wild  bool
		ds    *DomainSet
		imp   *DomainSet
		ws    *WildcardSet
		impWs *WildcardSet
		stamp fileStamp
	}
	var pend []pending
	warnOnce := func(key, format string, args ...interface{}) {
		if !lm.warned[key] {
			lm.warned[key] = true
			logf(format, args...)
		}
	}
	consider := func(name string, wild bool) {
		p := lm.path(name)
		st, err := os.Stat(p)
		if err != nil {
			if _, seen := lm.mods[name]; seen {
				warnOnce(name+":missing",
					"warning: list file %s disappeared; keeping previous entries until it returns", name)
			}
			return
		}
		delete(lm.warned, name+":missing")
		stamp := stampOf(st)
		if !force {
			if prev, seen := lm.mods[name]; seen && prev.equal(stamp) {
				return
			}
		}
		for attempt := 0; ; attempt++ {
			if lm.fileLoads == nil {
				lm.fileLoads = make(map[string]int)
			}
			lm.fileLoads[name]++ // fix54r7: actual file read
			var ds, imp *DomainSet
			var ws, impWs *WildcardSet
			var lerr error
			if wild {
				// fix54r46: block wildcards get the protected
				// whole-domain guard; allow wildcards do not.
				ws, impWs, lerr = loadWildcardFile(p, name == "block_wildcard.txt")
			} else if name == "safety_whitelist.txt" {
				// fix54r7: safety plain + wildcard in one load.
				ds, ws, lerr = loadSafetyFile(p)
			} else if name == "blocklist.txt" || name == "whitelist.txt" {
				// fix54r7/r46: cloud lists drop protected (block
				// only) and shared-suffix bare entries, and carry
				// their $important set.
				ds, imp, lerr = loadDomainFile(p, name == "blocklist.txt")
			} else {
				// user/doh lists verbatim (explicit entries win).
				ds, _, _, lerr = loadListFile(p, false, false, nil)
			}
			if lerr != nil {
				warnOnce(name+":load", "warning: loading list file %s failed (%v); keeping previous entries", name, lerr)
				return
			}
			st2, serr := os.Stat(p)
			if serr == nil && stampOf(st2).equal(stamp) {
				pend = append(pend, pending{name: name, wild: wild, ds: ds, imp: imp, ws: ws, impWs: impWs, stamp: stamp})
				return
			}
			if attempt >= 2 {
				warnOnce(name+":unstable", "warning: list file %s kept changing during load; keeping previous entries", name)
				return
			}
			if serr != nil {
				// Vanished mid-load: keep the previous set; the
				// next tick's stat reports it as missing.
				return
			}
			stamp = stampOf(st2) // retry against the newer stamp
		}
	}
	for _, name := range names {
		consider(name, false)
	}
	for _, name := range wildNames {
		consider(name, true)
	}
	if len(pend) == 0 {
		return false
	}
	// r47 shrink guard: a cloud update that lands torn/truncated
	// (empty file, half the lines, an HTML error page that parses
	// to near-nothing) used to swap straight in — interception
	// silently collapsed until the next good update, and the swap
	// also flushed every decision cache. Parse errors and vanished
	// files already kept the old set; a successful parse of a
	// collapsed file now does too. The stamp is NOT recorded, so
	// the next tick retries (the writer may still be finishing);
	// warnOnce keeps the log to one line per episode. The same
	// stamp persisting past cloudShrinkAcceptAfter is accepted as
	// a deliberate smaller list.
	{
		kept := pend[:0]
		for _, pd := range pend {
			oldN, newN := lm.cloudCounts(pd.name, pd.ds, pd.imp, pd.ws, pd.impWs)
			if !cloudListCollapsed(pd.name, oldN, newN) {
				delete(lm.shrinkSince, pd.name)
				kept = append(kept, pd)
				continue
			}
			if lm.shrinkSince == nil {
				lm.shrinkSince = make(map[string]shrinkMark)
			}
			mark, seen := lm.shrinkSince[pd.name]
			if !seen || !mark.stamp.equal(pd.stamp) {
				mark = shrinkMark{stamp: pd.stamp, since: time.Now()}
				lm.shrinkSince[pd.name] = mark
			}
			if time.Since(mark.since) >= cloudShrinkAcceptAfter {
				logf("warning: list file %s stayed collapsed (%d -> %d entries) for %v; accepting it as the new list", pd.name, oldN, newN, cloudShrinkAcceptAfter)
				delete(lm.shrinkSince, pd.name)
				kept = append(kept, pd)
				continue
			}
			warnOnce(pd.name+":shrink",
				"warning: list file %s collapsed (%d -> %d entries); keeping previous entries until a plausible list returns", pd.name, oldN, newN)
		}
		pend = kept
		if len(pend) == 0 {
			return false
		}
	}
	lm.mu.Lock()
	for _, pd := range pend {
		if pd.wild {
			lm.setWildFor(pd.name, pd.ws)
			if pd.impWs != nil { // fix54r46
				if pd.name == "block_wildcard.txt" {
					lm.blockImportantWild = pd.impWs
				} else {
					lm.whiteImportantWild = pd.impWs
				}
			}
		} else {
			lm.setFor(pd.name, pd.ds)
			if pd.imp != nil { // fix54r46
				if pd.name == "blocklist.txt" {
					lm.blockImportant = pd.imp
				} else if pd.name == "whitelist.txt" {
					lm.whiteImportant = pd.imp
				}
			}
			if pd.name == "safety_whitelist.txt" && pd.ws != nil {
				lm.safetyWild = pd.ws // fix54r7
			}
		}
		lm.mods[pd.name] = pd.stamp
		delete(lm.warned, pd.name+":load")
		delete(lm.warned, pd.name+":unstable")
	}
	lm.mu.Unlock()
	return true
}

// cloudCounts returns (running, freshly parsed) entry counts for
// one cloud file, $important sets included (r47 shrink guard).
// Non-cloud files report (0,0) and never trip the guard.
func (lm *ListManager) cloudCounts(name string, ds, imp *DomainSet, ws, impWs *WildcardSet) (int, int) {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	switch name {
	case "blocklist.txt":
		return lm.block.Len() + lm.blockImportant.Len(), ds.Len() + imp.Len()
	case "whitelist.txt":
		return lm.white.Len() + lm.whiteImportant.Len(), ds.Len() + imp.Len()
	case "block_wildcard.txt":
		return lm.blockWild.Len() + lm.blockImportantWild.Len(), ws.Len() + impWs.Len()
	case "allow_wildcard.txt":
		return lm.whiteWild.Len() + lm.whiteImportantWild.Len(), ws.Len() + impWs.Len()
	}
	return 0, 0
}

// Blocked applies the priority ladder (fix54r46):
// user whitelist > safety whitelist > user blocklist >
// temp allow (time-boxed panel rescue; never covers a user block) >
// cloud allow $important > cloud block $important >
// cloud whitelist (exact, then wildcard) > cloud blocklist.
func (lm *ListManager) Blocked(name string) bool {
	name = normalizeDomain(name) // fix54r35: 全表共用一次归一
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.blockedLocked(name)
}

// blockedLocked is Blocked on an already-normalised name; caller
// holds lm.mu (read or write). r50 split out so combined
// decisions share one lock + one normalisation.
func (lm *ListManager) blockedLocked(name string) bool {
	if lm.userWhite.matchNorm(name) {
		return false
	}
	if lm.safetyWhite.matchNorm(name) || lm.safetyWild.matchNorm(name) {
		return false
	}
	if lm.userBlock.matchNorm(name) {
		return true
	}
	if lm.tempAllowedNormLocked(name) {
		return false
	}
	if lm.whiteImportant.matchNorm(name) || lm.whiteImportantWild.matchNorm(name) {
		return false
	}
	if lm.blockImportant.matchNorm(name) || lm.blockImportantWild.matchNorm(name) {
		return true
	}
	if lm.white.matchNorm(name) {
		return false
	}
	if lm.whiteWild.matchNorm(name) {
		return false
	}
	if lm.block.matchNorm(name) {
		return true
	}
	return lm.blockWild.matchNorm(name)
}

// BlockedDoH reports whether name is a DoH/HTTPDNS/DoT endpoint the user
// asked to block (DOH_FILTER). The whitelists still win: a user or safety
// whitelist entry must be able to rescue an endpoint, otherwise blocking
// DoH could hard-break an app with no way back from the panel.
func (lm *ListManager) BlockedDoH(name string) bool {
	name = normalizeDomain(name) // fix54r35
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.blockedDoHLocked(name)
}

func (lm *ListManager) blockedDoHLocked(name string) bool {
	if lm.userWhite.matchNorm(name) || lm.safetyWhite.matchNorm(name) || lm.safetyWild.matchNorm(name) {
		return false
	}
	// fix54r46: a user block beats temp allow / cloud allow here too,
	// mirroring Blocked(); temp allow and cloud allow (incl.
	// $important) rescue a DoH endpoint the panel user just allowed.
	if lm.userBlock.matchNorm(name) {
		return lm.dohHosts.matchNorm(name)
	}
	if lm.tempAllowedNormLocked(name) || lm.white.matchNorm(name) ||
		lm.whiteWild.matchNorm(name) || lm.whiteImportant.matchNorm(name) ||
		lm.whiteImportantWild.matchNorm(name) {
		return false
	}
	return lm.dohHosts.matchNorm(name)
}

// DecideDNS is the DNS handler's combined decision (r50): the
// Blocked / BlockedDoH / MatchDoH triple under one lock and one
// normalisation, instead of up to three of each per query.
// Semantics are exactly the three calls it replaces.
func (lm *ListManager) DecideDNS(name string, dohFilter, dohWatch bool) (blocked, dohOnly, dohMatch bool) {
	name = normalizeDomain(name)
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	rule := lm.blockedLocked(name)
	dohOnly = !rule && dohFilter && lm.blockedDoHLocked(name)
	dohMatch = dohWatch && lm.dohHosts.matchNorm(name)
	return rule || dohOnly, dohOnly, dohMatch
}

// BlockedAndDoH is the SNI handler's pair (r50): ad-blocklist and
// DoH-table verdicts under one lock/normalisation. Either side
// may be disabled by its switch (wantRule/wantDoH false -> false,
// and its tables are not scanned).
func (lm *ListManager) BlockedAndDoH(name string, wantRule, wantDoH bool) (rule, doh bool) {
	name = normalizeDomain(name)
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	if wantRule {
		rule = lm.blockedLocked(name)
	}
	if wantDoH {
		doh = lm.blockedDoHLocked(name)
	}
	return rule, doh
}

// ExplicitAllow reports whether name is covered by an explicit
// allow entry (temp_allow / user whitelist / safety / cloud
// whitelist, exact or wildcard) — as opposed to merely absent
// from the blocklist. fix55-taskB: ECH IP-fallback learning only
// records an allow veto for explicitly allowed names, so an
// ordinary unlisted domain sharing a CDN IP cannot poison the
// veto and let ad ECH traffic through.
func (lm *ListManager) ExplicitAllow(name string) bool {
	name = normalizeDomain(name) // fix54r35
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.tempAllowedNormLocked(name) || lm.userWhite.matchNorm(name) ||
		lm.safetyWhite.matchNorm(name) || lm.safetyWild.matchNorm(name) ||
		lm.white.matchNorm(name) || lm.whiteWild.matchNorm(name) ||
		lm.whiteImportant.matchNorm(name) || lm.whiteImportantWild.matchNorm(name)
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
	// fix54r3: atomic write (tmp with pid + rename) so a panel read
	// never sees a half-written counts.env.
	tmp := filepath.Join(dir, fmt.Sprintf("counts.env.tmp.%d", os.Getpid()))
	if err := os.WriteFile(tmp, []byte(body), 0644); err == nil {
		_ = os.Rename(tmp, filepath.Join(dir, "counts.env"))
	}
}

// Counts returns (cloud block, cloud white, user block, user white,
// safety white) sizes. The safety count is last so existing callers
// that only need the first four keep working after adding one more
// receiver; main.go logs all five.
// fix54r7: the safety count includes safety wildcard lines, so
// counts.env safety=<n> stays the total number of safety entries the
// panel expects (no new field, no broken parsing).
func (lm *ListManager) Counts() (int, int, int, int, int) {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.block.Len() + lm.blockImportant.Len(), lm.white.Len() + lm.whiteImportant.Len(), lm.userBlock.Len(), lm.userWhite.Len(), lm.safetyWhite.Len() + lm.safetyWild.Len() // fix54r46: $important 计入云端条数
}

// SafetyWildCount returns safety wildcard lines (fix54r13: logged at
// startup/reload so真机 can verify通配 actually loaded).
func (lm *ListManager) SafetyWildCount() int {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.safetyWild.Len()
}

// WildCounts returns (cloud block wildcards, cloud allow wildcards).
func (lm *ListManager) WildCounts() (int, int) {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.blockWild.Len() + lm.blockImportantWild.Len(), lm.whiteWild.Len() + lm.whiteImportantWild.Len() // fix54r46
}
