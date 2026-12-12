package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ---- 名单读取 ----

// 名单文件与归属。files_missing 顺序照原版实测：
// blocklist,user_blocklist,whitelist,user_whitelist,safety_whitelist。
var (
	blockFiles = []string{"blocklist.txt", "user_blocklist.txt"}
	allowFiles = []string{"whitelist.txt", "user_whitelist.txt", "safety_whitelist.txt"}
)

type domainSets struct {
	Block map[string]bool
	Allow map[string]bool
	// fix54r7: allow-side wildcard patterns (whitelist /
	// user_whitelist / safety_whitelist lines containing '*', e.g.
	// safety's "*-plat.wsukwai.com"). They are no longer skipped:
	// they cover Block domains and cache entries by glob match.
	AllowWild []string
	// fix54r46: $important block domains ("!domain" in blocklist).
	// Cloud allow coverage must not delete them from the IP table,
	// mirroring the daemon ladder.
	Important       map[string]bool
	SkippedWildcard int
	FilesMissing    []string
	// fix54r37: precompiled wildcard index (suffix buckets). The old
	// allowCovered scanned every pattern for every block domain and
	// re-split the pattern on each call: loadDomains on the real
	// lists took ~554ms / ~264MB of allocations.
	wildIdx *wildIndex
}

// fix54r7: protectedBareDomains 与 daemon list.go 同表——关键 App
// 主域的裸整域绝不进 IP 拦截（云端黑名单 ||gifshow.com^ 等误杀
// 快手）。只护恰等于清单的裸域，广告子域照拦。
var protectedBareDomains = map[string]bool{
	"gifshow.com": true, "ksapisrv.com": true, "kwaizt.com": true,
	"kuaishouzt.com": true, "wsukwai.com": true, "yximgs.com": true,
	"kuaishou.com": true, "kwai.com": true, "kwaishop.com": true,
	"kuaixiaodian.com": true, "k-dyn.com": true, "kwaicdn.com": true,
	"douyin.com": true, "snssdk.com": true, "toutiao.com": true,
	"byteimg.com": true, "bytedance.com": true,
	"qq.com": true, "wechat.com": true, "alipay.com": true,
	"taobao.com": true, "tmall.com": true, "jd.com": true,
	"pinduoduo.com": true, "yangkeduo.com": true,
	"bilibili.com": true, "bilivideo.com": true,
	"weibo.com": true, "weibo.cn": true, "baidu.com": true,
}

func isProtectedBareDomain(name string) bool {
	return protectedBareDomains[normalizeDomain(name)]
}

// fix54r46: shared-suffix bare entries (cloudfront.net/github.io/
// googleapis.com/amazonaws.com/com.cn...) never resolve into the IP
// table; mirrors daemon sharedSuffixDenylist (block side here).
var sharedSuffixBare = map[string]bool{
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
	return sharedSuffixBare[normalizeDomain(name)]
}

// compiledWild is a pre-split allow wildcard (fix54r37).
type compiledWild struct {
	raw      string
	segs     []string
	leading  bool
	trailing bool
	bare     string // "*.x" also matches "x"
}

func compileWild(pattern string) compiledWild {
	cw := compiledWild{
		raw:      pattern,
		segs:     strings.Split(pattern, "*"),
		leading:  strings.HasPrefix(pattern, "*"),
		trailing: strings.HasSuffix(pattern, "*"),
	}
	if strings.HasPrefix(pattern, "*.") {
		cw.bare = pattern[2:]
	}
	return cw
}

func (cw compiledWild) match(domain string) bool {
	if cw.raw == "" || domain == "" {
		return false
	}
	if cw.bare != "" && domain == cw.bare {
		return true
	}
	segs := cw.segs
	pos := 0
	lo := 1
	if !cw.leading {
		if !strings.HasPrefix(domain, segs[0]) {
			return false
		}
		pos = len(segs[0])
	}
	hi := len(segs)
	tail := ""
	if !cw.trailing && hi > lo {
		tail = segs[hi-1]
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
	if tail != "" {
		if !strings.HasSuffix(domain, tail) || len(domain)-len(tail) < pos {
			return false
		}
	}
	return true
}

// wildIndex buckets patterns by their literal dot-suffix tail
// (".example.com" -> bucket "example.com"); patterns without such a
// tail (substring rules like "*snssdk*") go to others and are always
// checked — there are only a few dozen of those.
type wildIndex struct {
	bySuffix map[string][]compiledWild
	others   []compiledWild
}

func buildWildIndex(patterns []string) *wildIndex {
	idx := &wildIndex{bySuffix: make(map[string][]compiledWild)}
	for _, pat := range patterns {
		cw := compileWild(pat)
		last := cw.segs[len(cw.segs)-1]
		if strings.HasPrefix(last, ".") && len(last) > 3 {
			idx.bySuffix[last[1:]] = append(idx.bySuffix[last[1:]], cw)
		} else {
			idx.others = append(idx.others, cw)
		}
	}
	return idx
}

func (idx *wildIndex) match(domain string) bool {
	if idx == nil || domain == "" {
		return false
	}
	for _, cw := range idx.others {
		if cw.match(domain) {
			return true
		}
	}
	for d := domain; ; {
		for _, cw := range idx.bySuffix[d] {
			if cw.match(domain) {
				return true
			}
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return false
		}
		d = d[i+1:]
	}
}

// fix54r7: matchAllowWildcard 通配匹配，与 daemon WildcardSet 同
// 语义： "*" 匹配任意串（含点），须整域匹配；"*.x" 亦匹配裸域 x。
// domain/pattern 均须已归一小写。fix54r37: 单次调用走预编译；
// 批量判定走 wildIndex，不要在循环里调这个。
func matchAllowWildcard(pattern, domain string) bool {
	return compileWild(pattern).match(domain)
}

// fix54r7: allowCovered 判断 domain 是否被放行侧覆盖：普通行按
// 后缀（allow 条目是 domain 本身或其父域；单标签条目如 "com"
// 不作覆盖，防整 TLD 放行），通配行按 glob。
func (ds *domainSets) allowCovered(domain string) bool {
	domain = normalizeDomain(domain)
	if domain == "" {
		return false
	}
	for d := domain; strings.Contains(d, "."); {
		if ds.Allow[d] {
			return true
		}
		i := strings.IndexByte(d, '.')
		d = d[i+1:]
	}
	if ds.wildIdx == nil {
		ds.wildIdx = buildWildIndex(ds.AllowWild) // lazy, once
	}
	return ds.wildIdx.match(domain)
}

// normalizeDomain 大小写归一小写、去尾点（推定，原版未实测到反例）。
func normalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimRight(s, ".")
	return s
}

// readDomainFile 读一张名单，域名并入 set，返回缺失与否及本文件
// 跳过的通配符行数。行规则（实测+推定）：
//   - 去空白，空行跳过；# / ! 开头是注释跳过（推定 ! 亦然）；
//   - 取第一字段为域名（与脚本 neg_seed 的 awk $1 对齐，否则负缓存对不上）；
//   - fix54r7: 含 * 的行，wild 非 nil（放行侧）时归一后收进
//     wild 真生效、不计 skipped；wild 为 nil（拦截侧，通配无法
//     解析成 IP）时计 skipped_wildcard 并跳过（逐行计，推定）；
//   - 其余原样收（bad_domain、com 都收，查询时再校验），归一后去重。
func readDomainFile(path string, set map[string]bool, wild *[]string, imp map[string]bool) (missing bool, wildcards int) {
	// fix54r37: stream line by line instead of ReadFile+Split of the
	// whole list (the split alone allocated a string per line plus
	// the full file copy on ~150k-line lists).
	f, err := os.Open(path)
	if err != nil {
		return true, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(sc.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// fix54r46: "!domain" = $important marker from parse-rules;
		// "! comment" stays a comment.
		important := false
		if strings.HasPrefix(line, "!") {
			rest := line[1:]
			if rest == "" || strings.ContainsAny(rest, " \t") {
				continue
			}
			line, important = rest, true
		}
		field := strings.Fields(line)[0]
		if strings.Contains(field, "*") {
			if wild == nil {
				wildcards++
				continue
			}
			// fix54r7: 容忍 AdGuard 语法（||*-plat.wsukwai.com^）。
			pat := strings.ToLower(field)
			pat = strings.TrimPrefix(pat, "@@||")
			pat = strings.TrimPrefix(pat, "||")
			pat = strings.TrimPrefix(pat, "@@")
			pat = strings.TrimPrefix(pat, "|")
			if i := strings.IndexByte(pat, '^'); i >= 0 {
				pat = pat[:i]
			}
			if i := strings.IndexByte(pat, '$'); i >= 0 {
				pat = pat[:i]
			}
			pat = strings.TrimRight(pat, ".")
			if pat == "" || !strings.Contains(pat, "*") {
				wildcards++
				continue
			}
			*wild = append(*wild, pat)
			continue
		}
		if d := normalizeDomain(field); d != "" {
			set[d] = true
			if important && imp != nil {
				imp[d] = true
			}
		}
	}
	return false, wildcards
}

func loadDomains(dataDir string) domainSets {
	ds := domainSets{
		Block:     make(map[string]bool),
		Allow:     make(map[string]bool),
		Important: make(map[string]bool),
	}
	for _, name := range blockFiles {
		// fix54r46: only the cloud blocklist carries $important;
		// user_blocklist entries are already top-tier in the daemon.
		var imp map[string]bool
		if name == "blocklist.txt" {
			imp = ds.Important
		}
		missing, wc := readDomainFile(listPath(dataDir, name), ds.Block, nil, imp)
		ds.SkippedWildcard += wc
		if missing {
			ds.FilesMissing = append(ds.FilesMissing, name)
		}
	}
	for _, name := range allowFiles {
		missing, wc := readDomainFile(listPath(dataDir, name), ds.Allow, &ds.AllowWild, nil)
		ds.SkippedWildcard += wc
		if missing {
			ds.FilesMissing = append(ds.FilesMissing, name)
		}
	}
	// fix55-taskB: 云端 allow_wildcard.txt 此前 ipblock 根本不读，
	// 被云端放行通配覆盖的拦截域照样进 IP 清单（守护 DNS/SNI 层
	// 却放行，两层打架且误杀共享 IP）。纳入放行侧基数：通配行
	// 进 AllowWild、普通行进 Allow。文件可选（旧包没有），缺失
	// 不计 files_missing，state 口径不变。
	{
		_, wc := readDomainFile(listPath(dataDir, "allow_wildcard.txt"), ds.Allow, &ds.AllowWild, nil)
		ds.SkippedWildcard += wc
	}
	// fix54r7: AllowWild 去重保序。
	if len(ds.AllowWild) > 1 {
		seen := make(map[string]bool, len(ds.AllowWild))
		uniq := ds.AllowWild[:0]
		for _, pat := range ds.AllowWild {
			if !seen[pat] {
				seen[pat] = true
				uniq = append(uniq, pat)
			}
		}
		ds.AllowWild = uniq
	}
	ds.wildIdx = buildWildIndex(ds.AllowWild) // fix54r37: 先建索引再批量判定
	// fix54r7: 从 Block 剔除恰等于保护清单的裸域、以及被
	// safety/allow（含通配）后缀覆盖的域。旧名单已落盘也救；
	// DomainsBlock 口径即剔除后的 len(Block)。Block 是云端+
	// user 合并集，IP 层一律从宽放行（DNS 层 user 拦截仍在）。
	for d := range ds.Block {
		// fix54r46: shared-suffix bare out; $important survives
		// cloud-allow coverage (protected bare still out).
		if isProtectedBareDomain(d) || isSharedSuffixBare(d) ||
			(!ds.Important[d] && ds.allowCovered(d)) {
			delete(ds.Block, d)
			delete(ds.Important, d)
		}
	}
	return ds
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- 缓存 ipcache.tsv ----

const cacheHeader = "# kind\tip\texpire_epoch\tdomain —— nora-ipblock 的解析缓存；过期条目会在下次刷新时清掉"
const listHeader = "# family\tip —— 由 nora-ipblock 生成，adblock.sh 灌进集合；别手工编辑"

type cacheEntry struct {
	Kind   byte // 'b' 拦截 / 'a' 放行
	IP     netip.Addr
	Expire int64 // epoch 秒
	Domain string
}

// isNegative 负缓存标记：脚本 neg_seed 写入的 0.0.0.0 / :: 条目。
// 新版安全要求：只作"已查过"的命中标记，绝不进 ipblock.list
// （原版会把 0.0.0.0 写进清单，是 bug，此处改掉）。
func (e cacheEntry) isNegative() bool {
	return e.IP.IsUnspecified()
}

type cache struct {
	Entries []cacheEntry
	Exists  bool // ipcache.tsv 文件存在（哪怕全是无效/过期行）
	Pruned  int  // 本次清掉的过期条目数（超过 stale 宽限期的）
	// fix54r37: Stale 是 Entries 里已过期但保留的条目数。预算耗尽/
	// 查询失败没轮到的域名保留旧 IP（标 stale = expire 已过），
	// 清单不因一轮没查完就缩水；下轮 hitSet 不认 stale、照常重查，
	// 查到新结果即覆盖。超过 staleGrace 的过期条目才真 prune。
	Stale    int
	loadedAt int64
}

// fix54r46: stale 宽限 7 天 -> 24h 硬过期。过期 IP 保留一周时
// CDN 边缘 IP 早已轮换给别的租户，清单误杀面随保留时长放大；
// 24h 足够覆盖一轮刷新失败/预算耗尽。
const staleGraceSeconds = 24 * 3600

// loadCache 读缓存并 prune 过期条目（expire <= now）。
// 行格式 kind\tip\texpire_epoch\tdomain；校验严格：kind 只认 a/b、
// IP 须 netip.ParseAddr 通过、expire 须数字，无效行静默跳过（推定）。
// 同 (kind,ip,domain) 重复只留 expire 最大的一条。
func loadCache(dataDir string, nowEpoch int64) cache {
	c := cache{loadedAt: nowEpoch}
	f, err := os.Open(filepath.Join(dataDir, "ipcache.tsv"))
	if err != nil {
		return c
	}
	defer f.Close()
	c.Exists = true
	type key struct {
		kind   byte
		ip     netip.Addr
		domain string
	}
	best := make(map[key]cacheEntry)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 4 {
			continue
		}
		if f[0] != "a" && f[0] != "b" {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(f[1]))
		if err != nil {
			continue
		}
		expire, err := strconv.ParseInt(strings.TrimSpace(f[2]), 10, 64)
		if err != nil {
			continue
		}
		domain := normalizeDomain(f[3])
		if domain == "" {
			continue
		}
		if expire <= nowEpoch-staleGraceSeconds {
			c.Pruned++
			continue
		}
		e := cacheEntry{Kind: f[0][0], IP: ip.Unmap(), Expire: expire, Domain: domain}
		k := key{e.Kind, e.IP, e.Domain}
		if old, ok := best[k]; !ok || e.Expire > old.Expire {
			best[k] = e
		}
	}
	for _, e := range best {
		c.Entries = append(c.Entries, e)
		if e.Expire <= nowEpoch {
			c.Stale++
		}
	}
	return c
}

// isStaleEntry reports whether e is a retained-but-expired entry.
func (c *cache) isStaleEntry(e cacheEntry) bool {
	return c.loadedAt > 0 && e.Expire <= c.loadedAt
}

// hitSet 返回已有未过期缓存（含负缓存标记）的 (kind,domain) 集合，
// refresh 时这些域名不重查。
func (c *cache) hitSet() map[string]bool {
	set := make(map[string]bool, len(c.Entries))
	for _, e := range c.Entries {
		if c.isStaleEntry(e) {
			continue // fix54r37: stale 不算命中，下轮重查
		}
		set[string(e.Kind)+"\x00"+e.Domain] = true
	}
	return set
}

func (c *cache) counts() (total, blocked, allowed int) {
	for _, e := range c.Entries {
		if e.Kind == 'b' {
			blocked++
		} else {
			allowed++
		}
	}
	return len(c.Entries), blocked, allowed
}

// renderCache 排序：kind a 在 b 前；其内 v4 在 v6 前、IP 数值序、
// 再按 domain（实测 a 的 v4,v4,v6,v6 然后 b 同序；原版是否字符串序
// 无法区分，取数值序保证确定性）。
func renderCache(entries []cacheEntry) string {
	sorted := make([]cacheEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind // 'a' < 'b'
		}
		if c := compareIPs(a.IP, b.IP); c != 0 {
			return c < 0
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		return a.Expire < b.Expire
	})
	var sb strings.Builder
	sb.WriteString(cacheHeader)
	sb.WriteByte('\n')
	for _, e := range sorted {
		fmt.Fprintf(&sb, "%c\t%s\t%d\t%s\n", e.Kind, e.IP, e.Expire, e.Domain)
	}
	return sb.String()
}

// ---- bogus IP 过滤 ----

// bogusPrefixes 不可进清单的地址段：unspecified/loopback/link-local/
// 私网/组播/CGNAT/TEST-NET/198.18 假地址/ULA 等。
// 与脚本 ipblk_is_bogus_ip / net_filter 的 awk bogus() 对齐
// （另加 100::/64 discard、64:ff9b:1::/48 本地 NAT64）。
// 新版 builder 直接剔除，不再靠脚本 net_filter 兜底；
// 剔除数不计入 ips_vetoed（vetoed 只数放行侧否决的，state 字段不变）。
var bogusPrefixes = mustPrefixes(
	// IPv4
	"0.0.0.0/8",       // unspecified 所在段 / 软件范围
	"10.0.0.0/8",      // 私网
	"100.64.0.0/10",   // CGNAT
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local
	"172.16.0.0/12",   // 私网
	"192.0.2.0/24",    // TEST-NET-1
	"192.168.0.0/16",  // 私网
	"198.18.0.0/15",   // 基准测试 / 代理 fake-ip
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // 组播
	"240.0.0.0/4",     // 保留（含 255.255.255.255）
	// IPv6
	"::/16",          // 首 hextet 为 0：unspecified/loopback/v4 兼容等保留段
	"64:ff9b::/96",   // NAT64 公共
	"64:ff9b:1::/48", // NAT64 本地
	"100::/64",       // discard-only
	"2001:db8::/32",  // 文档段
	"fc00::/7",       // ULA
	"fe80::/10",      // link-local
	"ff00::/8",       // 组播
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func isBogusIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return true
	}
	for _, p := range bogusPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ---- 清单 ipblock.list ----

// compareIPs v4 在 v6 前，其内数值序（netip.Addr.Compare 本身
// 就是先比长度再比字节，v4< v6，数值序）。
func compareIPs(a, b netip.Addr) int {
	return a.Unmap().Compare(b.Unmap())
}

func sortIPs(ips []netip.Addr) {
	sort.Slice(ips, func(i, j int) bool { return compareIPs(ips[i], ips[j]) < 0 })
}

type builtList struct {
	IPs4   []netip.Addr
	IPs6   []netip.Addr
	Vetoed int
}

// buildList 清单 = 拦截侧 IP 减去放行侧出现过的 IP（veto）。
// 只取当前名单内域名的缓存条目：域名从名单删掉后其 IP 立即退出
// 清单，不等缓存过期（推定）。负缓存标记与 bogus IP 不进清单、
// 也不计 vetoed。
// fix54r7: domain 恰为保护裸域、或被 safety/allow（含通配）覆盖
// 的拦截缓存条目直接排除（旧缓存也救，不等过期）；此排除不计
// vetoed（vetoed 仍只数放行侧 IP 否决）。
func buildList(entries []cacheEntry, ds domainSets) builtList {
	allowIPs := make(map[netip.Addr]bool)
	blockIPs := make(map[netip.Addr]bool)
	// r50: memoise the per-domain guard verdict. Entries repeat
	// per IP (a domain commonly has 2-8), and allowCovered walks
	// suffixes plus the wildcard "others" list on every call —
	// on a full cache that was the dominant serial cost after
	// the query phase. Verdict is a pure function of the domain
	// within one buildList call.
	guarded := make(map[string]bool)
	isGuarded := func(domain string) bool {
		if v, ok := guarded[domain]; ok {
			return v
		}
		v := isProtectedBareDomain(domain) || isSharedSuffixBare(domain) ||
			(!ds.Important[domain] && ds.allowCovered(domain))
		guarded[domain] = v
		return v
	}
	for _, e := range entries {
		if e.isNegative() {
			continue
		}
		if e.Kind == 'b' && isGuarded(e.Domain) {
			continue // fix54r7; fix54r46 shared/important
		}
		switch {
		case e.Kind == 'a' && ds.Allow[e.Domain]:
			allowIPs[e.IP] = true
		case e.Kind == 'b' && ds.Block[e.Domain]:
			blockIPs[e.IP] = true
		}
	}
	var out builtList
	for ip := range blockIPs {
		if isBogusIP(ip) {
			continue
		}
		if allowIPs[ip] {
			out.Vetoed++
			continue
		}
		if ip.Is4() {
			out.IPs4 = append(out.IPs4, ip)
		} else {
			out.IPs6 = append(out.IPs6, ip)
		}
	}
	sortIPs(out.IPs4)
	sortIPs(out.IPs6)
	return out
}

func renderList(bl builtList) string {
	var sb strings.Builder
	sb.WriteString(listHeader)
	sb.WriteByte('\n')
	for _, ip := range bl.IPs4 {
		fmt.Fprintf(&sb, "4\t%s\n", ip)
	}
	for _, ip := range bl.IPs6 {
		fmt.Fprintf(&sb, "6\t%s\n", ip)
	}
	return sb.String()
}

// ---- state ipblock.state ----

type state struct {
	LastRun         string
	LastEpoch       int64
	Kind            string // refresh / restore
	OK              int
	Note            string // ok / no_domains / no_cache / budget_exhausted
	Upstream        string // 逗号分隔，原样
	IntervalH       int
	TTLMin          int
	TTLMax          int
	DomainsBlock    int
	DomainsAllow    int
	SkippedWildcard int
	Queried         int
	QueryOK         int
	QueryFail       int // 网络失败等（不含 nodata）
	FailDomains     int // QueryFail + FailNodata
	FailNodata      int
	FailExamples    string // 最多 5 个，逗号分隔
	FilesMissing    string // 逗号分隔
	CacheTotal      int
	CacheBlocked    int
	CacheAllowed    int
	CachePruned     int
	IPs4            int
	IPs6            int
	IPsVetoed       int
	BudgetS         int
	ElapsedMs       int64
	StaleKept       int // fix54r37: 本轮保留的 stale 旧 IP 条目数
	SkippedShared   int // r49: 共享 CDN 后缀拦截域跳查数（查了也进不了表）
}

// render 字段顺序照原版实测，逐行 key=value。
func (s state) render() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "last_run=%s\n", s.LastRun)
	fmt.Fprintf(&sb, "last_epoch=%d\n", s.LastEpoch)
	fmt.Fprintf(&sb, "kind=%s\n", s.Kind)
	fmt.Fprintf(&sb, "ok=%d\n", s.OK)
	fmt.Fprintf(&sb, "note=%s\n", s.Note)
	fmt.Fprintf(&sb, "upstream=%s\n", s.Upstream)
	fmt.Fprintf(&sb, "interval_h=%d\n", s.IntervalH)
	fmt.Fprintf(&sb, "ttl_min=%d\n", s.TTLMin)
	fmt.Fprintf(&sb, "ttl_max=%d\n", s.TTLMax)
	fmt.Fprintf(&sb, "domains_block=%d\n", s.DomainsBlock)
	fmt.Fprintf(&sb, "domains_allow=%d\n", s.DomainsAllow)
	fmt.Fprintf(&sb, "skipped_wildcard=%d\n", s.SkippedWildcard)
	fmt.Fprintf(&sb, "queried=%d\n", s.Queried)
	fmt.Fprintf(&sb, "query_ok=%d\n", s.QueryOK)
	fmt.Fprintf(&sb, "query_fail=%d\n", s.QueryFail)
	fmt.Fprintf(&sb, "fail_domains=%d\n", s.FailDomains)
	fmt.Fprintf(&sb, "fail_nodata=%d\n", s.FailNodata)
	fmt.Fprintf(&sb, "fail_examples=%s\n", s.FailExamples)
	fmt.Fprintf(&sb, "files_missing=%s\n", s.FilesMissing)
	fmt.Fprintf(&sb, "cache_total=%d\n", s.CacheTotal)
	fmt.Fprintf(&sb, "cache_blocked=%d\n", s.CacheBlocked)
	fmt.Fprintf(&sb, "cache_allowed=%d\n", s.CacheAllowed)
	fmt.Fprintf(&sb, "cache_pruned=%d\n", s.CachePruned)
	fmt.Fprintf(&sb, "ips4=%d\n", s.IPs4)
	fmt.Fprintf(&sb, "ips6=%d\n", s.IPs6)
	fmt.Fprintf(&sb, "ips_vetoed=%d\n", s.IPsVetoed)
	fmt.Fprintf(&sb, "budget_s=%d\n", s.BudgetS)
	fmt.Fprintf(&sb, "elapsed_ms=%d\n", s.ElapsedMs)
	fmt.Fprintf(&sb, "stale_kept=%d\n", s.StaleKept)
	fmt.Fprintf(&sb, "skipped_shared=%d\n", s.SkippedShared) // r49, appended last
	return sb.String()
}

// ---- 原子写 ----

// writeFileAtomic 同目录随机名临时文件（O_EXCL）+ rename。
// rename 替换符号链接本身，不跟随链接截断目标。权限 0644。
func writeFileAtomic(dir, name, content string) error {
	tmp, err := os.CreateTemp(dir, ".nora-ipblock-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename 成功后此路径已不存在，Remove 无害
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	// 目录 fsync 尽力而为（掉电耐久），失败不算写失败。
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// r29: cloud lists in module dir data/, fallback to data dir.
func listPath(dataDir, name string) string {
	if name == "blocklist.txt" || name == "whitelist.txt" || name == "allow_wildcard.txt" { // fix55-taskB
		ld := os.Getenv("NORA_LIST_DIR")
		if ld == "" {
			ld = "/data/adb/modules/nora_adblock/data"
		}
		p := filepath.Join(ld, name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join(dataDir, name)
}
