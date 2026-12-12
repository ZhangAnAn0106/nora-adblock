package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// fix55-taskB: ECH/加密 SNI 兜底。
//
// SNI 解析不到（ECH outer 只剩公开名、QUIC Initial 无 SNI、
// ClientHello 分片缺口 giveUp）时旧逻辑一律 fail-open。兜底改用
// 目的 IP 关联「已判定广告 IP」：
//   - 主数据源 ipcache.tsv —— ipblock 建表器逐域 DNS 解析的结果
//     缓存（kind b=拦截域解析出的 IP，a=放行域解析出的 IP），
//     即 DNS 判定结果的 IP->域映射，带过期时间，过期不判；
//   - 实时学习：SNI/QUIC 解析成功且判拦截的流，把目的 IP->域
//     记 30 分钟（同 IP 后续 ECH 连接可判）；解析成功且域名被
//     safety/白名单/temp_allow 明确放行的流，记 allow 否决
//     30 分钟（共享 CDN IP 不因一个广告域误杀整 IP）。
//
// 护栏（不变）：
//   - allow 否决优先于 block（ipcache a 条目或实时放行学习）；
//   - 判定前用当前名单复核 Blocked(domain)：safety/用户白名单/
//     temp_allow/云端白名单任一覆盖即不拦，旧缓存救不了新放行，
//     也不需要等缓存过期；
//   - 保护裸域（快手/抖音等主域）永不靠 IP 兜底拦截；
//   - 只在 SNI_FILTER 开时生效，只判 TLS SNI 端口与 QUIC/443，
//     不判 80 明文与 853 DoT；未知 IP 仍 fail-open。
const (
	ipVerdictLearnTTL = 30 * time.Minute
	ipVerdictMax      = 200000 // ipcache 全量约数万条，封顶防坏文件吃内存
)

type ipVerdictEntry struct {
	domain string
	exp    time.Time
}

type ipVerdictCache struct {
	mu    sync.RWMutex
	block map[netip.Addr]ipVerdictEntry
	allow map[netip.Addr]time.Time
	sig   fileSig
}

func newIPVerdictCache() *ipVerdictCache {
	return &ipVerdictCache{
		block: make(map[netip.Addr]ipVerdictEntry),
		allow: make(map[netip.Addr]time.Time),
	}
}

// ipVerdicts 懒初始化：测试里裸构造的 daemon 也能用。
func (d *daemon) ipVerdicts() *ipVerdictCache {
	d.ipVerdictMu.Lock()
	defer d.ipVerdictMu.Unlock()
	if d.ipVerdict == nil {
		d.ipVerdict = newIPVerdictCache()
	}
	return d.ipVerdict
}

func ipVerdictUsable(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() &&
		!ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() && !ip.IsMulticast()
}

// reloadIfChanged ipcache.tsv 变了才重读（slowTick 调，15s 一次
// stat）。读失败/文件消失保旧表（失败保旧，不清判定）；解析出
// 的新表整体替换文件来源条目，实时学习条目靠 learn 重新写入
// ——替换时保留未过期的学习条目，避免每轮刷新抹掉刚学的 IP。
func (c *ipVerdictCache) reloadIfChanged(dir string, now time.Time) bool {
	path := filepath.Join(dir, "ipcache.tsv")
	sig := statSig(path)
	c.mu.RLock()
	same := sig.exists && sig.equal(c.sig)
	c.mu.RUnlock()
	if same || !sig.exists {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false // 保旧
	}
	block, allow := parseIPCacheVerdicts(string(raw), now)
	c.mu.Lock()
	// 保留未过期的实时学习条目（文件表里没有的）。
	for ip, e := range c.block {
		if _, ok := block[ip]; !ok && now.Before(e.exp) {
			block[ip] = e
		}
	}
	for ip, exp := range c.allow {
		if _, ok := allow[ip]; !ok && now.Before(exp) {
			allow[ip] = exp
		}
	}
	// fix54r37: merged table (file + learned) stays under the cap.
	for len(block)+len(allow) > ipVerdictMax {
		trimmed := false
		for ip := range allow {
			delete(allow, ip)
			trimmed = true
			break
		}
		if !trimmed {
			for ip := range block {
				delete(block, ip)
				break
			}
		}
	}
	c.block, c.allow, c.sig = block, allow, sig
	c.mu.Unlock()
	return true
}

// parseIPCacheVerdicts 解析 ipcache.tsv：kind \t ip \t expire \t domain。
// 负缓存标记（0.0.0.0/::）、bogus/私网、过期、坏行一律跳过；
// 同 IP 多个拦截域保留过期最晚者（判定前还会用名单复核该域）。
func parseIPCacheVerdicts(text string, now time.Time) (map[netip.Addr]ipVerdictEntry, map[netip.Addr]time.Time) {
	block := make(map[netip.Addr]ipVerdictEntry)
	allow := make(map[netip.Addr]time.Time)
	for _, line := range strings.Split(text, "\n") {
		if len(block)+len(allow) >= ipVerdictMax {
			break
		}
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 4 || (f[0] != "a" && f[0] != "b") {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(f[1]))
		if err != nil || !ipVerdictUsable(ip) {
			continue
		}
		ip = ip.Unmap()
		expire, err := strconv.ParseInt(strings.TrimSpace(f[2]), 10, 64)
		if err != nil || expire <= now.Unix() {
			continue
		}
		domain := normalizeDomain(f[3])
		if domain == "" {
			continue
		}
		exp := time.Unix(expire, 0)
		if f[0] == "a" {
			if old, ok := allow[ip]; !ok || exp.After(old) {
				allow[ip] = exp
			}
			continue
		}
		if old, ok := block[ip]; !ok || exp.After(old.exp) {
			block[ip] = ipVerdictEntry{domain: domain, exp: exp}
		}
	}
	return block, allow
}

// learn 记录一次解析成功的 SNI/QUIC 判定。blocked=true 记
// IP->域；blocked=false 只在域名被明确放行（safety/白名单/
// temp_allow）时记 allow 否决——仅「不在黑名单」的普通域名不记，
// 免得共享 IP 先被普通域占位、广告 ECH 反而全放行。
func (c *ipVerdictCache) learn(ip net.IP, domain string, blocked, explicitAllow bool, now time.Time) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !ipVerdictUsable(addr) {
		return
	}
	addr = addr.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.block)+len(c.allow) >= ipVerdictMax {
		c.cleanupLocked(now)
	}
	// fix54r37: hard cap — cleanup of expired entries alone left the
	// maps unbounded when everything was still live.
	if len(c.block)+len(c.allow) >= ipVerdictMax {
		if _, ok := c.block[addr]; !ok {
			if _, ok := c.allow[addr]; !ok {
				return
			}
		}
	}
	exp := now.Add(ipVerdictLearnTTL)
	switch {
	case blocked && domain != "":
		if old, ok := c.block[addr]; !ok || exp.After(old.exp) {
			c.block[addr] = ipVerdictEntry{domain: normalizeDomain(domain), exp: exp}
		}
	case !blocked && explicitAllow:
		if old, ok := c.allow[addr]; !ok || exp.After(old) {
			c.allow[addr] = exp
		}
	}
}

func (c *ipVerdictCache) cleanupLocked(now time.Time) {
	for ip, e := range c.block {
		if !now.Before(e.exp) {
			delete(c.block, ip)
		}
	}
	for ip, exp := range c.allow {
		if !now.Before(exp) {
			delete(c.allow, ip)
		}
	}
}

// lookup 返回目的 IP 关联的已判定广告域。allow 否决（未过期）
// 优先，命中即不判；block 条目过期不判。
func (c *ipVerdictCache) lookup(ip net.IP, now time.Time) (string, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || !ipVerdictUsable(addr) {
		return "", false
	}
	addr = addr.Unmap()
	c.mu.RLock()
	defer c.mu.RUnlock()
	if exp, ok := c.allow[addr]; ok && now.Before(exp) {
		return "", false
	}
	e, ok := c.block[addr]
	if !ok || !now.Before(e.exp) {
		return "", false
	}
	return e.domain, true
}

func (c *ipVerdictCache) counts() (int, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.block), len(c.allow)
}

// echFallbackBlocked SNI 解析不到时的兜底判定：目的 IP 命中
// 已判定广告 IP，且关联域用当前名单复核仍判拦截（safety/
// 白名单/temp_allow 优先，保护裸域除外）才拦。未知一律放行。
func (d *daemon) echFallbackBlocked(pi pktInfo) (string, bool) {
	// fix54r46: 853 只判 DoH 表、80 共享主机 IP 关联太弱——
	// 两者都不走 IP 兜底（此前 853 giveUp/no-SNI 会叠加）。
	// r49: gate on the HTTPS port set so the new plain-HTTP alt
	// ports (8080/8888) never take the fallback either, while
	// alt-HTTPS QUIC/TLS ports (8443/CF/9443) do.
	if d.lists == nil || !d.config().SNIFilter || !isHTTPSPort(pi.dstPort) {
		return "", false
	}
	domain, ok := d.ipVerdicts().lookup(pi.dst, time.Now())
	if !ok || domain == "" || isProtectedBareDomain(domain) {
		return "", false
	}
	if !d.lists.Blocked(domain) {
		return "", false
	}
	return domain, true
}

// learnIPVerdict 解析成功的 SNI/QUIC 流回填 IP 判定缓存。
func (d *daemon) learnIPVerdict(pi pktInfo, name string, blocked bool) {
	// fix54r46: 853 判定不回填 IP 缓存; r50: only HTTPS ports
	// learn at all — a plain-HTTP Host (80/8080/...) on shared
	// hosting used to poison the ECH IP fallback for unrelated
	// TLS flows to the same IP (and an explicit-allow veto from
	// cleartext could whitewash ad ECH traffic).
	if !isHTTPSPort(pi.dstPort) {
		return
	}
	explicitAllow := false
	if !blocked && d.lists != nil {
		explicitAllow = d.lists.ExplicitAllow(name)
	}
	d.ipVerdicts().learn(pi.dst, name, blocked, explicitAllow, time.Now())
}
