// nora-ipblock：IP 层拦截建表器（反推重写，纯标准库）。
//
// 读 data 目录的 config 与五张名单，把拦截域名解析成 IP，
// 减去放行侧 IP 与 bogus 地址，写 ipblock.list 供脚本灌进集合；
// 解析结果缓存 ipcache.tsv，状态写 ipblock.state。
//
// 与原二进制（0.1.0-beta23，qemu-aarch64 实测）的已知差异：
//   - 版本号 0.1.0-beta23-r16（脚本不解析版本号；fix54r16 清单刷小护栏）；
//   - 负缓存标记 0.0.0.0/:: 不进清单（原版会进，是 bug）；
//   - bogus IP 由 builder 直接剔除且不计 ips_vetoed
//     （原版进清单、靠脚本 net_filter 剔）；
//   - 其余推定项在各处注释标明。
package main

import (
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const version = "0.1.0-beta23-r16" // fix54r16

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run 是可测入口，返回退出码。
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nora-ipblock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dataDir := fs.String("data", ".", "data 目录（含 config 与各名单）")
	doCheck := fs.Bool("check", false, "实测各上游可达性（查 example.com）")
	doFlush := fs.Bool("flush", false, "清空缓存与 IP 清单")
	doRefresh := fs.Bool("refresh", false, "解析名单域名，写缓存与 IP 清单")
	doRestore := fs.Bool("restore", false, "只用缓存恢复 IP 清单（不查询）")
	doStatus := fs.Bool("status", false, "打印上次刷新状态")
	doVersion := fs.Bool("version", false, "打印版本")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: nora-ipblock -data <dir> (-refresh|-restore|-flush|-status|-check|-version)\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	// 多 mode 同时给时按 status>flush>restore>refresh>check 取第一个
	// （实测 -status -flush 只跑 status；其余顺序按此推定）。
	// -version 优先于一切（推定）。
	switch {
	case *doVersion:
		fmt.Fprintf(stdout, "nora-ipblock %s\n", version)
		return 0
	case *doStatus:
		return runStatus(*dataDir, stdout)
	case *doFlush:
		return runFlush(*dataDir, stdout)
	case *doRestore:
		return runBuild(*dataDir, "restore", stdout)
	case *doRefresh:
		return runBuild(*dataDir, "refresh", stdout)
	case *doCheck:
		return runCheck(*dataDir, stdout)
	default:
		fs.Usage()
		return 2
	}
}

// runStatus 有 state 原样打印全文；无 state 输出 ok=0 error=no_state。
// 两种情况退出码都是 0（实测）。
func runStatus(dataDir string, stdout io.Writer) int {
	raw, err := os.ReadFile(filepath.Join(dataDir, "ipblock.state"))
	if err != nil {
		fmt.Fprintln(stdout, "ok=0 error=no_state")
		return 0
	}
	stdout.Write(raw)
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		fmt.Fprintln(stdout)
	}
	return 0
}

// runFlush 删 ipcache.tsv、清单只剩表头、state 保留。
func runFlush(dataDir string, stdout io.Writer) int {
	cachePath := filepath.Join(dataDir, "ipcache.tsv")
	if err := os.Remove(cachePath); err != nil && !os.IsNotExist(err) {
		fmt.Fprintln(stdout, "ok=0 error=flush_cache_failed")
		return 1
	}
	if err := writeFileAtomic(dataDir, "ipblock.list", renderList(builtList{})); err != nil {
		fmt.Fprintln(stdout, "ok=0 error=write_list_failed")
		return 1
	}
	fmt.Fprintln(stdout, "ok=1 flushed=1")
	return 0
}

// runCheck 每上游一行；任一失败退出 1，全 ok 退出 0。
func runCheck(dataDir string, stdout io.Writer) int {
	cfg := loadConfig(dataDir)
	allOK := true
	for _, up := range cfg.Upstreams {
		start := time.Now()
		ips, err := checkUpstream(up)
		ms := time.Since(start).Milliseconds()
		if ms < 1 {
			ms = 1 // 原版坏上游实测 ms=1
		}
		if err != nil {
			allOK = false
			fmt.Fprintf(stdout, "upstream=%s ok=0 ms=%d error=%s\n", up, ms, err)
			continue
		}
		parts := make([]string, len(ips))
		for i, ip := range ips {
			parts[i] = ip.String()
		}
		fmt.Fprintf(stdout, "upstream=%s ok=1 ms=%d ips=%s\n",
			up, ms, strings.Join(parts, ","))
	}
	if !allOK {
		return 1
	}
	return 0
}

type queryTask struct {
	Kind   byte
	Domain string
}

type taskOutcome struct {
	Task    queryTask
	Result  domainResult
	Skipped bool // 预算耗尽、根本没查（不计 fail，只置 note）
}

// runBuild refresh 与 restore 共用：restore 不查询，只用缓存。
func runBuild(dataDir, kind string, stdout io.Writer) int {
	start := time.Now()
	cfg := loadConfig(dataDir)
	ds := loadDomains(dataDir)
	c := loadCache(dataDir, start.Unix())

	st := state{
		LastRun:         start.In(localLocation()).Format("2006-01-02 15:04:05"), // phone-local, see timezone.go
		LastEpoch:       start.Unix(),
		Kind:            kind,
		OK:              1,
		Note:            "ok",
		Upstream:        strings.Join(cfg.Upstreams, ","),
		IntervalH:       cfg.IntervalH,
		TTLMin:          cfg.TTLMin,
		TTLMax:          cfg.TTLMax,
		DomainsBlock:    len(ds.Block),                     // fix54r7: 剔除后口径
		DomainsAllow:    len(ds.Allow) + len(ds.AllowWild), // fix54r7: 含通配放行行
		SkippedWildcard: ds.SkippedWildcard,
		FilesMissing:    strings.Join(ds.FilesMissing, ","),
		CachePruned:     c.Pruned,
		BudgetS:         cfg.BudgetS,
	}

	// r49: IP-literal list entries (||1.2.3.4^ in the cloud list,
	// ~1k of them) need no DNS query at all — seed them straight
	// into the cache. Previously they were queried as hostnames
	// every round and never produced an IP, so the literal IPs
	// the list explicitly names never entered the IP table.
	// Runs for restore too: it is not a query, and a flushed
	// cache should still restore the literals. buildList still
	// applies bogus filtering and allow veto on top.
	seedLiteralEntries(cfg, ds, &c, start)

	if kind == "refresh" {
		refreshQuery(cfg, ds, &c, start, &st)
	} else { // restore
		if !c.Exists || len(c.Entries) == 0 {
			st.Note = "no_cache"
		} else if len(ds.Block)+len(ds.Allow) == 0 {
			st.Note = "no_domains"
		}
	}

	// fix54r37: stale 条目只为当前名单内的域名保留；已删域名的
	// stale 直接清掉（清单本就过滤，留着只占缓存）。
	{
		kept := c.Entries[:0]
		for _, e := range c.Entries {
			if c.isStaleEntry(e) {
				inList := (e.Kind == 'b' && ds.Block[e.Domain]) || (e.Kind == 'a' && ds.Allow[e.Domain])
				if !inList {
					continue
				}
			}
			kept = append(kept, e)
		}
		c.Entries = kept
	}
	bl := buildList(c.Entries, ds)
	st.IPs4 = len(bl.IPs4)
	st.IPs6 = len(bl.IPs6)
	st.IPsVetoed = bl.Vetoed
	st.CacheTotal, st.CacheBlocked, st.CacheAllowed = c.counts()
	st.StaleKept = 0
	for _, e := range c.Entries {
		if c.isStaleEntry(e) {
			st.StaleKept++
		}
	}
	st.ElapsedMs = time.Since(start).Milliseconds()

	// fix54r16 清单刷小护栏 + fix54r37 渐进：失败率>50% 且清单变小，
	// 或新清单<旧70%（旧>=100）时不覆盖旧 ipblock.list。但旧版连
	// ipcache 一起丢弃，本轮查到的成功结果全白查、下一轮从零再来，
	// 覆盖率永远爬不上去。渐进版：旧清单保留，缓存照写（成功新条
	// 目 + stale 保留的旧 IP），下一轮命中成功部分、只补没查到的，
	// 覆盖逐轮推进；清单恢复到护栏线以上即正常覆盖。
	if old4, old6 := countExistingList(dataDir); old4+old6 >= 100 {
		oldTotal, newTotal := old4+old6, st.IPs4+st.IPs6
		failGuard := kind == "refresh" && st.Queried >= 20 &&
			st.FailDomains*2 > st.Queried && newTotal < oldTotal
		shrinkGuard := newTotal*10 < oldTotal*7
		if failGuard || shrinkGuard {
			if failGuard {
				st.Note = "kept_old_refresh_fail"
			} else {
				st.Note = "kept_old_shrink"
			}
			st.IPs4, st.IPs6 = old4, old6
			if err := writeFileAtomic(dataDir, "ipcache.tsv", renderCache(c.Entries)); err != nil {
				fmt.Fprintln(stdout, "ok=0 error=write_cache_failed")
				return 1
			}
			if err := writeFileAtomic(dataDir, "ipblock.state", st.render()); err != nil {
				fmt.Fprintln(stdout, "ok=0 error=write_state_failed")
				return 1
			}
			fmt.Fprintf(stdout, "ok=1 kind=%s ips4=%d ips6=%d vetoed=%d queried=%d fail=%d note=%s\n",
				kind, st.IPs4, st.IPs6, st.IPsVetoed, st.Queried, st.FailDomains, st.Note)
			return 0
		}
	}

	// 写顺序 list→cache→state：data 目录不存在时第一个失败的就是
	// list，与原版实测 ok=0 error=write_list_failed 一致；
	// state 最后写，面板以 last_run 变化判完成。
	if err := writeFileAtomic(dataDir, "ipblock.list", renderList(bl)); err != nil {
		fmt.Fprintln(stdout, "ok=0 error=write_list_failed")
		return 1
	}
	if err := writeFileAtomic(dataDir, "ipcache.tsv", renderCache(c.Entries)); err != nil {
		// 原版 strings 里没有 write_cache_failed，此为新版新增错误名。
		fmt.Fprintln(stdout, "ok=0 error=write_cache_failed")
		return 1
	}
	if err := writeFileAtomic(dataDir, "ipblock.state", st.render()); err != nil {
		fmt.Fprintln(stdout, "ok=0 error=write_state_failed")
		return 1
	}

	fmt.Fprintf(stdout, "ok=1 kind=%s ips4=%d ips6=%d vetoed=%d queried=%d fail=%d note=%s\n",
		kind, st.IPs4, st.IPs6, st.IPsVetoed, st.Queried, st.FailDomains, st.Note)
	return 0
}

// refreshQuery 查缓存未命中的域名并把结果并入缓存，填 st 的查询统计。
// NXDOMAIN/NODATA 计 fail_nodata 且不写负缓存（实测）；
// 预算耗尽未查的域名不计 fail（脚本 neg_seed 靠 note=budget_exhausted
// 识别这一批、避免把没轮到的域名种成负缓存），只置 note。
func refreshQuery(cfg config, ds domainSets, c *cache, start time.Time, st *state) {
	if len(ds.Block)+len(ds.Allow) == 0 {
		st.Note = "no_domains"
		return
	}
	hits := c.hitSet()

	// 放行侧先查（推定+安全优先）：预算再紧也要先拿到 veto 集合，
	// 否则会误拦白名单 IP。放行侧新查数受 IPBLOCK_ALLOW_MAX 限
	// （缓存命中的不占额度）。
	// fix55-taskB: 两侧任务序按轮次轮转，不再恒为字母序。旧序下
	// 预算耗尽时每轮都从 a 开头重查同一批失败域（失败不写缓存、
	// neg_seed 又因 budget_exhausted 停种），z 尾部域名永远轮不
	// 到、IP 基数假覆盖；放行侧 cap 同理恒截同一批。轮转偏移由
	// 小时桶派生（确定性、可测），轮间隔>=1h 时每轮起点不同。
	// r37: allow 不再整队排在 block 前吃预算。旧序 allow 先查满
	// AllowMax（6000）才轮到 block，allow 侧大量超时时预算先被
	// 放行侧耗掉，block 基数假覆盖。改交错排队 1 allow : 3 block，
	// allow 占任务序 ≤25%，预算截断时两侧按比例推进；veto 仍有
	// allowCovered 后缀判定兜底（buildList 先剔被放行覆盖的域），
	// 共享 IP veto 随 allow 查询进度逐步补齐，下轮轮转续查。
	// r49: spreadByParent after rotation — alphabetical order
	// clusters siblings (actonservice.com alone has ~3k children
	// in the current list, cloudfront.net ~1.6k), so a rotated
	// start landing inside a cluster burns a large slice of the
	// budget on one IP pool. Round-robin across parent domains
	// makes any budget-truncated prefix cover the most distinct
	// parents; siblings still all get queried over a full sweep.
	// r50: coverage tiers. A domain with no cache entry at all
	// contributes a brand-new IP (or veto) when queried; a
	// stale-positive domain already has its (old) IP in the
	// list, so re-querying it only refreshes; a stale-negative
	// domain was definitively dead last time and is the lowest
	// yield. Query in that order so a budget-truncated round
	// maximises newly covered domains/IPs instead of spending
	// the budget re-confirming what is already in the table.
	// Within each tier the r49 rotate+spread order is kept, and
	// tiers drain over successive rounds (absent domains become
	// fresh positive/negative, then the next tier gets budget),
	// so stale entries are deferred, never starved outright.
	// Negative-cache TTLs and stale retention are unchanged.
	tiers := staleTiers(c)
	var allowTasks, blockTasks []queryTask
	allowQueued := 0
	for _, d := range orderByTier(sortedKeys(ds.Allow), 'a', hits, tiers, start) {
		if hits["a\x00"+d] {
			continue
		}
		if _, err := netip.ParseAddr(d); err == nil {
			continue // r49: literal, seeded by seedLiteralEntries
		}
		if allowQueued >= cfg.AllowMax {
			break
		}
		allowTasks = append(allowTasks, queryTask{Kind: 'a', Domain: d})
		allowQueued++
	}
	for _, d := range orderByTier(sortedKeys(ds.Block), 'b', hits, tiers, start) {
		if hits["b\x00"+d] {
			continue
		}
		if _, err := netip.ParseAddr(d); err == nil {
			continue // r49: literal, seeded by seedLiteralEntries
		}
		// r49: block domains under a shared-CDN suffix can never
		// enter the IP table (r46 marks every answer SharedCDN
		// and refreshQuery drops it), yet they were queried every
		// round — ~1.8k domains in the current list, mostly
		// *.cloudfront.net. Skip the query entirely; the DNS/SNI
		// layers still block the name itself. Allow side is NOT
		// skipped: its answers have veto value.
		if isSharedCDNName(d) {
			st.SkippedShared++
			continue
		}
		blockTasks = append(blockTasks, queryTask{Kind: 'b', Domain: d})
	}
	tasks := interleaveTasks(allowTasks, blockTasks)
	if len(tasks) == 0 {
		return
	}

	budgetDeadline := start.Add(time.Duration(cfg.BudgetS) * time.Second)
	outcomes := runTasks(cfg, tasks, budgetDeadline)

	var failExamples []string
	budgetExhausted := false
	// r50: stale drops are collected and applied in one pass
	// after the loop. The old per-outcome dropStaleFor rescanned
	// and compacted the whole cache for every success/nodata —
	// O(outcomes x entries), i.e. billions of entry visits on a
	// 148k list, all of it serial time after the query budget
	// before list/cache/state could be written.
	dropStale := make(map[string]bool)
	for _, o := range outcomes {
		if o.Skipped {
			budgetExhausted = true
			continue
		}
		st.Queried++
		if o.Result.BudgetHit {
			budgetExhausted = true
		}
		switch o.Result.Status {
		case statusOK:
			st.QueryOK++
			dropStale[string(o.Task.Kind)+"\x00"+o.Task.Domain] = true // 新结果覆盖 stale
			kept := 0
			for _, a := range o.Result.Answers {
				// fix54r46: CNAME 链尾共享 CDN 的 IP 不入拦截表
				// （边缘 IP 服务无数租户）；放行侧保留作 veto。
				if o.Task.Kind == 'b' && a.SharedCDN {
					continue
				}
				kept++
				// bogus IP 也进缓存（与原版一致，脚本 net_filter
				// 靠它识别 fake-ip 出口被劫持）；清单侧 buildList 剔除。
				c.Entries = append(c.Entries, cacheEntry{
					Kind:   o.Task.Kind,
					IP:     a.IP,
					Expire: start.Unix() + cfg.clampTTL(a.TTL),
					Domain: o.Task.Domain,
				})
			}
			if kept == 0 {
				// r49: resolved, but every answer was shared-CDN
				// and dropped — without a marker this domain is
				// re-queried every round forever and never enters
				// the table. Short negative entry (same shape the
				// script's neg_seed writes) defers the recheck;
				// if it later moves off the shared CDN it is
				// picked up within negTTL.
				c.Entries = append(c.Entries, negativeEntry(o.Task.Kind, o.Task.Domain, start))
			}
		case statusNoData:
			st.FailNodata++
			dropStale[string(o.Task.Kind)+"\x00"+o.Task.Domain] = true // 明确无记录，旧 IP 不再保留
			// r49: definitive NXDOMAIN/NODATA now writes a short
			// negative entry in the builder itself. Before, only
			// the script's neg_seed did this, and it abstains
			// entirely on budget_exhausted rounds — exactly the
			// rounds a 148k list produces — so dead domains were
			// re-queried ahead of never-queried ones every round.
			// Only definitive answers are negative-cached here;
			// timeouts/SERVFAIL (statusFail) never are, so a sick
			// upstream cannot poison the cache. Allow side too:
			// nodata allow domains were re-queried every round
			// and ate interleave slots; their TTL is shorter so
			// a veto is never delayed long.
			c.Entries = append(c.Entries, negativeEntry(o.Task.Kind, o.Task.Domain, start))
			failExamples = append(failExamples, o.Task.Domain)
		default:
			st.QueryFail++
			failExamples = append(failExamples, o.Task.Domain)
		}
	}
	dropStaleBatch(c, dropStale) // r50, see above
	st.FailDomains = st.QueryFail + st.FailNodata
	sort.Strings(failExamples) // 推定：并发下取序不稳定，排序后取前 5 保确定性
	if len(failExamples) > 5 {
		failExamples = failExamples[:5]
	}
	st.FailExamples = strings.Join(failExamples, ",")
	if budgetExhausted {
		st.Note = "budget_exhausted"
	}
}

// interleaveTasks 按 3 block : 1 allow 交错合并（r37）。
// 任一侧耗尽后另一侧整段接上；block 未耗尽时 allow 在任一
// 前缀里占比恒 ≤25%，预算截断不会只查完放行侧、拦截侧
// 颗粒无收。
func interleaveTasks(allow, block []queryTask) []queryTask {
	out := make([]queryTask, 0, len(allow)+len(block))
	ai, bi := 0, 0
	for ai < len(allow) || bi < len(block) {
		for k := 0; k < 3 && bi < len(block); k++ {
			out = append(out, block[bi])
			bi++
		}
		if ai < len(allow) {
			out = append(out, allow[ai])
			ai++
		}
	}
	return out
}

// staleTiers classifies cached domains for r50 tier ordering:
// 1 = stale positive (old IP still in the list), 2 = stale
// negative only (was definitively dead). Absent from the map
// means no entry at all (tier 0, queried first). Fresh entries
// are hits and never reach ordering.
func staleTiers(c *cache) map[string]int {
	tiers := make(map[string]int)
	for _, e := range c.Entries {
		if !c.isStaleEntry(e) {
			continue
		}
		k := string(e.Kind) + "\x00" + e.Domain
		if e.isNegative() {
			if _, ok := tiers[k]; !ok {
				tiers[k] = 2
			}
		} else {
			tiers[k] = 1
		}
	}
	return tiers
}

// orderByTier orders keys absent-first, then stale-positive,
// then stale-negative (r50, see refreshQuery), applying the
// r49 rotate+spread within each tier. Cache hits are dropped.
func orderByTier(keys []string, kind byte, hits map[string]bool, tiers map[string]int, start time.Time) []string {
	var buckets [3][]string
	prefix := string(kind) + "\x00"
	for _, d := range keys {
		k := prefix + d
		if hits[k] {
			continue
		}
		buckets[tiers[k]] = append(buckets[tiers[k]], d)
	}
	out := make([]string, 0, len(keys))
	for _, b := range buckets {
		out = append(out, spreadByParent(rotateKeys(b, start))...)
	}
	return out
}

// dropStaleBatch removes retained stale entries for every
// domain in drop (key kind\x00domain) in one pass (r50; the
// r37 per-domain version was quadratic, see refreshQuery).
// Success replaces stale, nodata retires it; fail /
// budget-skipped domains are simply absent from drop and keep
// theirs. Entries appended this round expire in the future, so
// isStaleEntry keeps them even though their domain is in drop.
func dropStaleBatch(c *cache, drop map[string]bool) {
	if len(drop) == 0 {
		return
	}
	kept := c.Entries[:0]
	for _, e := range c.Entries {
		if c.isStaleEntry(e) && drop[string(e.Kind)+"\x00"+e.Domain] {
			continue
		}
		kept = append(kept, e)
	}
	c.Entries = kept
}

// rotateKeys 把已排序域名表按小时桶轮转：offset=(hour*7919)%n
// （7919 为质数步长，相邻小时起点散开）。n<=1 原样返回。
// fix55-taskB，见 refreshQuery 注释。
func rotateKeys(keys []string, start time.Time) []string {
	n := len(keys)
	if n <= 1 {
		return keys
	}
	off := int((start.Unix() / 3600 * 7919) % int64(n))
	if off < 0 {
		off += n
	}
	if off == 0 {
		return keys
	}
	out := make([]string, 0, n)
	out = append(out, keys[off:]...)
	out = append(out, keys[:off]...)
	return out
}

// parentDomain is the registrable-domain approximation used for
// spreading: last two labels, or last three when the last two
// are a shared suffix (com.cn, co.uk, ... in sharedSuffixBare).
// r50: the r49 strip-first-label parent left deep clusters
// ungrouped (a1.x.cluster.com and a2.y.cluster.com counted as
// different parents), so a truncated prefix could still be one
// operator's IP pool. Last-two-labels groups the whole cluster.
func parentDomain(d string) string {
	labels := strings.Split(d, ".")
	if len(labels) <= 2 {
		return d
	}
	last2 := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if sharedSuffixBare[last2] {
		return labels[len(labels)-3] + "." + last2
	}
	return last2
}

// spreadByParent round-robins keys across parent domains
// (parentDomain; a two-label domain is its own parent),
// preserving input order within each parent and first-appearance
// order of parents. r49, see refreshQuery: any prefix of the
// result holds at most ceil(prefix/parents) siblings per parent,
// so a budget-truncated round covers distinct IP pools instead
// of one alphabetical cluster. Full set is preserved exactly.
func spreadByParent(keys []string) []string {
	if len(keys) <= 2 {
		return keys
	}
	parentOf := parentDomain
	groups := make(map[string][]string, len(keys)/2)
	var order []string
	for _, k := range keys {
		p := parentOf(k)
		if _, ok := groups[p]; !ok {
			order = append(order, p)
		}
		groups[p] = append(groups[p], k)
	}
	out := make([]string, 0, len(keys))
	for len(out) < len(keys) {
		next := order[:0]
		for _, p := range order {
			g := groups[p]
			out = append(out, g[0])
			if len(g) > 1 {
				groups[p] = g[1:]
				next = append(next, p)
			}
		}
		order = next
	}
	return out
}

// seedLiteralEntries puts IP-literal list entries straight into
// the cache (r49, see runBuild). Already-cached literals keep
// their entry; expiry is TTLMax so they re-seed daily at zero
// query cost. Bogus literals are seeded too and filtered by
// buildList, same as bogus DNS answers.
func seedLiteralEntries(cfg config, ds domainSets, c *cache, start time.Time) {
	hits := c.hitSet()
	seed := func(kind byte, set map[string]bool) {
		for d := range set {
			ip, err := netip.ParseAddr(d)
			if err != nil || hits[string(kind)+"\x00"+d] {
				continue
			}
			c.Entries = append(c.Entries, cacheEntry{
				Kind:   kind,
				IP:     ip.Unmap(),
				Expire: start.Unix() + int64(cfg.TTLMax),
				Domain: d,
			})
		}
	}
	seed('b', ds.Block)
	seed('a', ds.Allow)
}

// negTTL is the builder negative-cache lifetime (r49). Block
// side: 30min + deterministic per-domain jitter up to 90min, so
// a round that negative-caches tens of thousands of dead domains
// does not have them all expire (and re-flood the next round) in
// the same minute. Allow side: flat 30min, veto freshness first.
// Both are far below the script neg_seed's 30min+rand6h, so a
// hijacked-upstream NXDOMAIN burst self-heals within ~2h.
func negTTL(kind byte, domain string) int64 {
	if kind == 'a' {
		return 1800
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(domain))
	return 1800 + int64(h.Sum32()%5400)
}

// negativeEntry is the 0.0.0.0 marker entry (same shape the
// script's neg_seed writes; buildList and hitSet already treat
// it as "checked, no IP" and never emit it into the list).
func negativeEntry(kind byte, domain string, start time.Time) cacheEntry {
	return cacheEntry{
		Kind:   kind,
		IP:     netip.IPv4Unspecified(),
		Expire: start.Unix() + negTTL(kind, domain),
		Domain: domain,
	}
}

// minQueryWindow: r50. A task started with less than this much
// budget left cannot realistically complete; it used to run
// anyway and land in QueryFail, polluting fail stats (and the
// r16 fail guard) with a whole last wave of artificial
// failures. Mark it Skipped instead — same bucket as
// never-started, note=budget_exhausted still set.
const minQueryWindow = 50 * time.Millisecond

// runTasks 并发执行查询任务：每域名一任务、并发=CONCURRENCY、
// 总预算截止后未开始的任务记 Skipped。
func runTasks(cfg config, tasks []queryTask, budgetDeadline time.Time) []taskOutcome {
	jobs := make(chan queryTask)
	outcomes := make(chan taskOutcome, len(tasks))
	workers := cfg.Concurrency
	if workers > len(tasks) {
		workers = len(tasks)
	}
	if workers < 1 {
		workers = 1
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if time.Until(budgetDeadline) < minQueryWindow {
					outcomes <- taskOutcome{Task: t, Skipped: true}
					continue
				}
				res := queryDomain(cfg.Upstreams, t.Domain, budgetDeadline)
				outcomes <- taskOutcome{Task: t, Result: res}
			}
		}()
	}
	go func() {
		for _, t := range tasks {
			jobs <- t
		}
		close(jobs)
	}()
	wg.Wait()
	close(outcomes)
	out := make([]taskOutcome, 0, len(tasks))
	for o := range outcomes {
		out = append(out, o)
	}
	return out
}

// countExistingList 数现有 ipblock.list 的 v4/v6 条数（护栏用）。
func countExistingList(dataDir string) (int, int) {
	raw, err := os.ReadFile(filepath.Join(dataDir, "ipblock.list"))
	if err != nil {
		return 0, 0
	}
	n4, n6 := 0, 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "4\t") {
			n4++
		} else if strings.HasPrefix(line, "6\t") {
			n6++
		}
	}
	return n4, n6
}
