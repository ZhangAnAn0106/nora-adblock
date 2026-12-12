package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// statsFileName is the dedicated counts store: the WebUI's only data source
// for 今日拦截 / 最近拦截. It is deliberately decoupled from the log files —
// counts accumulate whether or not LOGGING is on.
const statsFileName = "blocked_stats"

// Hard caps so data files can never grow unbounded:
//   - daemon.log / blocked.log: maxLogBytes each, one rotated backup kept
//     (2 files x (current + backup) x 512 KiB = ~2 MiB total).
//   - blocked_stats: today only, at most maxCountDomains domains.
const (
	maxLogBytes     = 512 << 10
	maxCountDomains = 500
)

// blockLog counts blocked domains (never payloads). Cumulative per-domain
// counts for today are persisted to blocked_stats on every flush and restored
// on startup, so they survive daemon restarts. blocked.log is only a detail
// log (one aggregated batch per flush) and is written solely when logging is
// enabled; the counts never depend on it.
// statsFlushInterval throttles write-through persistence of blocked_stats:
// the first record after a flush writes immediately, later records at
// most once per interval.
const statsFlushInterval = 2 * time.Second

type blockLog struct {
	mu sync.Mutex
	// fix54r3: flushMu serialises whole flush/flushObserve runs.
	// record()'s write-through flush, the slow tick and shutdown can
	// call flush concurrently; without this their writeStats renames
	// and blocked.log appends interleaved (older snapshot landing
	// after a newer one, torn log batches).
	flushMu   sync.Mutex
	flushWG   sync.WaitGroup // r41: async flush off packet path
	flushWGmu sync.Mutex     // fix54r46: Add/Wait 不得并发（race 实证）
	dir       string
	day       string
	// r47: [dayStart, dayEnd) unix bounds of day, so rollDayLocked
	// is two integer compares instead of time.Now().Format (an
	// allocation) under the global counting mutex on every judged
	// packet from every queue.
	dayStart, dayEnd int64
	counts           map[string]int    // today's cumulative counts (persisted)
	lastSeen         map[string]int64  // domain -> unix time of its most recent block (persisted)
	lastUID          map[string]uint32 // fix54r54: domain -> uid of its most recent block (persisted, 0=unknown)
	total            int
	judged           int              // fix54r27: today's judged decisions (拦截率分母, persisted as judged=)
	layerJudged      map[string]int   // fix54r33: dns/sni/quic 分层判定
	layerBlocked     map[string]int   // fix54r33: dns/sni/quic 分层拦截
	layerUs          map[string]int64 // fix54r35: 分层判定总耗时 µs（均时=us/judged）
	pending          map[string]int   // counts since last flush, feeds blocked.log
	lastFlush        time.Time        // last flush (zero = never)
	// last flush's header counts, reused by record-triggered write-through
	// flushes (the daemon's tick refreshes them with live list counts).
	lastRules, lastWhite int
	// observe (1.3.4 N1): hour-bucketed domain+uid aggregation, flushed
	// to block_observe.tsv every 5 minutes by the slow tick. Off until
	// setObserve enables it (tests default off; the daemon enables it
	// from BLOCK_OBSERVE*). The counts above are unaffected.
	observeOn        bool
	observeKeepDays  int
	observeUID       bool
	observe          map[string]int // "hour\tdomain\tuid" -> count
	lastObserveFlush time.Time
}

func newBlockLog(dir string) *blockLog {
	b := &blockLog{
		dir:             dir,
		day:             today(),
		counts:          make(map[string]int),
		lastSeen:        make(map[string]int64),
		lastUID:         make(map[string]uint32),
		pending:         make(map[string]int),
		layerJudged:     make(map[string]int),
		layerBlocked:    make(map[string]int),
		layerUs:         make(map[string]int64),
		observeKeepDays: 7,
		observe:         make(map[string]int),
	}
	b.setDayBounds(time.Now())
	b.loadStats()
	return b
}

// setObserve enables/disables the N1 aggregation. keepDays is clamped
// to 1..90 (0 or out of range keeps the previous value); recordUID off
// stores uid 0 so the file carries no per-app attribution.
func (b *blockLog) setObserve(on bool, keepDays int, recordUID bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.observeOn = on
	if keepDays >= 1 && keepDays <= 90 {
		b.observeKeepDays = keepDays
	}
	b.observeUID = recordUID
}

func today() string { return time.Now().Format("2006-01-02") }

// setDayBounds records the local-midnight bounds of now's date
// (r47). Caller holds mu, or the blockLog is not yet shared.
func (b *blockLog) setDayBounds(now time.Time) {
	y, m, d := now.Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	b.dayStart = start.Unix()
	b.dayEnd = start.AddDate(0, 0, 1).Unix()
}

// loadStats restores today's counts from blocked_stats; a stale (previous
// day) or unreadable file simply starts the day fresh.
func (b *blockLog) loadStats() {
	f, err := os.Open(filepath.Join(b.dir, statsFileName))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	sumDomains := 0
	defer func() {
		if sumDomains > b.total {
			b.total = sumDomains
		}
	}()
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			if k == "date" && v != b.day {
				sumDomains = 0
				b.counts = make(map[string]int)
				b.lastSeen = make(map[string]int64)
				b.lastUID = make(map[string]uint32)
				b.total = 0
				b.judged = 0
				b.layerJudged = make(map[string]int)
				b.layerBlocked = make(map[string]int)
				b.layerUs = make(map[string]int64)
				return
			}
			if strings.HasPrefix(k, "layer_") {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
					parts := strings.Split(k, "_") // layer_<dns|sni|quic>_<judged|blocked|us_total>
					if len(parts) == 4 && parts[2] == "us" && parts[3] == "total" {
						if b.layerUs == nil {
							b.layerUs = make(map[string]int64)
						}
						b.layerUs[parts[1]] = n
					}
					if len(parts) == 3 {
						if parts[2] == "judged" {
							b.layerJudged[parts[1]] = int(n)
						}
						if parts[2] == "blocked" {
							b.layerBlocked[parts[1]] = int(n)
						}
					}
				}
			}
			if k == "judged" {
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					b.judged = n
				}
			}
			// fix54r37: total= is authoritative — eviction no longer
			// deducts from total, so total can exceed the sum of the
			// per-domain lines that survive in the file.
			if k == "total" {
				if n, err := strconv.Atoi(v); err == nil && n > b.total {
					b.total = n
				}
			}
			continue
		}
		// Domain lines: "domain count" (legacy), "domain count unixtime",
		// or "domain count unixtime uid" (fix54r54: 来源软件 uid).
		fields := strings.Fields(line)
		if len(fields) >= 2 && len(fields) <= 4 {
			if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 {
				b.counts[fields[0]] = n
				sumDomains += n
				if len(fields) >= 3 {
					if ts, err := strconv.ParseInt(fields[2], 10, 64); err == nil && ts > 0 {
						b.lastSeen[fields[0]] = ts
					}
				}
				if len(fields) == 4 {
					if u, err := strconv.ParseUint(fields[3], 10, 32); err == nil && u > 0 {
						if b.lastUID == nil {
							b.lastUID = make(map[string]uint32)
						}
						b.lastUID[fields[0]] = uint32(u)
					}
				}
			}
		}
	}
}

// rollDayLocked resets today's counters on date change (caller holds mu).
func (b *blockLog) rollDayLocked() {
	now := time.Now()
	if u := now.Unix(); u >= b.dayStart && u < b.dayEnd && b.dayEnd != 0 {
		return // r47 fast path: still the same local day
	}
	if d := now.Format("2006-01-02"); d != b.day {
		b.day = d
		b.setDayBounds(now)
		b.counts = make(map[string]int)
		b.lastSeen = make(map[string]int64)
		b.lastUID = make(map[string]uint32)
		b.pending = make(map[string]int)
		b.total = 0
		b.judged = 0
		b.layerJudged = make(map[string]int)
		b.layerBlocked = make(map[string]int)
		b.layerUs = make(map[string]int64)
	} else {
		b.setDayBounds(now) // same date, stale bounds (clock jump)
	}
}

// recordJudged counts one judged decision (fix54r27 拦截率口径:
// 今日拦截 total / 今日判定 judged; judged counts every DNS name and
// every SNI/QUIC flow the daemon actually decided; exempt/loopback/
// marked proxy traffic never enters a queue and is not counted).
func (b *blockLog) recordJudged(blocked bool) { b.recordJudgedLayer("dns", blocked) }

// fix54r33: 分层拦截率（dns/sni/quic 各自 judged/blocked，持久化）。
func (b *blockLog) recordJudgedLayer(layer string, blocked bool) {
	b.recordJudgedLayerTimed(layer, blocked, 0)
}

// fix54r35: 带判定耗时（µs）的分层计数，面板显示每层均时。
func (b *blockLog) recordJudgedLayerTimed(layer string, blocked bool, us int64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.rollDayLocked()
	if layer != "doh" {
		b.judged++
	} // r41: DoH端点单独口径不虚高总率
	if b.layerJudged == nil {
		b.layerJudged = make(map[string]int)
		b.layerBlocked = make(map[string]int)
	}
	if b.layerUs == nil {
		b.layerUs = make(map[string]int64)
	}
	b.layerUs[layer] += us
	b.layerJudged[layer]++
	if blocked {
		b.layerBlocked[layer]++
	}
	// fix54r37: reserve the flush slot inside the lock so a burst
	// of concurrent records triggers one flush, not one per record
	// queueing on flushMu in the packet path.
	due := b.lastFlush.IsZero() || time.Since(b.lastFlush) >= statsFlushInterval
	if due {
		b.lastFlush = time.Now()
	}
	rules, white := b.lastRules, b.lastWhite
	b.mu.Unlock()
	if due {
		b.flushAsync(rules, white) // r41: IO off packet path
	}
}

func (b *blockLog) judgedToday() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollDayLocked()
	return b.judged
}

// observeMaxKeys hard-caps the in-memory observe aggregation
// (fix54r37): hour x domain x uid keys grew without bound between
// 5-minute flushes on a busy device. New keys past the cap are
// dropped (counts/total unaffected).
const observeMaxKeys = 20000
const pendingMaxKeys = 5000

func (b *blockLog) record(domain string, uid uint32) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.rollDayLocked()
	if _, ok := b.counts[domain]; !ok && len(b.counts) >= maxCountDomains {
		b.evictMinLocked()
	}
	b.counts[domain]++
	b.lastSeen[domain] = time.Now().Unix()
	if uid != 0 { // fix54r54: 来源软件（uid=0 未知不覆盖已知）
		if b.lastUID == nil {
			b.lastUID = make(map[string]uint32)
		}
		b.lastUID[domain] = uid
	}
	if _, ok := b.pending[domain]; ok || len(b.pending) < pendingMaxKeys {
		b.pending[domain]++
	}
	b.total++
	if b.observeOn {
		u := uid
		if !b.observeUID {
			u = 0
		}
		k := observeKey(time.Now(), domain, uint32(u))
		if _, ok := b.observe[k]; ok || len(b.observe) < observeMaxKeys {
			b.observe[k]++
		}
	}
	due := b.lastFlush.IsZero() || time.Since(b.lastFlush) >= statsFlushInterval
	if due {
		b.lastFlush = time.Now() // reserve inside lock (r37)
	}
	rules, white := b.lastRules, b.lastWhite
	b.mu.Unlock()
	if due {
		// Write-through async (r41): stats reach disk within ~2s, but
		// file IO never stalls the NFQUEUE verdict path.
		b.flushAsync(rules, white)
	}
}

// evictMinLocked drops the least-hit domain to make room for a new one.
func (b *blockLog) evictMinLocked() {
	minDom, minN := "", 0
	for d, n := range b.counts {
		if minDom == "" || n < minN {
			minDom, minN = d, n
		}
	}
	if minDom != "" {
		// fix54r37: total is today's cumulative blocks and must not
		// shrink when a domain is evicted from the top-500 table —
		// the panel's 今日拦截 went backwards on busy days.
		delete(b.counts, minDom)
		delete(b.lastSeen, minDom)
		delete(b.lastUID, minDom)
	}
}

func (b *blockLog) snapshot() (day string, total, unique int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.day, b.total, len(b.counts)
}

func (b *blockLog) countOf(domain string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.counts[domain]
}

// lastOf returns the unix time of the domain's most recent block today,
// or 0 if unknown (e.g. restored from a legacy stats file without times).
func (b *blockLog) lastOf(domain string) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lastSeen[domain]
}

// statEntry is one domain's row in blocked_stats.
type statEntry struct {
	domain string
	count  int
	last   int64
}

// sortedRecent orders entries for the 最近拦截 list: most recently blocked
// first; ties fall back to higher count, then domain name for stability.
func sortedRecent(counts map[string]int, lastSeen map[string]int64) []statEntry {
	entries := make([]statEntry, 0, len(counts))
	for d, n := range counts {
		entries = append(entries, statEntry{domain: d, count: n, last: lastSeen[d]})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].last != entries[j].last {
			return entries[i].last > entries[j].last
		}
		if entries[i].count != entries[j].count {
			return entries[i].count > entries[j].count
		}
		return entries[i].domain < entries[j].domain
	})
	return entries
}

// flush persists the counts file (always) and appends the pending batch to
// the blocked.log detail log (only when logging is enabled).
// flushAsync persists off the packet path (r41); flushMu serialises.
// waitFlushAsync waits out in-flight async flushes. Holding
// flushWGmu across Wait blocks new Add calls until the counter
// drains (Done needs no lock) — WaitGroup Add concurrent with Wait
// at counter zero is a data race (fix54r46, -race 实证).
func (b *blockLog) waitFlushAsync() {
	b.flushWGmu.Lock()
	b.flushWG.Wait()
	b.flushWGmu.Unlock()
}

func (b *blockLog) flushAsync(blockRules, whiteRules int) {
	b.flushWGmu.Lock()
	b.flushWG.Add(1)
	b.flushWGmu.Unlock()
	go func() { defer b.flushWG.Done(); b.flushNow(blockRules, whiteRules) }()
}

func (b *blockLog) flush(blockRules, whiteRules int) {
	b.waitFlushAsync() // explicit flush (tick/shutdown/tests) sees async writes
	b.flushNow(blockRules, whiteRules)
}

func (b *blockLog) flushNow(blockRules, whiteRules int) {
	b.flushMu.Lock() // fix54r3
	defer b.flushMu.Unlock()
	b.mu.Lock()
	b.lastRules, b.lastWhite = blockRules, whiteRules
	b.lastFlush = time.Now()
	pending := b.pending
	b.pending = make(map[string]int)
	day, total, judged := b.day, b.total, b.judged
	lj := make(map[string]int, len(b.layerJudged))
	for k, v := range b.layerJudged {
		lj[k] = v
	}
	lb := make(map[string]int, len(b.layerBlocked))
	for k, v := range b.layerBlocked {
		lb[k] = v
	}
	lu := make(map[string]int64, len(b.layerUs))
	for k, v := range b.layerUs {
		lu[k] = v
	}
	counts := make(map[string]int, len(b.counts))
	for d, n := range b.counts {
		counts[d] = n
	}
	lastSeen := make(map[string]int64, len(b.lastSeen))
	for d, ts := range b.lastSeen {
		lastSeen[d] = ts
	}
	lastUID := make(map[string]uint32, len(b.lastUID))
	for d, u := range b.lastUID {
		lastUID[d] = u
	}
	b.mu.Unlock()

	b.writeStats(day, total, judged, counts, lastSeen, lastUID, blockRules, whiteRules, lj, lb, lu)

	if len(pending) == 0 || !loggingOn.Load() {
		return
	}
	path := filepath.Join(b.dir, "blocked.log")
	rotateIfLarge(path, maxLogBytes)
	if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644); err == nil {
		domains := make([]string, 0, len(pending))
		for d := range pending {
			domains = append(domains, d)
		}
		sort.Strings(domains)
		ts := time.Now().Format("2006-01-02 15:04:05")
		for _, d := range domains {
			fmt.Fprintf(f, "%s %s %d\n", ts, d, pending[d])
		}
		f.Close()
	}
}

// observeKey builds the "epoch\thour\tdomain\tuid" bucket key.
//
// 1.4.0: the epoch (Unix hour) is the ONLY thing the panel buckets by.
// Android has no /etc/localtime that Go can read, so time.Local very
// often falls back to UTC inside the daemon while the WebView runs in
// the phone's zone — the two sides then disagree by 8 hours and every
// row lands outside the 24-hour window, which is exactly the empty
// chart seen on device (axis + baseline, zero bars, while the hit list
// showed live counts). Storing the absolute hour makes the panel
// immune to the daemon's TZ; the human-readable hour stays for logs.
func observeKey(t time.Time, domain string, uid uint32) string {
	return strconv.FormatInt(t.Unix()/3600, 10) + "\t" +
		t.Format("2006-01-02 15") + "\t" + domain + "\t" +
		strconv.FormatUint(uint64(uid), 10)
}

// flushObserve merges the in-memory hour/domain/uid deltas into
// block_observe.tsv ("hour\tdomain\tuid\tcount", tab-separated) and
// prunes buckets older than observeKeepDays. The first call after
// enabling is a no-op when nothing was recorded; a second call with no
// new records leaves the file byte-identical. Atomic via tmp+rename;
// the panel reads it through `get-observe`, never directly.
func (b *blockLog) flushObserve() {
	b.waitFlushAsync() // r41
	b.flushMu.Lock()   // fix54r3: serialise with flush()
	defer b.flushMu.Unlock()
	b.mu.Lock()
	if !b.observeOn {
		b.mu.Unlock()
		return
	}
	// fix54r3: snapshot the delta, do NOT clear it yet — it is
	// subtracted only after the merged file is safely renamed, so a
	// failed write retries next tick instead of losing the counts.
	delta := make(map[string]int, len(b.observe))
	for k, n := range b.observe {
		delta[k] = n
	}
	keepDays := b.observeKeepDays
	b.mu.Unlock()
	if len(delta) == 0 {
		return
	}
	path := filepath.Join(b.dir, "block_observe.tsv")
	merged := make(map[string]int)
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			fields := strings.Split(sc.Text(), "\t")
			var key, cnt string
			switch len(fields) {
			case 5: // epoch hour domain uid count (1.4.0)
				key, cnt = strings.Join(fields[:4], "\t"), fields[4]
			case 4: // legacy hour domain uid count — 用本地时区补 epoch
				ep := "0"
				if t, err := time.ParseInLocation("2006-01-02 15", fields[0], time.Local); err == nil {
					ep = strconv.FormatInt(t.Unix()/3600, 10)
				}
				key, cnt = ep+"\t"+strings.Join(fields[:3], "\t"), fields[3]
			default:
				continue
			}
			if n, err := strconv.Atoi(cnt); err == nil && n > 0 {
				merged[key] += n
			}
		}
		f.Close()
	}
	for k, n := range delta {
		merged[k] += n
	}
	// 按 epoch 裁剪（TZ 无关）；epoch 缺失的旧行退回小时字符串比较。
	cutoffEpoch := time.Now().AddDate(0, 0, -keepDays).Unix() / 3600
	cutoffHour := time.Now().AddDate(0, 0, -keepDays).Format("2006-01-02 15")
	keys := make([]string, 0, len(merged))
	for k := range merged {
		parts := strings.SplitN(k, "\t", 3)
		if ep, err := strconv.ParseInt(parts[0], 10, 64); err == nil && ep > 0 {
			if ep < cutoffEpoch {
				continue
			}
		} else if len(parts) >= 2 && parts[1] < cutoffHour {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, "%s\t%d\n", k, merged[k])
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid()) // fix54r3
	if err := os.WriteFile(tmp, []byte(sb.String()), 0644); err != nil {
		return // fix54r3: delta kept for the next attempt
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return // fix54r3: delta kept for the next attempt
	}
	// fix54r3: write succeeded — subtract exactly the snapshot, so
	// records that landed during the write survive for next time.
	b.mu.Lock()
	for k, n := range delta {
		if b.observe[k] <= n {
			delete(b.observe, k)
		} else {
			b.observe[k] -= n
		}
	}
	b.lastObserveFlush = time.Now()
	b.mu.Unlock()
}

// flushObserveIfDue is the slow tick's 5-minute trigger. The zero
// lastObserveFlush means "never": the first slow tick flushes.
func (b *blockLog) flushObserveIfDue() {
	b.mu.Lock()
	due := b.observeOn && time.Since(b.lastObserveFlush) >= 5*time.Minute
	b.mu.Unlock()
	if due {
		b.flushObserve()
	}
}

// writeStats atomically rewrites blocked_stats: summary lines first
// (date/total/unique/rules/whitelist), then "domain count unixtime" lines,
// most recently blocked first — the file order IS the panel's 最近拦截
// order (the panel re-sorts client-side as well).
func (b *blockLog) writeStats(day string, total, judged int, counts map[string]int, lastSeen map[string]int64, lastUID map[string]uint32, blockRules, whiteRules int, layerJudged, layerBlocked map[string]int, layerUs map[string]int64) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "date=%s\ntotal=%d\njudged=%d\nunique=%d\nrules=%d\nwhitelist=%d\n", day, total, judged, len(counts), blockRules, whiteRules)
	for _, layer := range []string{"dns", "sni", "quic"} { // fix54r33 分层
		fmt.Fprintf(&sb, "layer_%s_judged=%d\nlayer_%s_blocked=%d\nlayer_%s_us_total=%d\n", layer, layerJudged[layer], layer, layerBlocked[layer], layer, layerUs[layer])
	}
	for _, e := range sortedRecent(counts, lastSeen) {
		fmt.Fprintf(&sb, "%s %d %d %d\n", e.domain, e.count, e.last, lastUID[e.domain]) // fix54r54 第4列来源uid
	}
	// fix54r3: tmp name carries the pid so a second process (or a
	// leftover from a crashed one) never shares the staging file.
	tmp := filepath.Join(b.dir, fmt.Sprintf("%s.tmp.%d", statsFileName, os.Getpid()))
	if err := os.WriteFile(tmp, []byte(sb.String()), 0644); err == nil {
		os.Rename(tmp, filepath.Join(b.dir, statsFileName))
	}
}

func rotateIfLarge(path string, max int64) {
	if st, err := os.Stat(path); err == nil && st.Size() > max {
		os.Rename(path, path+".1")
	}
}
