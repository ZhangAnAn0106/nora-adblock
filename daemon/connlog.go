package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// connLogger (1.3.4 N4) keeps the newest N connection decisions in a
// memory ring and persists them to conn.log from the slow tick. It is
// off by default (CONN_LOG=0): enabling it costs one small struct per
// decided packet plus a ≤200-line rewrite every 15s. Lines are capped
// at 256 bytes (SNI truncated to 100 chars); no DNS reverse lookup is
// ever done. The file is local-only and pruned to CONN_LOG_KEEP on
// every persist. All methods are nil-safe: test daemons are built
// without a connLogger.
type connEntry struct {
	ts      int64
	uid     uint32
	dst     string // "ip:port"
	sni     string // "-" when unknown (flow-table hit / no SNI)
	verdict string // ACCEPT / DROP / NXDOMAIN / RST
	queue   int    // 0 DNS, 1 SNI
}

type connLogger struct {
	mu          sync.Mutex
	enabled     bool
	enabledFast atomic.Bool // r43: lock-free check on packet path
	keepSec     int
	max         int
	entries     []connEntry
	dirty       bool
	gen         uint64 // fix54r3: bumped per log(); persist clears dirty only if unchanged
	// fix54r3: persistMu serialises persist() file writes.
	persistMu sync.Mutex
}

func newConnLogger(enabled bool, keepSec, max int) *connLogger {
	if keepSec <= 0 {
		keepSec = 3600
	}
	if max <= 0 {
		max = 200
	}
	c := &connLogger{enabled: enabled, keepSec: keepSec, max: max}
	c.enabledFast.Store(enabled)
	return c
}

func (c *connLogger) setConnLog(enabled bool, keepSec, max int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.enabled = enabled
	c.enabledFast.Store(enabled)
	if keepSec > 0 {
		c.keepSec = keepSec
	}
	if max > 0 {
		c.max = max
		if len(c.entries) > c.max { // fix54r3: shrink applies now
			c.entries = append([]connEntry(nil), c.entries[len(c.entries)-c.max:]...)
		}
	}
}

func (c *connLogger) log(uid uint32, dst string, port uint16, sni, verdict string, queue int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enabled {
		return
	}
	if len(sni) > 100 {
		sni = sni[:100]
	}
	c.entries = append(c.entries, connEntry{
		ts:      time.Now().Unix(),
		uid:     uid,
		dst:     dst + ":" + strconv.Itoa(int(port)),
		sni:     sni,
		verdict: verdict,
		queue:   queue,
	})
	if len(c.entries) > c.max {
		c.entries = append([]connEntry(nil), c.entries[len(c.entries)-c.max:]...)
	}
	c.dirty = true
	c.gen++ // fix54r3
}

// snapshot returns a copy, oldest first.
func (c *connLogger) snapshot() []connEntry {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]connEntry, len(c.entries))
	copy(out, c.entries)
	return out
}

// persist rewrites conn.log from the ring (pruned to keepSec), only
// when enabled and dirty. Called from the slow tick (~15s).
func (c *connLogger) persist(dir string) {
	if c == nil {
		return
	}
	c.persistMu.Lock() // fix54r3
	defer c.persistMu.Unlock()
	c.mu.Lock()
	if !c.enabled || !c.dirty {
		c.mu.Unlock()
		return
	}
	cutoff := time.Now().Unix() - int64(c.keepSec)
	kept := c.entries[:0]
	for _, e := range c.entries {
		if e.ts >= cutoff {
			kept = append(kept, e)
		}
	}
	c.entries = kept
	// fix54r3: dirty is cleared only after a successful write, and
	// only if no new entry landed meanwhile (gen unchanged).
	gen := c.gen
	entries := make([]connEntry, len(c.entries))
	copy(entries, c.entries)
	c.mu.Unlock()

	var sb strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&sb, "%s uid=%d dst=%s sni=%s verdict=%s queue=%d\n",
			time.Unix(e.ts, 0).Format("2006-01-02 15:04:05"), e.uid, e.dst, e.sni, e.verdict, e.queue)
	}
	path := filepath.Join(dir, "conn.log")
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid()) // fix54r3
	if err := os.WriteFile(tmp, []byte(sb.String()), 0644); err != nil {
		return // fix54r3: still dirty, retried next tick
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return
	}
	c.mu.Lock()
	if c.gen == gen {
		c.dirty = false
	}
	c.mu.Unlock()
}
