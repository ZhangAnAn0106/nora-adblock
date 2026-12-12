package main

// fix54r3 tests: singleton flock, ownedDaemon identity, atomic cfg,
// syncSwitches extensions, config hot-reload signature, flowKey
// proto, QUIC block-only connmark, ENOBUFS no-sleep, flush
// serialisation, observe/connlog write-failure retention, exec
// timeout, deleteJumpLoop cap, verifyRules per-rule -C, logf silence.

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// daemonWithConfig builds a test daemon with cfg stored atomically.
func daemonWithConfig(cfg Config) *daemon {
	d := &daemon{}
	d.setConfig(cfg)
	return d
}

func TestDaemonLockExclusive(t *testing.T) {
	dir := t.TempDir()
	f1, err := acquireDaemonLock(dir)
	if err != nil {
		t.Fatalf("first lock: %v", err)
	}
	// Second instance must fail without disturbing the first.
	f2, err := acquireDaemonLock(dir)
	if err == nil {
		f2.Close()
		t.Fatal("second lock succeeded, want EWOULDBLOCK")
	}
	if !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("second lock err = %v, want EWOULDBLOCK", err)
	}
	f1.Close()
	f3, err := acquireDaemonLock(dir)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	f3.Close()
}

func TestOwnedDaemonFields(t *testing.T) {
	good := []byte("/data/adb/modules/nora_adblock/nora-adblockd\x00--start\x00")
	cases := []struct {
		name   string
		pid    int
		cmd    []byte
		fields []string
		actual string
		want   bool
	}{
		{"exact", 42, good, []string{"42", "12345", daemonVersion}, "12345", true},
		{"bare argv0", 42, []byte("nora-adblockd\x00"), []string{"42", "9"}, "9", true},
		{"mention only", 42, []byte("vim\x00/var/log/nora-adblockd.log\x00"), []string{"42", "9"}, "9", false},
		{"argv0 suffix", 42, []byte("/bin/nora-adblockd-helper\x00"), []string{"42", "9"}, "9", false},
		{"placeholder zero", 42, good, []string{"42", "0"}, "0", false},
		{"placeholder empty", 42, good, []string{"42", ""}, "", false},
		{"starttime mismatch (pid reuse)", 42, good, []string{"42", "111"}, "222", false},
		{"pid mismatch", 42, good, []string{"43", "12345"}, "12345", false},
		{"no starttime field", 42, good, []string{"42"}, "12345", false},
		{"no pidfile fields", 42, good, nil, "12345", false},
	}
	for _, c := range cases {
		if got := ownedDaemonFields(c.pid, c.cmd, c.fields, c.actual); got != c.want {
			t.Errorf("%s: ownedDaemonFields = %v, want %v", c.name, got, c.want)
		}
	}
	if validStarttime("0") || validStarttime("") || validStarttime("abc") || !validStarttime("123") {
		t.Error("validStarttime wrong")
	}
}

func TestFlowKeyIncludesProto(t *testing.T) {
	base := pktInfo{family: 4, src: net.ParseIP("10.0.0.2"), dst: net.ParseIP("1.2.3.4"), srcPort: 5000, dstPort: 443}
	tcp := base
	tcp.proto, tcp.tcp = 6, true
	udp := base
	udp.proto, udp.udp = 17, true
	if flowKey(tcp) == flowKey(udp) {
		t.Fatalf("tcp/udp same tuple share flowKey %q", flowKey(tcp))
	}
	if !strings.HasSuffix(flowKey(tcp), "/4/6") || !strings.HasSuffix(flowKey(udp), "/4/17") {
		t.Errorf("flowKeys = %q / %q, want /4/6 and /4/17", flowKey(tcp), flowKey(udp))
	}
}

func TestQUICConnMarkBlockOnly(t *testing.T) {
	if _, use := quicConnMark(true); use {
		t.Error("QUIC accept must not stamp a connmark")
	}
	mark, use := quicConnMark(false)
	if !use || mark != int(ConnMarkBlock) {
		t.Errorf("QUIC block mark = %d,%v want ConnMarkBlock,true", mark, use)
	}
}

func TestSyncSwitchesFix54r3Fields(t *testing.T) {
	setLogging(t, true)
	d := daemonWithConfig(DefaultConfig())
	nc := DefaultConfig()
	nc.DNSCaptureRoot = false // r27: default on, flip off
	if !d.syncSwitches(nc) {
		t.Fatal("DNSCaptureRoot flip not a filter change")
	}
	if d.config().DNSCaptureRoot {
		t.Fatal("DNSCaptureRoot not stored")
	}
	if d.syncSwitches(nc) {
		t.Fatal("same config reported changed twice")
	}
	nc.ProxyUIDs = []int{0, 10381}
	if !d.syncSwitches(nc) || len(d.config().ProxyUIDs) != 2 {
		t.Fatal("ProxyUIDs change not synced")
	}
	nc.ProxyPkgs = []string{"com.boxproxy.box", "com.example.proxy"}
	if !d.syncSwitches(nc) || len(d.config().ProxyPkgs) != 2 {
		t.Fatal("ProxyPkgs change not synced")
	}
	nc.ProxyMarks = []uint32{16777216}
	if !d.syncSwitches(nc) || len(d.config().ProxyMarks) != 1 {
		t.Fatal("ProxyMarks change not synced")
	}
	if d.syncSwitches(nc) {
		t.Fatal("settled config reported changed")
	}
}

func TestLoadConfigHotSignatureAndVanish(t *testing.T) {
	setLogging(t, true)
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("ENABLED=1\nDNS_FILTER=0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d := daemonWithConfig(DefaultConfig())
	nc := d.loadConfigHot(dir)
	if nc.DNSFilter {
		t.Fatal("first load should see DNS_FILTER=0")
	}
	d.setConfig(nc) // tick folds it in via syncSwitches
	// Vanished config: keep running switches, do not revert to defaults.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if nc := d.loadConfigHot(dir); nc.DNSFilter {
		t.Fatal("vanished config reverted DNSFilter to default")
	}
	// Recreated with different size: picked up.
	if err := os.WriteFile(path, []byte("ENABLED=1\nDNS_FILTER=1\nSNI_FILTER=0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if nc := d.loadConfigHot(dir); !nc.DNSFilter || nc.SNIFilter {
		t.Fatalf("recreated config not loaded: %+v", nc)
	}
}

func TestDeleteJumpLoopCap(t *testing.T) {
	n := 0
	got := deleteJumpLoop(func() error {
		n++
		if n <= 3 {
			return nil
		}
		return errors.New("no such rule")
	}, maxJumpDeletes)
	if got != 3 {
		t.Errorf("deleted %d, want 3", got)
	}
	got = deleteJumpLoop(func() error { return nil }, maxJumpDeletes)
	if got != maxJumpDeletes {
		t.Errorf("always-succeed deleted %d, want cap %d", got, maxJumpDeletes)
	}
}

func TestExecTimeout(t *testing.T) {
	old := cmdTimeout
	cmdTimeout = 50 * time.Millisecond
	defer func() { cmdTimeout = old }()
	start := time.Now()
	if err := execRun("sh", "-c", "sleep 2"); err == nil {
		t.Fatal("sleeping command should time out")
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("timeout took %v", el)
	}
}

func TestENOBUFSNoSleepCounted(t *testing.T) {
	r := newTestRig(context.Background())
	for i := 0; i < 3; i++ {
		if got := r.h.handle(enobufsErr()); got != 0 {
			t.Fatalf("ENOBUFS stopped loop: %d", got)
		}
	}
	if r.sleeps != 0 {
		t.Errorf("ENOBUFS slept %d times, want 0", r.sleeps)
	}
	if got := r.h.enobufsCount(); got != 3 {
		t.Errorf("enobufsCount = %d, want 3", got)
	}
}

func TestQueueFatalFiresOnFatalOnce(t *testing.T) {
	r := newTestRig(context.Background())
	fired := 0
	r.h.onFatal = func() { fired++ }
	r.h.handle(ebadfErr())
	r.h.handle(ebadfErr())
	if fired != 1 {
		t.Errorf("onFatal fired %d times, want 1", fired)
	}
}

func TestBlockLogConcurrentFlushAndObserveRetention(t *testing.T) {
	dir := t.TempDir()
	setLogging(t, true)
	b := newBlockLog(dir)
	b.setObserve(true, 7, true)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				b.record("ads.example.com", 1000)
				b.flush(10, 2)
			}
		}()
	}
	wg.Wait()
	if _, total, _ := b.snapshot(); total != 160 {
		t.Fatalf("total = %d, want 160", total)
	}
	// Observe write failure (target is a directory) keeps the delta.
	obsPath := filepath.Join(dir, "block_observe.tsv")
	if err := os.Mkdir(obsPath, 0755); err != nil {
		t.Fatal(err)
	}
	b.flushObserve()
	b.mu.Lock()
	kept := len(b.observe)
	b.mu.Unlock()
	if kept == 0 {
		t.Fatal("observe delta cleared despite failed write")
	}
	if err := os.Remove(obsPath); err != nil {
		t.Fatal(err)
	}
	b.flushObserve()
	raw, err := os.ReadFile(obsPath)
	if err != nil || !strings.Contains(string(raw), "ads.example.com") {
		t.Fatalf("observe file after retry: err=%v body=%q", err, raw)
	}
	b.mu.Lock()
	left := len(b.observe)
	b.mu.Unlock()
	if left != 0 {
		t.Errorf("observe delta not cleared after success: %d keys", left)
	}
}

func TestConnLogPersistFailureKeepsDirty(t *testing.T) {
	dir := t.TempDir()
	c := newConnLogger(true, 3600, 200)
	c.log(1000, "1.2.3.4", 443, "ads.example.com", "DROP", 1)
	if err := os.Mkdir(filepath.Join(dir, "conn.log"), 0755); err != nil {
		t.Fatal(err)
	}
	c.persist(dir)
	c.mu.Lock()
	dirty := c.dirty
	c.mu.Unlock()
	if !dirty {
		t.Fatal("dirty cleared despite failed persist")
	}
	if err := os.Remove(filepath.Join(dir, "conn.log")); err != nil {
		t.Fatal(err)
	}
	c.persist(dir)
	c.mu.Lock()
	dirty = c.dirty
	c.mu.Unlock()
	if dirty {
		t.Fatal("dirty not cleared after successful persist")
	}
	if _, err := os.Stat(filepath.Join(dir, "conn.log")); err != nil {
		t.Fatalf("conn.log missing: %v", err)
	}
}

func TestWriteCountsAtomic(t *testing.T) {
	dir := t.TempDir()
	lm := NewListManager(dir)
	writeCountsAtomic(dir, lm)
	raw, err := os.ReadFile(filepath.Join(dir, "counts.env"))
	if err != nil || !strings.Contains(string(raw), "block=0") {
		t.Fatalf("counts.env: err=%v body=%q", err, raw)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp.") {
			t.Errorf("leftover tmp file %s", e.Name())
		}
	}
}

func TestLogfSilentWhenLoggingOff(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	setLogging(t, false)
	logf("must not appear anywhere")
	os.Stderr = old
	w.Close()
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	r.Close()
	if n != 0 {
		t.Errorf("stderr written while LOGGING=0: %q", buf[:n])
	}
	if _, err := os.Stat(filepath.Join(dir, "daemon.log")); !os.IsNotExist(err) {
		t.Errorf("daemon.log created while LOGGING=0 (err=%v)", err)
	}
}

func TestConfigAtomicConcurrentAccess(t *testing.T) {
	setLogging(t, true)
	d := daemonWithConfig(DefaultConfig())
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				nc := DefaultConfig()
				nc.DNSFilter = (j+n)%2 == 0
				nc.ProxyMarks = []uint32{uint32(j)}
				d.syncSwitches(nc)
				_ = d.config()
			}
		}(i)
	}
	wg.Wait()
}

func TestVerifyRulesPerRuleCheck(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	fake := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fake, 0755); err != nil {
		t.Fatal(err)
	}
	// -S reports a full-looking chain, but the 8443 queue rule is
	// missing: only the per-rule -C can catch it.
	script := "#!/bin/sh\n" +
		"case \"$*\" in\n" +
		"  *\"-C\"*\"tcp\"*\"8443\"*) exit 1;;\n" + // r49: filter also checks udp/8443 REJECT
		"  *filter*) for i in 1 2 3 4 5 6; do echo '-A NORA_ADBLOCK_REJ -p udp --dport 443 -j REJECT'; done;;\n" +
		"  *) for i in $(seq 1 19); do echo '-A NORA_ADBLOCK -j NFQUEUE'; done;;\n" + // r50: 5 DNS + 14 SNI
		"esac\n"
	if err := os.WriteFile(filepath.Join(fake, "iptables"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig() // DNS+SNI on (5+14 NFQUEUE, r50), QUIC mode 1
	if fail := verifyRulesFake(t, fake, cfg); fail != 1 {
		t.Fatalf("verifyRules fail = %d, want exactly 1 (missing 8443 rule)", fail)
	}
}
