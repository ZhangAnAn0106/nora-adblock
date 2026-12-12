package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "config")
	if err := os.WriteFile(p, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Defaults: DoT/DoH off, watch on, reassembly on, QUIC mode 1.
func TestDefaultConfig131(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.DOTFilter {
		t.Error("DOT_FILTER must default off")
	}
	if cfg.DOHFilter {
		t.Error("DOH_FILTER must default off")
	}
	if !cfg.DOHWatch {
		t.Error("DOH_WATCH must default on")
	}
	if !cfg.SNIReasm {
		t.Error("SNI_REASM must default on")
	}
	if cfg.QUICMode != 1 {
		t.Errorf("QUIC_MODE must default to 1, got %d", cfg.QUICMode)
	}
	if len(cfg.QUICExemptPkgs) != 0 {
		t.Errorf("QUIC_EXEMPT_PACKAGES must default empty, got %v", cfg.QUICExemptPkgs)
	}
}

// Old QUIC_FILTER maps to QUIC_MODE only when the file has no
// QUIC_MODE at all, so a 1.2.x user's QUIC_FILTER=0 keeps working and
// a user who sets both keeps the newer key authoritative.
func TestQUICFilterLegacyMapping(t *testing.T) {
	dir := t.TempDir()
	// QUIC_FILTER=0, no QUIC_MODE -> mode 0
	cfg := loadConfig(writeConfig(t, dir, "QUIC_FILTER=0\n"))
	if cfg.QUICMode != 0 {
		t.Errorf("QUIC_FILTER=0 without QUIC_MODE: QUICMode=%d, want 0", cfg.QUICMode)
	}
	// QUIC_FILTER=1, no QUIC_MODE -> mode 1 (the default anyway)
	cfg = loadConfig(writeConfig(t, dir, "QUIC_FILTER=1\n"))
	if cfg.QUICMode != 1 {
		t.Errorf("QUIC_FILTER=1 without QUIC_MODE: QUICMode=%d, want 1", cfg.QUICMode)
	}
	// both set: QUIC_MODE wins over QUIC_FILTER=0
	cfg = loadConfig(writeConfig(t, dir, "QUIC_FILTER=0\nQUIC_MODE=1\n"))
	if cfg.QUICMode != 1 {
		t.Errorf("QUIC_MODE=1 with QUIC_FILTER=0: QUICMode=%d, want 1", cfg.QUICMode)
	}
	// neither set: default mode 1 (QUICFilter defaults true, so the
	// legacy mapping must not fire and drag it to 0)
	cfg = loadConfig(writeConfig(t, dir, "# empty\n"))
	if cfg.QUICMode != 1 {
		t.Errorf("no QUIC keys: QUICMode=%d, want 1", cfg.QUICMode)
	}
}

// 1.4.0：QUIC_MODE=2（解析 Initial）已有队列、handler 与规则，
// 守护必须原样保留 2，不能再钳回 1——否则面板存了 2 却被守护改成
// 1，用户看到「保存成功但行为没变」。
func TestQUICMode2Preserved(t *testing.T) {
	dir := t.TempDir()
	cfg := loadConfig(writeConfig(t, dir, "QUIC_MODE=2\n"))
	if cfg.QUICMode != 2 {
		t.Errorf("QUIC_MODE=2 must be preserved, got %d", cfg.QUICMode)
	}
	// out-of-range values are ignored, not clamped into something else
	cfg = loadConfig(writeConfig(t, dir, "QUIC_MODE=9\n"))
	if cfg.QUICMode != 1 {
		t.Errorf("QUIC_MODE=9 must be ignored (default 1), got %d", cfg.QUICMode)
	}
	cfg = loadConfig(writeConfig(t, dir, "QUIC_MODE=abc\n"))
	if cfg.QUICMode != 1 {
		t.Errorf("QUIC_MODE=abc must be ignored (default 1), got %d", cfg.QUICMode)
	}
}

func TestNewSwitchesParsed(t *testing.T) {
	dir := t.TempDir()
	cfg := loadConfig(writeConfig(t, dir,
		"DOT_FILTER=1\nDOH_FILTER=1\nDOH_WATCH=0\nSNI_REASM=0\nQUIC_MODE=0\nQUIC_EXEMPT_PACKAGES=com.example.game, com.other.app\n"))
	if !cfg.DOTFilter {
		t.Error("DOT_FILTER=1 not parsed")
	}
	if !cfg.DOHFilter {
		t.Error("DOH_FILTER=1 not parsed")
	}
	if cfg.DOHWatch {
		t.Error("DOH_WATCH=0 not parsed")
	}
	if cfg.SNIReasm {
		t.Error("SNI_REASM=0 not parsed")
	}
	if cfg.QUICMode != 0 {
		t.Errorf("QUIC_MODE=0 not parsed, got %d", cfg.QUICMode)
	}
	if len(cfg.QUICExemptPkgs) != 2 || cfg.QUICExemptPkgs[0] != "com.example.game" || cfg.QUICExemptPkgs[1] != "com.other.app" {
		t.Errorf("QUIC_EXEMPT_PACKAGES parsed as %v", cfg.QUICExemptPkgs)
	}
	// fix54r3 (P1-9): bad boolean values keep the DEFAULT, they no
	// longer silently mean "off". DOT_FILTER/DOH_FILTER default off,
	// so they stay off; DOH_WATCH/SNI_REASM default on, so a typo
	// must leave them on (the old v == "1" turned them off).
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	cfg = loadConfig(writeConfig(t, dir, "DOT_FILTER=yes\nDOH_FILTER=2\nDOH_WATCH=yes\nSNI_REASM=\n"))
	if cfg.DOTFilter || cfg.DOHFilter {
		t.Error("illegal boolean values must keep the default (off here)")
	}
	if !cfg.DOHWatch || !cfg.SNIReasm {
		t.Error("illegal/empty boolean values must keep the default (on here), not silently turn off")
	}
}

// 1.3.6 §3.2：root 豁免是硬安全边界，PROXY_UIDS 为空或含负数时也不能丢。
func TestExemptUIDSetRootAlwaysExempt(t *testing.T) {
	if !exemptUIDSet(Config{})[0] {
		t.Fatal("uid 0 must be exempt with empty config")
	}
	if !exemptUIDSet(Config{ProxyUIDs: []int{-1, -100}})[0] {
		t.Fatal("uid 0 must be exempt when PROXY_UIDS is malformed")
	}
	set := exemptUIDSet(Config{ProxyUIDs: []int{-5, 1000}})
	if set[-5] {
		t.Fatal("negative uid must not be exempted")
	}
	if !set[1000] {
		t.Fatal("valid proxy uid must be exempted")
	}
}
