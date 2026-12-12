package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestConfigDefaultsMissingFile(t *testing.T) {
	cfg := loadConfig(t.TempDir())
	if len(cfg.Upstreams) != 2 || cfg.Upstreams[0] != "223.5.5.5" || cfg.Upstreams[1] != "119.29.29.29" {
		t.Errorf("upstreams = %v", cfg.Upstreams)
	}
	if cfg.TTLMin != 900 || cfg.TTLMax != 86400 || cfg.BudgetS != 240 ||
		cfg.AllowMax != 6000 || cfg.IntervalH != 2 {
		t.Errorf("defaults = %+v", cfg)
	}
}

func TestConfigParseAndClamp(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config", `
# 注释行
 IPBLOCK_UPSTREAM = 127.0.0.1:5353   # 行内注释
IPBLOCK_UPSTREAM2=
IPBLOCK_TTL_MIN=10
IPBLOCK_TTL_MAX=20
IPBLOCK_BUDGET_S=45
IPBLOCK_CONCURRENCY=8
IPBLOCK_ALLOW_MAX=100
IPBLOCK_INTERVAL_H=12
`)
	cfg := loadConfig(dir)
	if len(cfg.Upstreams) != 1 || cfg.Upstreams[0] != "127.0.0.1:5353" {
		t.Errorf("upstreams = %v, want [127.0.0.1:5353]（UPSTREAM2 空=不用）", cfg.Upstreams)
	}
	if cfg.TTLMin != 300 {
		t.Errorf("TTLMin 配10 = %d, want clamp 300 (fix54r33)", cfg.TTLMin)
	}
	if cfg.TTLMax != 86400 {
		t.Errorf("TTLMax 配20 = %d, want clamp 86400", cfg.TTLMax)
	}
	if cfg.BudgetS != 45 || cfg.Concurrency != 8 || cfg.AllowMax != 100 || cfg.IntervalH != 12 {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestConfigTTLAboveFloorKept(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config", "IPBLOCK_TTL_MIN=7200\nIPBLOCK_TTL_MAX=90000\n")
	cfg := loadConfig(dir)
	if cfg.TTLMin != 7200 || cfg.TTLMax != 90000 {
		t.Errorf("TTL = %d/%d, want 7200/90000", cfg.TTLMin, cfg.TTLMax)
	}
	if got := cfg.clampTTL(60); got != 7200 {
		t.Errorf("clampTTL(60) = %d, want 7200", got)
	}
	if got := cfg.clampTTL(999999); got != 90000 {
		t.Errorf("clampTTL(999999) = %d, want 90000", got)
	}
	if got := cfg.clampTTL(10000); got != 10000 {
		t.Errorf("clampTTL(10000) = %d, want 10000", got)
	}
}

func TestConfigInvalidValuesFallback(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config",
		"IPBLOCK_BUDGET_S=abc\nIPBLOCK_CONCURRENCY=0\nIPBLOCK_ALLOW_MAX=-5\nIPBLOCK_UPSTREAM=\n")
	cfg := loadConfig(dir)
	if cfg.BudgetS != 240 || cfg.Concurrency != 96 || cfg.AllowMax != 6000 {
		t.Errorf("invalid fallback cfg = %+v", cfg)
	}
	if cfg.Upstreams[0] != "223.5.5.5" {
		t.Errorf("UPSTREAM 空应回落默认, got %v", cfg.Upstreams)
	}
}

func TestConfigIgnoresEnv(t *testing.T) {
	t.Setenv("IPBLOCK_UPSTREAM", "8.8.8.8")
	t.Setenv("IPBLOCK_BUDGET_S", "999")
	cfg := loadConfig(t.TempDir())
	if cfg.Upstreams[0] != "223.5.5.5" || cfg.BudgetS != 240 {
		t.Errorf("env 不应影响 config: %+v", cfg)
	}
}
