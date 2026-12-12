package main

import (
	"strings"
	"testing"
	"time"
)

// fix55-taskB: 任务序轮转——不同小时起点不同、全集不丢不重，
// 预算耗尽不再恒饿死字母尾部。
func TestTaskBRotateKeys(t *testing.T) {
	keys := []string{"a.com", "b.com", "c.com", "d.com", "e.com", "f.com", "g.com"}
	seenStarts := map[string]bool{}
	for h := int64(0); h < 24; h++ {
		out := rotateKeys(keys, time.Unix(h*3600, 0))
		if len(out) != len(keys) {
			t.Fatalf("len=%d", len(out))
		}
		set := map[string]bool{}
		for _, k := range out {
			if set[k] {
				t.Fatalf("dup %s in %v", k, out)
			}
			set[k] = true
		}
		seenStarts[out[0]] = true
		// 轮转保持环序（相邻关系不变，只是起点挪）。
		joined := strings.Join(append(append([]string{}, out...), out...), ",")
		if !strings.Contains(joined, strings.Join(keys, ",")) {
			t.Errorf("hour %d: %v 不是原表的轮转", h, out)
		}
	}
	if len(seenStarts) < 4 {
		t.Errorf("24 小时只有 %d 个不同起点，轮转没散开", len(seenStarts))
	}
	if got := rotateKeys([]string{"only.com"}, time.Unix(999999, 0)); len(got) != 1 {
		t.Errorf("single = %v", got)
	}
	if got := rotateKeys(nil, time.Unix(0, 0)); got != nil {
		t.Errorf("nil = %v", got)
	}
}

// fix55-taskB: allow_wildcard.txt 纳入放行基数——被云端放行通配
// 覆盖的拦截域退出 Block，普通行进 Allow；缺失不计 files_missing。
func TestTaskBAllowWildcardFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_LIST_DIR", dir)
	writeFile(t, dir, "blocklist.txt",
		"ads.example.com\npic.cdn.example.net\nkeep-ads.example.org\n")
	writeFile(t, dir, "allow_wildcard.txt",
		"# 云端放行通配\n*.cdn.example.net\nexplicit-good.example.com\n")
	ds := loadDomains(dir)
	if ds.Block["pic.cdn.example.net"] {
		t.Error("被 allow_wildcard 通配覆盖的域不应留在 Block")
	}
	if !ds.Block["ads.example.com"] || !ds.Block["keep-ads.example.org"] {
		t.Errorf("block = %v", ds.Block)
	}
	if !ds.Allow["explicit-good.example.com"] {
		t.Errorf("allow_wildcard 普通行应进 Allow: %v", ds.Allow)
	}
	found := false
	for _, pat := range ds.AllowWild {
		if pat == "*.cdn.example.net" {
			found = true
		}
	}
	if !found {
		t.Errorf("AllowWild = %v", ds.AllowWild)
	}
	for _, m := range ds.FilesMissing {
		if m == "allow_wildcard.txt" {
			t.Error("allow_wildcard 缺失口径：存在时更不该进 files_missing")
		}
	}
	// 缺失时同样不计（可选文件，state 口径不变）。
	dir2 := t.TempDir()
	t.Setenv("NORA_LIST_DIR", dir2)
	ds2 := loadDomains(dir2)
	for _, m := range ds2.FilesMissing {
		if m == "allow_wildcard.txt" {
			t.Error("allow_wildcard 缺失不应进 files_missing")
		}
	}
}

// fix55-taskB: 默认值提速（TTL_MIN/ALLOW_MAX/INTERVAL_H）。
func TestTaskBDefaults(t *testing.T) {
	cfg := defaultConfig()
	if cfg.TTLMin != 900 || cfg.AllowMax != 6000 || cfg.IntervalH != 2 {
		t.Errorf("defaults = TTLMin %d AllowMax %d IntervalH %d, want 900/6000/2",
			cfg.TTLMin, cfg.AllowMax, cfg.IntervalH)
	}
	// 用户显式配置仍优先（不覆盖已有值）。
	dir := t.TempDir()
	writeFile(t, dir, "config", "IPBLOCK_TTL_MIN=3600\nIPBLOCK_ALLOW_MAX=3000\nIPBLOCK_INTERVAL_H=6\n")
	cfg = loadConfig(dir)
	if cfg.TTLMin != 3600 || cfg.AllowMax != 3000 || cfg.IntervalH != 6 {
		t.Errorf("explicit config overridden: %+v", cfg)
	}
}
