package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fix54r54: 最近拦截来源软件 uid 持久化（第4列），uid=0 不覆盖已知，旧格式兼容。
func TestR54LastUIDPersist(t *testing.T) {
	dir := t.TempDir()
	b := newBlockLog(dir)
	b.record("ads.example.com", 10381)
	b.record("ads.example.com", 0) // 未知不覆盖
	b.record("track.example.net", 10234)
	b.flush(100, 10)
	data, err := os.ReadFile(filepath.Join(dir, statsFileName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "ads.example.com 2 ") || !strings.Contains(string(data), " 10381\n") {
		t.Fatalf("uid not persisted:\n%s", data)
	}
	b2 := newBlockLog(dir)
	if b2.lastUID["ads.example.com"] != 10381 || b2.lastUID["track.example.net"] != 10234 {
		t.Fatalf("uid not restored: %v", b2.lastUID)
	}
	// 旧 3 列格式仍可读，uid 缺省 0
	dir2 := t.TempDir()
	legacy := "date=" + today() + "\ntotal=3\njudged=3\nunique=1\nrules=1\nwhitelist=0\nold.example.com 3 1797100000\n"
	if err := os.WriteFile(filepath.Join(dir2, statsFileName), []byte(legacy), 0644); err != nil {
		t.Fatal(err)
	}
	b3 := newBlockLog(dir2)
	if b3.counts["old.example.com"] != 3 || b3.lastUID["old.example.com"] != 0 {
		t.Fatalf("legacy load broken: counts=%v uid=%v", b3.counts, b3.lastUID)
	}
}
