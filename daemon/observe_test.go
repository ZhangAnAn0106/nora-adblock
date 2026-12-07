package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 1.4.0：趋势文件必须带 epoch 列。面板只按绝对小时分桶，
// 守护进程的时区（Android 上常是 UTC）不能影响分桶结果。
func TestObserveWritesEpochColumn(t *testing.T) {
	dir := t.TempDir()
	b := newBlockLog(dir)
	b.setObserve(true, 7, true)
	b.record("a.com", 10381)
	b.record("a.com", 10381)
	b.flushObserve()

	raw, err := os.ReadFile(filepath.Join(dir, "block_observe.tsv"))
	if err != nil {
		t.Fatalf("observe file not written: %v", err)
	}
	line := strings.TrimSpace(string(raw))
	fields := strings.Split(line, "\t")
	if len(fields) != 5 {
		t.Fatalf("want 5 fields (epoch hour domain uid count), got %d: %q", len(fields), line)
	}
	want := strconv.FormatInt(time.Now().Unix()/3600, 10)
	if fields[0] != want {
		t.Errorf("epoch=%q, want %q", fields[0], want)
	}
	if fields[2] != "a.com" || fields[4] != "2" {
		t.Errorf("unexpected row: %q", line)
	}
}

// 旧格式（hour domain uid count）必须能被读回并补上 epoch，否则
// 升级后历史趋势会整段消失。
func TestObserveMergesLegacyRows(t *testing.T) {
	dir := t.TempDir()
	hour := time.Now().Format("2006-01-02 15")
	if err := os.WriteFile(filepath.Join(dir, "block_observe.tsv"),
		[]byte(hour+"\tlegacy.com\t10381\t5\n"), 0644); err != nil {
		t.Fatal(err)
	}
	b := newBlockLog(dir)
	b.setObserve(true, 7, true)
	b.record("new.com", 7)
	b.flushObserve()

	raw, _ := os.ReadFile(filepath.Join(dir, "block_observe.tsv"))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 rows (legacy kept + new), got %d: %q", len(lines), string(raw))
	}
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) != 5 {
			t.Fatalf("row not normalised to 5 fields: %q", l)
		}
		if f[0] == "" || f[0] == "0" {
			t.Errorf("legacy row has no epoch: %q", l)
		}
	}
}
