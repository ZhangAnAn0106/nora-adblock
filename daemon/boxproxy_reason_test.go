package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 1.4.0: 探测必须给出原因，否则 daemon.log 里的 "boxproxy=absent"
// 无法区分「核心停了」「PID 文件是旧的」「根本没装」。
func TestDetectBoxProxyDetailReasons(t *testing.T) {
	root := t.TempDir()
	oldProc, oldPID := procRoot, boxPIDFile
	procRoot = filepath.Join(root, "proc")
	boxPIDFile = filepath.Join(root, "box", "run", "box.pid")
	defer func() { procRoot, boxPIDFile = oldProc, oldPID }()

	if err := os.MkdirAll(procRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	// 没有 box 目录、没有核心进程 —— 未安装
	if ok, why := detectBoxProxyDetail(); ok || why != "no-core" {
		t.Fatalf("no-core: got (%v, %q)", ok, why)
	}

	// 装了 Box for Root 但没有 PID 文件 —— 核心没跑
	if err := os.MkdirAll(filepath.Dir(boxPIDFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, why := detectBoxProxyDetail(); ok || why != "core-stopped" {
		t.Fatalf("core-stopped: got (%v, %q)", ok, why)
	}

	// PID 文件指向一个不存在的进程 —— 旧 PID
	if err := os.WriteFile(boxPIDFile, []byte("999999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, why := detectBoxProxyDetail(); ok || why != "box.pid-stale" {
		t.Fatalf("box.pid-stale: got (%v, %q)", ok, why)
	}

	// PID 文件指向活着的核心 —— 豁免必须开
	pidDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte(boxBinPrefix+"mihomo\x00-d\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(boxPIDFile, []byte("4242\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, why := detectBoxProxyDetail(); !ok || why != "box.pid" {
		t.Fatalf("box.pid: got (%v, %q)", ok, why)
	}
}
