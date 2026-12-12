package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// withPIDFixtures points boxPIDFile and procRoot at a temp tree and
// restores them afterwards.
func withPIDFixtures(t *testing.T) (pidFile, procRootDir string) {
	t.Helper()
	dir := t.TempDir()
	pidFile = filepath.Join(dir, "box.pid")
	procRootDir = filepath.Join(dir, "proc")
	if err := os.MkdirAll(procRootDir, 0755); err != nil {
		t.Fatal(err)
	}
	oldPID, oldProc := boxPIDFile, procRoot
	boxPIDFile, procRoot = pidFile, procRootDir
	t.Cleanup(func() { boxPIDFile, procRoot = oldPID, oldProc })
	return pidFile, procRootDir
}

// plantProc creates a fake /proc/<pid>/cmdline entry for argv0.
func plantProc(t *testing.T, procRootDir string, pid int, argv0 string) {
	t.Helper()
	d := filepath.Join(procRootDir, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "cmdline"), []byte(argv0+"\x00"), 0644); err != nil {
		t.Fatal(err)
	}
}

func writePID(t *testing.T, pidFile string, pid int) {
	t.Helper()
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(pid)), 0644); err != nil {
		t.Fatal(err)
	}
}

// plantProcCmdline creates a fake /proc/<pid>/cmdline entry with the
// given raw (NUL-separated) content. fix54r3: it also plants a status
// file with uid 0, because the real app core runs as root and
// boxAppCoreProcessOK now requires it; tests for a non-root or
// status-less candidate overwrite/remove it via plantProcStatus.
func plantProcCmdline(t *testing.T, procRootDir string, pid int, cmdline string) {
	t.Helper()
	d := filepath.Join(procRootDir, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "cmdline"), []byte(cmdline), 0644); err != nil {
		t.Fatal(err)
	}
	plantProcStatus(t, procRootDir, pid, 0)
}

// plantProcStatus writes /proc/<pid>/status with the given uid as
// real/effective/saved/fs (fix54r3). uid < 0 removes the file, for
// the unreadable-status case.
func plantProcStatus(t *testing.T, procRootDir string, pid int, uid int) {
	t.Helper()
	d := filepath.Join(procRootDir, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "status")
	if uid < 0 {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return
	}
	u := strconv.Itoa(uid)
	body := "Name:\tmihomo\nUid:\t" + u + "\t" + u + "\t" + u + "\t" + u + "\nGid:\t0\t0\t0\t0\n"
	if err := os.WriteFile(p, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
}

// plantProcExe plants /proc/<pid>/exe as a symlink to target
// (fix54r3); the target need not exist for Readlink.
func plantProcExe(t *testing.T, procRootDir string, pid int, target string) {
	t.Helper()
	d := filepath.Join(procRootDir, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "exe")
	_ = os.Remove(p)
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}

func TestDetectBoxProxyAppCoreRunning(t *testing.T) {
	// Software-version BoxProxy: no PID file at all, but the core runs
	// as a root process whose -d/-f args carry the app's files/box dir
	// (Nora's phone, 2026-12-05 00:05).
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 12292,
		"mihomo\x00-d\x00/data/user/0/com.boxproxy.box/files/box/mihomo\x00"+
			"-f\x00/data/user/0/com.boxproxy.box/files/box/state/config/startup-config.yaml\x00")
	if !detectBoxProxy() {
		t.Error("software-version BoxProxy core (mihomo with files/box args) must be detected as running")
	}
}

func TestDetectBoxProxyGrepSelfMatch(t *testing.T) {
	// The panel's own status check runs
	//   grep -q 'com.boxproxy.box/files/box/' /proc/*/cmdline
	// and that grep process carries the marker in its own cmdline. The
	// daemon's 15-second scan must not mistake it for the Box core:
	// a lone grep must never count as running.
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 9999,
		"grep\x00-q\x00com.boxproxy.box/files/box/\x00/proc/1/cmdline\x00")
	if detectBoxProxy() {
		t.Error("panel grep carrying the marker in its own cmdline must not count as BoxProxy running")
	}
}

func TestDetectBoxProxyGrepPlusRealCore(t *testing.T) {
	// Skipping grep must not blind the detector: a real core running
	// alongside the panel grep still counts.
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 9999,
		"grep\x00-q\x00com.boxproxy.box/files/box/\x00/proc/1/cmdline\x00")
	plantProcCmdline(t, procRootDir, 12292,
		"mihomo\x00-d\x00/data/user/0/com.boxproxy.box/files/box/mihomo\x00"+
			"-f\x00/data/user/0/com.boxproxy.box/files/box/state/config/startup-config.yaml\x00")
	if !detectBoxProxy() {
		t.Error("real BoxProxy core must still be detected when a panel grep is also running")
	}
}

func TestDetectBoxProxyAppProcessOnly(t *testing.T) {
	// Only the app process itself (UI open, proxy off) must NOT count:
	// its cmdline carries no files/box marker.
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 15041, "com.boxproxy.box\x00")
	if detectBoxProxy() {
		t.Error("bare BoxProxy app process (proxy off) must not count as running")
	}
}

func TestDetectBoxProxyOtherMihomo(t *testing.T) {
	// Another app's mihomo core (different data dir) must NOT count.
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 7777,
		"mihomo\x00-d\x00/data/data/com.other.app/files/mihomo\x00")
	if detectBoxProxy() {
		t.Error("another app's mihomo core must not count as BoxProxy running")
	}
}

func TestDetectBoxProxyRunningCore(t *testing.T) {
	pidFile, procRootDir := withPIDFixtures(t)
	writePID(t, pidFile, 1234)
	plantProc(t, procRootDir, 1234, "/data/adb/box/bin/mihomo")
	if !detectBoxProxy() {
		t.Error("live box core (mihomo) must be detected as running")
	}
}

func TestDetectBoxProxyStalePID(t *testing.T) {
	pidFile, _ := withPIDFixtures(t)
	writePID(t, pidFile, 1234) // no /proc/1234 entry: the core is dead
	if detectBoxProxy() {
		t.Error("stale PID file (dead PID) must not count as running")
	}
}

func TestDetectBoxProxyPIDReused(t *testing.T) {
	pidFile, procRootDir := withPIDFixtures(t)
	writePID(t, pidFile, 1234)
	plantProc(t, procRootDir, 1234, "/system/bin/app_process")
	if detectBoxProxy() {
		t.Error("PID file pointing at a non-box process must not count as running")
	}
}

func TestDetectBoxProxyInstalledButStopped(t *testing.T) {
	// The point of the v1.2.12 change: a merely installed Box (app in
	// packages.list, data dir present) with no core PID file must NOT
	// trigger exemptions. The detector no longer reads packages.list
	// or the data dir at all, so the fixture only proves no PID file
	// exists — the absence itself is the assertion.
	pidFile, _ := withPIDFixtures(t)
	if _, err := os.Stat(pidFile); err == nil {
		t.Fatal("fixture must not create a PID file")
	}
	// Prove the old signals are present yet ignored: write a
	// packages.list containing the Box app and a data dir for it.
	dir := t.TempDir()
	listPath := filepath.Join(dir, "packages.list")
	if err := os.WriteFile(listPath, []byte("com.boxproxy.box 10234 0 /data/data/com.boxproxy.box\n"), 0644); err != nil {
		t.Fatal(err)
	}
	oldList := packagesListPath
	packagesListPath = listPath
	t.Cleanup(func() { packagesListPath = oldList })
	if detectBoxProxy() {
		t.Error("installed-but-stopped BoxProxy must not count as running")
	}
}

func TestDetectBoxProxyCmdlineUnreadable(t *testing.T) {
	// fix54r3 (P2): cmdline missing but the process dir exists used
	// to count as running ("trust the PID file"). That made a stale
	// PID file with a reused PID turn exemptions on. Unverifiable
	// now means absent.
	pidFile, procRootDir := withPIDFixtures(t)
	writePID(t, pidFile, 1234)
	if err := os.MkdirAll(filepath.Join(procRootDir, "1234"), 0755); err != nil {
		t.Fatal(err)
	}
	if detectBoxProxy() {
		t.Error("live PID with unreadable cmdline must NOT count as running (fix54r3)")
	}
}

func TestBoxProxyStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, ok := readBoxProxyState(dir); ok {
		t.Error("missing state file must report ok=false")
	}
	writeBoxProxyState(dir, true)
	if p, ok := readBoxProxyState(dir); !ok || !p {
		t.Errorf("state after write(present): got present=%v ok=%v", p, ok)
	}
	writeBoxProxyState(dir, false)
	if p, ok := readBoxProxyState(dir); !ok || p {
		t.Errorf("state after write(absent): got present=%v ok=%v", p, ok)
	}
}
