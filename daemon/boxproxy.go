package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// boxProxyStateFile records the BoxProxy detection result in the data dir.
// It is runtime state, NOT user config: customize.sh writes it at install
// time and the daemon refreshes it on every startup (and whenever the
// result flips while running).
const boxProxyStateFile = "boxproxy.state"

// boxPIDFile is written by Box for Root itself: its service writes the
// proxy core's PID here on start and removes it on stop. That is the
// signal the exemptions follow — a merely installed Box (app present,
// core stopped) leaves no PID file, so it must never trigger exemptions.
// (vars so tests can point them at a fixture tree)
var boxPIDFile = "/data/adb/box/run/box.pid"

// boxBinPrefix is where Box for Root keeps its proxy core binaries
// (mihomo, sing-box, xray, ...). The PID file is trusted only when it
// points at a live process running one of them: a stale PID file (core
// crashed, PID since reused by another process) must not turn the
// exemptions on.
var boxBinPrefix = "/data/adb/box/bin/"

// procRoot is /proc on device; a var so tests can use a fixture tree.
var procRoot = "/proc"

// boxAppCoreMarker identifies the software-version BoxProxy app's proxy
// core in a process cmdline. The app version has no module dir and no PID
// file at all (/data/adb/box does not exist on such a phone); its core runs
// as a separate root process, e.g.
//
//	mihomo -d /data/user/0/com.boxproxy.box/files/box/mihomo
//	       -f /data/user/0/com.boxproxy.box/files/box/state/config/startup-config.yaml
//
// (verified on Nora's phone 2026-12-05 00:05). The marker is the app's own
// files/box dir, so another app's mihomo core cannot match it — and the
// bare app process (com.boxproxy.box, open UI, proxy off) does not contain
// it either, so "app open" alone never counts as running.
var boxAppCoreMarker = "com.boxproxy.box/files/box/"

// detectBoxProxy reports whether BoxProxy's proxy core is actually
// running right now, on either flavour of BoxProxy:
//   - module version (Box for Root): its service writes box.pid;
//   - software version (the app): only the live core process proves it.
//
// It deliberately does NOT look at packages.list, the app data dir, or pm:
// an installed-but-stopped Box is not proxying anything, and exempting on
// that basis would leave the BoxProxy app's own traffic (and any stray
// marked packets) unfiltered for no reason.
func detectBoxProxy() bool {
	present, _ := detectBoxProxyDetail()
	return present
}

// detectBoxProxyDetail is detectBoxProxy plus a machine-readable reason,
// so daemon.log can say WHY the exemptions are off instead of a bare
// "absent" (1.4.0: a real-device log showed the exemptions silently
// dropping from [0 10381] to [0] with no way to tell whether the core
// had stopped, the PID file was stale, or /proc could not be read).
//
// Reasons:
//   - "box.pid"        module flavour, PID file points at a live core
//   - "app-core"       software flavour, a live core process was found
//   - "box.pid-stale"  PID file exists but the process is gone/reused
//   - "core-stopped"   Box for Root is installed, core not running
//   - "no-core"        neither flavour present
func detectBoxProxyDetail() (bool, string) {
	if pidFileRunning() {
		return true, "box.pid"
	}
	if boxAppCoreRunning() {
		return true, "app-core"
	}
	if _, err := os.Stat(boxPIDFile); err == nil {
		return false, "box.pid-stale"
	}
	if _, err := os.Stat(filepath.Dir(filepath.Dir(boxPIDFile))); err == nil {
		return false, "core-stopped"
	}
	return false, "no-core"
}

// pidFileRunning is the module-version signal: Box for Root's service
// writes the core PID to box.pid on start and removes it on stop, and the
// PID must point at a live process running a /data/adb/box/bin/ core.
func pidFileRunning() bool {
	b, err := os.ReadFile(boxPIDFile)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return false
	}
	procDir := filepath.Join(procRoot, strconv.Itoa(pid))
	// The process must be alive; a dead PID means the core stopped
	// (stale PID file).
	cmdline, err := os.ReadFile(filepath.Join(procDir, "cmdline"))
	if err != nil {
		// fix54r3 (P2): cmdline unreadable => absent, NOT present.
		// The old code trusted the PID file whenever the process dir
		// existed, so a stale PID file whose PID was reused by any
		// live process (whose cmdline we cannot read) turned the
		// exemptions on. Unverifiable must fail closed: exemptions
		// off only means proxy traffic gets filtered, exemptions
		// wrongly on means traffic bypasses the filter.
		return false
	}
	// cmdline is NUL-separated; the first field is the executable.
	argv0 := strings.Split(string(cmdline), "\x00")[0]
	return strings.HasPrefix(argv0, boxBinPrefix)
}

// boxCoreShellNames are argv0/exe basenames that can carry the marker
// in their arguments without being the core: the panel's grep, and any
// shell running a command line that mentions the marker (fix54r3).
var boxCoreShellNames = map[string]bool{
	"grep": true, "sh": true, "bash": true, "mksh": true,
	"toybox": true, "busybox": true,
}

// procExeBase returns the basename of /proc/<pid>/exe, or "" when the
// link cannot be read (fix54r3).
func procExeBase(procDir string) string {
	target, err := os.Readlink(filepath.Join(procDir, "exe"))
	if err != nil {
		return ""
	}
	// A core replaced on disk while running shows "mihomo (deleted)".
	target = strings.TrimSuffix(target, " (deleted)")
	return filepath.Base(target)
}

// boxAppCoreProcessOK validates a cmdline-marker candidate (fix54r3,
// P2). The marker alone is forgeable: any app can exec a helper whose
// arguments contain "com.boxproxy.box/files/box/" and flip the
// exemptions on. The real software-version core runs as root
// (verified on device, see boxAppCoreMarker), so require real AND
// effective uid 0 from /proc/<pid>/status; status unreadable or
// unparseable fails closed (absent), same as an unreadable cmdline.
// The exe link is a veto only: if it resolves to a shell/grep the
// candidate is a panel/script process, not a core. An unreadable exe
// does not veto by itself — uid 0 + marker is already the strong
// signal, and exe readlink can be denied where cmdline/status are
// not; vetoing on that would drop exemptions for a real core.
func boxAppCoreProcessOK(procDir string) bool {
	b, err := os.ReadFile(filepath.Join(procDir, "status"))
	if err != nil {
		return false
	}
	root := false
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		// Uid:\t<real>\t<effective>\t<saved>\t<fs>
		fields := strings.Fields(line)
		root = len(fields) >= 3 && fields[1] == "0" && fields[2] == "0"
		break
	}
	if !root {
		return false
	}
	if boxCoreShellNames[procExeBase(procDir)] {
		return false
	}
	return true
}

// boxAppCoreRunning is the software-version signal: scan /proc for a live
// process whose cmdline carries the app's files/box dir (its core's -d/-f
// arguments). The match is a substring over the raw NUL-separated bytes,
// so it works whether argv0 is the bare binary name ("mihomo") or a full
// path — both forms carry the marker in their arguments. fix54r3: the
// candidate must also pass boxAppCoreProcessOK (root-owned, not a
// shell/grep), so a forged cmdline from an app uid cannot count.
func boxAppCoreRunning() bool {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false
	}
	for _, e := range entries {
		name := e.Name()
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		procDir := filepath.Join(procRoot, name)
		b, err := os.ReadFile(filepath.Join(procDir, "cmdline"))
		if err != nil {
			// fix54r3 (P2): unreadable cmdline => not a candidate
			// (absent), never present on faith.
			continue
		}
		// Skip grep/shells: when the panel loads, adblock.sh runs
		// `grep <marker> /proc/*/cmdline`, and that grep process carries
		// the marker in its own cmdline. Catching it mid-run would
		// falsely report BoxProxy as running for one scan (the next
		// 15-second scan self-corrects, but it still flips the
		// exemptions and rebuilds the rules once for nothing).
		// fix54r3: same for `sh -c '...<marker>...'`.
		argv0 := strings.Split(string(b), "\x00")[0]
		if boxCoreShellNames[filepath.Base(argv0)] {
			continue
		}
		if strings.Contains(string(b), boxAppCoreMarker) && boxAppCoreProcessOK(procDir) {
			return true
		}
	}
	return false
}

func boxProxyWord(present bool) string {
	if present {
		return "present"
	}
	return "absent"
}

func exemptionsWord(present bool) string {
	if present {
		return "on"
	}
	return "off"
}

// writeBoxProxyState persists the latest detection result:
// boxproxy=present|absent, exemptions=on|off, checked=<timestamp>.
// "present" means the Box core is running, not merely installed.
func writeBoxProxyState(dir string, present bool) {
	content := "boxproxy=" + boxProxyWord(present) + "\n" +
		"exemptions=" + exemptionsWord(present) + "\n" +
		"checked=" + time.Now().Format("2006-01-02 15:04:05") + "\n"
	_ = os.WriteFile(filepath.Join(dir, boxProxyStateFile), []byte(content), 0644)
}

// readBoxProxyState returns the previously recorded result; ok=false when
// no state file exists yet (e.g. daemon runs before any install wrote one).
func readBoxProxyState(dir string) (present bool, ok bool) {
	b, err := os.ReadFile(filepath.Join(dir, boxProxyStateFile))
	if err != nil {
		return false, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "boxproxy=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "boxproxy=")) == "present", true
		}
	}
	return false, false
}
