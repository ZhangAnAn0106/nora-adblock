package main

// Timezone resolution for every human-readable timestamp the daemon
// writes (daemon.log via logf, blocked.log, block_observe hour
// column, boxproxy.state checked=, connlog, doh_watch.log — all of
// them format through time.Local).
//
// Android has no /etc/localtime and no /usr/share/zoneinfo that Go
// can read, so time.Local silently falls back to UTC there and log
// timestamps land 8 hours behind the phone clock (Asia/Shanghai).
// Worse, initTimezone used to be called halfway through run(),
// after the config/lock/version/pidfile log lines: one daemon.log
// segment then mixed UTC lines (08:48) with local lines (16:48).
// It is now called first thing in main() and again at the top of
// run(), before any logf, so the whole process shares one zone.
//
// Resolution order (first hit wins):
//  1. persist.sys.timezone — the phone's own setting, authoritative.
//     Read from /data/property/persist.sys.timezone when present,
//     else `getprop` (PATH, then /system/bin/getprop, because a
//     daemon launched with a minimal PATH may not find it). The
//     name is resolved with the embedded tzdata; if that fails
//     (unknown/future zone name), the system `date +%z` offset is
//     the fallback, then the known-zone offset table below. This
//     step deliberately beats TZ: a script exporting TZ=UTC must
//     not drag the log back to UTC on a +08:00 phone.
//  2. TZ environment: IANA name (Asia/Shanghai), or a POSIX offset
//     string as exported by the scripts (CST-8, IST-5:30, EST5).
//  3. /etc/localtime symlink target (.../zoneinfo/<name>).
//  4. System `date +%z` offset probe, run with TZ stripped from
//     the environment so a bogus exported TZ cannot poison it
//     (Android's date reads persist.sys.timezone itself).
//  5. Nothing resolved: leave time.Local as Go set it.
//
// ipblock/timezone.go mirrors this logic for last_run (separate
// module, no shared package); keep the two in sync.

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	// Embed tzdata so LoadLocation("Asia/Shanghai") works on
	// Android, which ships no zoneinfo Go can read.
	_ "time/tzdata"
)

// knownZoneOffsetMinutes is the last-resort fixed-offset table for
// when LoadLocation fails (no tzdata) and the date probe is
// unavailable. Standard-time offsets; DST-observing zones are only
// approximate here — the date probe (current offset, DST included)
// is tried before this table for the persist.sys.timezone path.
var knownZoneOffsetMinutes = map[string]int{
	"Asia/Shanghai": 8 * 60, "Asia/Chongqing": 8 * 60,
	"Asia/Taipei": 8 * 60, "Asia/Hong_Kong": 8 * 60,
	"Asia/Singapore": 8 * 60, "Asia/Manila": 8 * 60,
	"Asia/Kuala_Lumpur": 8 * 60, "Australia/Perth": 8 * 60,
	"Asia/Tokyo": 9 * 60, "Asia/Seoul": 9 * 60,
	"Asia/Bangkok": 7 * 60, "Asia/Jakarta": 7 * 60,
	"Asia/Ho_Chi_Minh": 7 * 60, "Asia/Dhaka": 6 * 60,
	"Asia/Kolkata": 5*60 + 30, "Asia/Colombo": 5*60 + 30,
	"Asia/Karachi": 5 * 60, "Asia/Dubai": 4 * 60,
	"Europe/Moscow": 3 * 60, "Europe/Istanbul": 3 * 60,
	"Europe/Berlin": 60, "Europe/Paris": 60, "Europe/Madrid": 60,
	"Europe/Rome": 60, "Europe/Amsterdam": 60, "Europe/Warsaw": 60,
	"Europe/London": 0, "Europe/Dublin": 0, "Europe/Lisbon": 0,
	"UTC": 0, "Etc/UTC": 0, "GMT": 0, "Etc/GMT": 0,
	"America/New_York": -5 * 60, "America/Toronto": -5 * 60,
	"America/Chicago": -6 * 60, "America/Mexico_City": -6 * 60,
	"America/Denver": -7 * 60, "America/Los_Angeles": -8 * 60,
	"America/Anchorage": -9 * 60, "Pacific/Honolulu": -10 * 60,
	"America/Sao_Paulo": -3 * 60, "Australia/Sydney": 10 * 60,
	"Pacific/Auckland": 12 * 60,
}

// tzInputs carries every resolution source so tests can drive the
// resolver without touching the real property store or clock.
// dateProbe returns the system offset east of UTC in seconds.
type tzInputs struct {
	property      string // persist.sys.timezone value, "" if unknown
	tzEnv         string // TZ environment value
	localtimeLink string // /etc/localtime symlink target, "" if none
	dateProbe     func() (int, bool)
}

// resolveTimezone implements the order documented at the top of
// this file. It returns nil when nothing resolves (caller keeps
// the existing time.Local).
func resolveTimezone(in tzInputs) *time.Location {
	// 1. The phone's own setting beats everything, including an
	// exported TZ=UTC.
	if name := strings.TrimSpace(in.property); name != "" {
		if loc, err := time.LoadLocation(name); err == nil {
			return loc
		}
		// Unknown zone name (or no tzdata): the system date
		// offset reflects the phone's current offset, DST
		// included, so it beats the fixed-offset table.
		if in.dateProbe != nil {
			if off, ok := in.dateProbe(); ok {
				return time.FixedZone(name, off)
			}
		}
		if mins, ok := knownZoneOffsetMinutes[name]; ok {
			return time.FixedZone(name, mins*60)
		}
		// Fall through: a usable TZ/localtime beats nothing.
	}
	// 2. TZ environment: IANA name or POSIX offset string.
	if loc := locationFromTZEnv(in.tzEnv); loc != nil {
		return loc
	}
	// 3. /etc/localtime symlink.
	if name := zoneNameFromLocaltimeLink(in.localtimeLink); name != "" {
		if loc, err := time.LoadLocation(name); err == nil {
			return loc
		}
		if mins, ok := knownZoneOffsetMinutes[name]; ok {
			return time.FixedZone(name, mins*60)
		}
	}
	// 4. System date offset probe.
	if in.dateProbe != nil {
		if off, ok := in.dateProbe(); ok {
			return time.FixedZone("", off)
		}
	}
	return nil
}

// locationFromTZEnv parses a TZ value: ":Asia/Shanghai",
// "Asia/Shanghai", "UTC", or POSIX "CST-8" / "IST-5:30" / "EST5".
// Note the POSIX sign convention is inverted: CST-8 means UTC+8.
func locationFromTZEnv(tz string) *time.Location {
	tz = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tz), ":"))
	if tz == "" {
		return nil
	}
	if strings.Contains(tz, "/") {
		if loc, err := time.LoadLocation(tz); err == nil {
			return loc
		}
		if mins, ok := knownZoneOffsetMinutes[tz]; ok {
			return time.FixedZone(tz, mins*60)
		}
		return nil
	}
	if mins, ok := knownZoneOffsetMinutes[tz]; ok { // UTC, GMT
		return time.FixedZone(tz, mins*60)
	}
	if name, off, ok := parsePOSIXTZ(tz); ok {
		return time.FixedZone(name, off)
	}
	return nil
}

// parsePOSIXTZ parses the std-offset head of a POSIX TZ string
// ("CST-8", "IST-5:30", "EST5EDT,...", "<-08>8") and returns the
// zone abbreviation plus the offset east of UTC in seconds. The
// POSIX offset is what you add to local time to get UTC, hence the
// sign flip. Any DST tail is ignored: without tzdata the standard
// offset is the best available, and the persist/date paths above
// handle DST zones properly anyway.
func parsePOSIXTZ(s string) (string, int, bool) {
	rest := s
	var name string
	if strings.HasPrefix(rest, "<") {
		end := strings.Index(rest, ">")
		if end < 0 {
			return "", 0, false
		}
		name, rest = rest[1:end], rest[end+1:]
	} else {
		i := 0
		for i < len(rest) && (rest[i] >= 'A' && rest[i] <= 'Z' || rest[i] >= 'a' && rest[i] <= 'z') {
			i++
		}
		if i < 3 { // POSIX std names are at least 3 letters
			return "", 0, false
		}
		name, rest = rest[:i], rest[i:]
	}
	sign := 1
	if strings.HasPrefix(rest, "-") {
		sign, rest = -1, rest[1:]
	} else if strings.HasPrefix(rest, "+") {
		rest = rest[1:]
	}
	// Offset token: hh[:mm[:ss]] — stop at the DST name/comma.
	j := 0
	for j < len(rest) && (rest[j] >= '0' && rest[j] <= '9' || rest[j] == ':') {
		j++
	}
	parts := strings.Split(rest[:j], ":")
	if len(parts) > 3 || parts[0] == "" {
		return "", 0, false
	}
	vals := [3]int{}
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || (i > 0 && v >= 60) {
			return "", 0, false
		}
		vals[i] = v
	}
	total := vals[0]*3600 + vals[1]*60 + vals[2]
	if total > 14*3600 { // real zones span -12h..+14h
		return "", 0, false
	}
	return name, -sign * total, true
}

// parseDateOffset parses `date +%z` output ("+0800", "-0530", also
// tolerates "+08:00") into seconds east of UTC.
func parseDateOffset(z string) (int, bool) {
	z = strings.TrimSpace(z)
	if len(z) < 3 || (z[0] != '+' && z[0] != '-') {
		return 0, false
	}
	digits := strings.Replace(z[1:], ":", "", 1)
	if len(digits) != 4 {
		return 0, false
	}
	h, err1 := strconv.Atoi(digits[:2])
	m, err2 := strconv.Atoi(digits[2:])
	if err1 != nil || err2 != nil || h > 14 || m >= 60 || (h == 14 && m != 0) {
		return 0, false
	}
	off := h*3600 + m*60
	if z[0] == '-' {
		off = -off
	}
	return off, true
}

// zoneNameFromLocaltimeLink extracts the IANA name from an
// /etc/localtime symlink target ("../usr/share/zoneinfo/Asia/Tokyo"
// or an absolute path). Non-zoneinfo targets yield "".
func zoneNameFromLocaltimeLink(link string) string {
	link = strings.TrimSpace(link)
	if i := strings.LastIndex(link, "zoneinfo/"); i >= 0 {
		return link[i+len("zoneinfo/"):]
	}
	return ""
}

// validZoneName reports whether s looks like a zone name rather
// than garbage/binary from a property file that is not plain text
// on this ROM.
func validZoneName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z',
			r >= '0' && r <= '9', r == '/', r == '_', r == '-', r == '+', r == '.':
		default:
			return false
		}
	}
	return true
}

// persistTimezoneFn is a seam for tests.
var persistTimezoneFn = readPersistTimezone

// readPersistTimezone returns persist.sys.timezone, or "".
// /data/property/<name> is a plain file on some ROMs; getprop is
// the reliable path. Both are tried, file first (no exec).
func readPersistTimezone() string {
	if b, err := os.ReadFile("/data/property/persist.sys.timezone"); err == nil {
		if name := strings.TrimSpace(string(b)); validZoneName(name) {
			return name
		}
	}
	for _, bin := range []string{"getprop", "/system/bin/getprop"} {
		if out, err := execOutput(bin, "persist.sys.timezone"); err == nil {
			if name := strings.TrimSpace(string(out)); validZoneName(name) {
				return name
			}
		}
	}
	return ""
}

// probeSystemDateOffset runs `date +%z` with TZ stripped from the
// environment: an exported TZ=UTC (or a stale POSIX string) must
// not poison the probe — without TZ, Android's date reports the
// phone's persist.sys.timezone offset.
func probeSystemDateOffset() (int, bool) {
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "TZ=") {
			env = append(env, kv)
		}
	}
	for _, bin := range []string{"date", "/system/bin/date"} {
		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
		cmd := exec.CommandContext(ctx, bin, "+%z")
		cmd.Env = env
		out, err := cmd.Output()
		cancel()
		if err == nil {
			if off, ok := parseDateOffset(string(out)); ok {
				return off, true
			}
		}
	}
	return 0, false
}

// initTimezone adopts the phone's time zone as time.Local. Called
// before the first logf (top of main and of run); see the file
// header for why the call site matters as much as the resolution.
func initTimezone() {
	link, _ := os.Readlink("/etc/localtime")
	if loc := resolveTimezone(tzInputs{
		property:      persistTimezoneFn(),
		tzEnv:         os.Getenv("TZ"),
		localtimeLink: link,
		dateProbe:     probeSystemDateOffset,
	}); loc != nil {
		time.Local = loc
	}
}
