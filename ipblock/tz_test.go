package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TZ=UTC in the environment must not win over the phone's
// persist.sys.timezone: last_run is phone-local.
func TestResolveTimezonePropertyBeatsUTCEnv(t *testing.T) {
	t.Setenv("TZ", "UTC")
	loc := resolveTimezone(tzInputs{
		property: "Asia/Shanghai",
		tzEnv:    os.Getenv("TZ"),
		// On-device LoadLocation fails (no tzdata); the date
		// probe is what carries it. Simulate that path too:
		// whichever route wins, the offset must be +08:00.
		dateProbe: func() (int, bool) { return parseDateOffset("+0800") },
	})
	if loc == nil {
		t.Fatal("resolveTimezone returned nil")
	}
	if got := time.Unix(0, 0).In(loc).Format("2006-01-02 15:04:05"); got != "1970-01-01 08:00:00" {
		t.Fatalf("epoch formatted %q, want 1970-01-01 08:00:00 (local, not UTC)", got)
	}
}

// Unknown zone name: system date offset probe is the fallback.
func TestResolveTimezoneUnknownZoneUsesDateProbe(t *testing.T) {
	loc := resolveTimezone(tzInputs{
		property:  "Foo/Bar_Baz",
		tzEnv:     "UTC",
		dateProbe: func() (int, bool) { return parseDateOffset("-0500") },
	})
	if _, off := time.Unix(0, 0).In(loc).Zone(); off != -5*3600 {
		t.Fatalf("offset = %d, want -18000 (from date probe)", off)
	}
	// Probe unavailable + unknown zone + no other source: nil,
	// NOT the old hard-coded Asia/Shanghai guess.
	if loc := resolveTimezone(tzInputs{
		property:  "Foo/Bar_Baz",
		dateProbe: func() (int, bool) { return 0, false },
	}); loc != nil {
		t.Fatalf("unknown zone with no probe resolved to %v, want nil", loc)
	}
}

func TestResolveTimezoneTZEnvForms(t *testing.T) {
	for tz, wantOff := range map[string]int{
		"CST-8":    8 * 3600, // script-exported POSIX form
		"IST-5:30": 19800,
		"EST5":     -5 * 3600,
		"UTC":      0,
	} {
		loc := resolveTimezone(tzInputs{tzEnv: tz})
		if loc == nil {
			t.Fatalf("TZ=%q resolved nil", tz)
		}
		if _, off := time.Unix(0, 0).In(loc).Zone(); off != wantOff {
			t.Fatalf("TZ=%q offset = %d, want %d", tz, off, wantOff)
		}
	}
}

func TestParseDateOffset(t *testing.T) {
	if off, ok := parseDateOffset("+0800"); !ok || off != 28800 {
		t.Fatalf("parseDateOffset(+0800) = %d,%v", off, ok)
	}
	for _, in := range []string{"", "0800", "+0860", "+1500", "UTC"} {
		if _, ok := parseDateOffset(in); ok {
			t.Fatalf("parseDateOffset(%q) accepted, want reject", in)
		}
	}
}

// End to end: -restore under TZ=UTC with the phone zone in the
// property writes last_run in phone-local time.
func TestLastRunIsPhoneLocalUnderUTCEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TZ", "UTC")
	oldFn := persistTimezoneFn
	defer func() { persistTimezoneFn = oldFn }()
	persistTimezoneFn = func() string { return "Asia/Shanghai" }

	before := time.Now()
	code, out, _ := runCLI("-data", dir, "-restore")
	after := time.Now()
	if code != 0 {
		t.Fatalf("-restore code=%d out=%q", code, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ipblock.state"))
	if err != nil {
		t.Fatal(err)
	}
	var lastRun string
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "last_run="); ok {
			lastRun = v
		}
	}
	loc := resolveTimezone(tzInputs{property: "Asia/Shanghai"})
	stamp, err := time.ParseInLocation("2006-01-02 15:04:05", lastRun, loc)
	if err != nil {
		t.Fatalf("parse last_run %q: %v", lastRun, err)
	}
	if stamp.Before(before.Add(-2*time.Minute)) || stamp.After(after.Add(2*time.Minute)) {
		t.Fatalf("last_run %q is not phone-local now (%v..%v)", lastRun, before, after)
	}
}
