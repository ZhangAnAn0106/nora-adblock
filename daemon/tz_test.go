package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 1.4.0：Android 上 time.Local 会静默退回 UTC。initTimezone 必须能把
// 它纠正到手机时区（tzdata 已嵌入，LoadLocation 不再依赖系统 zoneinfo）。
func TestInitTimezoneAdoptsPhoneZone(t *testing.T) {
	old := time.Local
	oldFn := persistTimezoneFn
	defer func() { time.Local = old; persistTimezoneFn = oldFn }()

	persistTimezoneFn = func() string { return "" }
	t.Setenv("TZ", "Asia/Shanghai")
	time.Local = time.UTC
	initTimezone()

	_, off := time.Now().In(time.Local).Zone()
	if off != 8*3600 {
		t.Fatalf("time.Local offset = %d, want 28800 (+08:00)", off)
	}
}

// The mixed-log bug: TZ=UTC in the environment (or Go's Android UTC
// fallback) must not win over the phone's persist.sys.timezone.
func TestResolveTimezonePropertyBeatsUTCEnv(t *testing.T) {
	t.Setenv("TZ", "UTC")
	loc := resolveTimezone(tzInputs{
		property: "Asia/Shanghai",
		tzEnv:    os.Getenv("TZ"),
	})
	if loc == nil {
		t.Fatal("resolveTimezone returned nil")
	}
	// Fixed epoch: 1970-01-01 00:00 UTC is 08:00 in Shanghai.
	if got := time.Unix(0, 0).In(loc).Format("2006-01-02 15:04:05"); got != "1970-01-01 08:00:00" {
		t.Fatalf("epoch formatted %q, want 1970-01-01 08:00:00 (local, not UTC)", got)
	}
}

// Unknown/future zone name from the property: fall back to the
// system date offset probe.
func TestResolveTimezoneUnknownZoneUsesDateProbe(t *testing.T) {
	probed := false
	loc := resolveTimezone(tzInputs{
		property: "Foo/Bar_Baz",
		tzEnv:    "UTC",
		dateProbe: func() (int, bool) {
			probed = true
			return parseDateOffset("+0530")
		},
	})
	if !probed {
		t.Fatal("date probe not consulted for unknown zone")
	}
	if _, off := time.Unix(0, 0).In(loc).Zone(); off != 5*3600+30*60 {
		t.Fatalf("offset = %d, want 19800 (+05:30 from date probe)", off)
	}
}

// Known zone, LoadLocation unavailable would still land on the
// table if the probe fails (simulated by a failing probe; on this
// host LoadLocation succeeds first, same offset either way).
func TestResolveTimezoneKnownZoneTable(t *testing.T) {
	loc := resolveTimezone(tzInputs{
		property:  "Asia/Tokyo",
		dateProbe: func() (int, bool) { return 0, false },
	})
	if _, off := time.Unix(0, 0).In(loc).Zone(); off != 9*3600 {
		t.Fatalf("offset = %d, want 32400 (+09:00)", off)
	}
}

func TestResolveTimezoneTZEnvForms(t *testing.T) {
	for tz, wantOff := range map[string]int{
		"CST-8":    8 * 3600,  // POSIX sign is inverted
		"IST-5:30": 19800,     //
		"EST5":     -5 * 3600, //
		"JST-9":    9 * 3600,  //
		"UTC":      0,
		"UTC0":     0,
	} {
		loc := resolveTimezone(tzInputs{tzEnv: tz})
		if loc == nil {
			t.Fatalf("TZ=%q resolved nil", tz)
		}
		if _, off := time.Unix(0, 0).In(loc).Zone(); off != wantOff {
			t.Fatalf("TZ=%q offset = %d, want %d", tz, off, wantOff)
		}
	}
	// Garbage TZ resolves to nothing (caller keeps time.Local),
	// it must not silently become UTC or +08:00.
	if loc := resolveTimezone(tzInputs{tzEnv: "not-a-zone!!"}); loc != nil {
		t.Fatalf("garbage TZ resolved to %v, want nil", loc)
	}
	if loc := resolveTimezone(tzInputs{}); loc != nil {
		t.Fatalf("empty inputs resolved to %v, want nil", loc)
	}
}

func TestResolveTimezoneLocaltimeLink(t *testing.T) {
	loc := resolveTimezone(tzInputs{
		localtimeLink: "../usr/share/zoneinfo/Asia/Tokyo",
	})
	if loc == nil {
		t.Fatal("localtime link resolved nil")
	}
	if _, off := time.Unix(0, 0).In(loc).Zone(); off != 9*3600 {
		t.Fatalf("offset = %d, want 32400 (+09:00)", off)
	}
	if got := zoneNameFromLocaltimeLink("/etc/localtime"); got != "" {
		t.Fatalf("non-zoneinfo link gave %q, want \"\"", got)
	}
}

func TestParseDateOffset(t *testing.T) {
	for in, want := range map[string]int{
		"+0800": 28800, "-0530": -19800, "+0000": 0,
		"+14:00": 50400, " +0900\n": 32400,
	} {
		if off, ok := parseDateOffset(in); !ok || off != want {
			t.Fatalf("parseDateOffset(%q) = %d,%v want %d,true", in, off, ok, want)
		}
	}
	for _, in := range []string{"", "0800", "+0860", "+1500", "+1401", "+08", "UTC", "+abcd"} {
		if _, ok := parseDateOffset(in); ok {
			t.Fatalf("parseDateOffset(%q) accepted, want reject", in)
		}
	}
}

// End to end at the logf sink: with TZ=UTC exported and the phone
// zone in the property, the daemon.log timestamp is phone-local.
func TestLogfTimestampIsPhoneLocalUnderUTCEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	t.Setenv("TZ", "UTC")
	setLogging(t, true)

	old := time.Local
	oldFn := persistTimezoneFn
	defer func() { time.Local = old; persistTimezoneFn = oldFn }()
	persistTimezoneFn = func() string { return "Asia/Shanghai" }
	time.Local = time.UTC // Go's Android fallback
	initTimezone()

	before := time.Now()
	logf("tz probe line")
	after := time.Now()

	b, err := os.ReadFile(filepath.Join(dir, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(b))
	if len(line) < 19 {
		t.Fatalf("daemon.log line %q too short", line)
	}
	stamp, err := time.ParseInLocation("2006-01-02 15:04:05", line[:19], time.Local)
	if err != nil {
		t.Fatalf("parse log timestamp %q: %v", line[:19], err)
	}
	// Parsed back in the phone zone it must be ~now; had logf
	// written UTC, it would be 8h behind.
	if stamp.Before(before.Add(-2*time.Minute)) || stamp.After(after.Add(2*time.Minute)) {
		t.Fatalf("log timestamp %q is not phone-local now (%v..%v)", line[:19], before, after)
	}
}
