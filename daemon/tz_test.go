package main

import (
	"testing"
	"time"
)

// 1.4.0：Android 上 time.Local 会静默退回 UTC。initTimezone 必须能把
// 它纠正到手机时区（tzdata 已嵌入，LoadLocation 不再依赖系统 zoneinfo）。
func TestInitTimezoneAdoptsPhoneZone(t *testing.T) {
	old := time.Local
	defer func() { time.Local = old }()

	t.Setenv("TZ", "Asia/Shanghai")
	time.Local = time.UTC
	initTimezone()

	_, off := time.Now().In(time.Local).Zone()
	if off != 8*3600 {
		t.Fatalf("time.Local offset = %d, want 28800 (+08:00)", off)
	}
}
