package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPlainXMLLabel(t *testing.T) {
	if got := plainXMLLabel(`<manifest><application android:label="动漫共和国" android:icon="@mipmap/ic"></application></manifest>`); got != "动漫共和国" {
		t.Fatalf("got %q", got)
	}
	if got := cleanLabel("@string/app_name"); got != "" {
		t.Fatalf("ref should be empty, got %q", got)
	}
}

func TestApkLabelPlainManifest(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("AndroidManifest.xml")
	w.Write([]byte(`<manifest package="com.example.x"><application android:label="示例应用"/></manifest>`))
	zw.Close()
	p := filepath.Join(t.TempDir(), "x.apk")
	if err := os.WriteFile(p, buf.Bytes(), 0644); err != nil {
		t.Fatal(err)
	}
	if got := apkLabel(p); got != "示例应用" {
		t.Fatalf("got %q", got)
	}
	if got := apkLabel(filepath.Join(t.TempDir(), "no.apk")); got != "" {
		t.Fatalf("missing apk got %q", got)
	}
}
