package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pidfile carries pid + starttime + daemon version (1.3.3): the shell can
// tell a stale 1.2.11 process from the current binary without reading logs.
func TestPidFileBodyCarriesVersion(t *testing.T) {
	body := pidFileBody(123, "456", "1.3.3")
	if body != "123 456 1.3.3\n" {
		t.Fatalf("pidFileBody(123, 456, 1.3.3) = %q, want %q", body, "123 456 1.3.3\n")
	}
	// first two fields stay compatible with the old two-field readers.
	f := strings.Fields(body)
	if len(f) != 3 || f[0] != "123" || f[1] != "456" || f[2] != "1.3.3" {
		t.Fatalf("pidFileBody fields = %v, want [123 456 1.3.3]", f)
	}
}

// moduleVersion reads version= from module.prop (or the test override);
// unreadable means "" so a unit-test temp dir never blocks startup.
func TestModuleVersionReadsProp(t *testing.T) {
	dir := t.TempDir()
	prop := filepath.Join(dir, "module.prop")
	if err := os.WriteFile(prop, []byte("id=nora_adblock\nversion=1.3.3\nversionCode=38\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NORA_ADBLOCK_MODULE_PROP", prop)
	if got := moduleVersion(); got != "1.3.3" {
		t.Fatalf("moduleVersion() = %q, want %q", got, "1.3.3")
	}
	t.Setenv("NORA_ADBLOCK_MODULE_PROP", filepath.Join(dir, "missing.prop"))
	if got := moduleVersion(); got != "" {
		t.Fatalf("moduleVersion() with unreadable prop = %q, want empty", got)
	}
}

// writeRulesMeta records which branch emitted 853; the iptables listing
// alone cannot distinguish "independent DOT_FILTER" from "inside
// SNI_FILTER", so the installing process writes its own evidence.
func TestRulesMetaRecordsDotSource(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	cfg := DefaultConfig()
	cfg.DOTFilter = true
	cfg.SNIFilter = false
	cfg.DOHFilter = true
	writeRulesMeta(cfg, 12345, 0)
	b, err := os.ReadFile(filepath.Join(dir, "rules.meta"))
	if err != nil {
		t.Fatal(err)
	}
	meta := string(b)
	for _, want := range []string{
		"version=" + daemonVersion + "\n",
		"pid=12345\n",
		"sni_filter=0\n",
		"dot_filter=1\n",
		"doh_filter=1\n",
		"dot_rule=independent\n",
		"dot_port=853\n",
		"rules_failed=0\n",
	} {
		if !strings.Contains(meta, want) {
			t.Errorf("rules.meta missing %q in:\n%s", want, meta)
		}
	}
	// DOT off: the source must read "off", never "independent".
	cfg.DOTFilter = false
	writeRulesMeta(cfg, 12345, 0)
	b, err = os.ReadFile(filepath.Join(dir, "rules.meta"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "dot_rule=off\n") {
		t.Errorf("rules.meta with DOT off should say dot_rule=off, got:\n%s", string(b))
	}
}
