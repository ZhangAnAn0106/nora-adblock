package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// v1.0.15 parse-rules: the per-line expectations below are derived from
// the awk parser in adblock.sh parse_rules_file, NOT from the Go code —
// a case that passes here but disagrees with awk is a bug in this file.
func TestMirrorRuleLine(t *testing.T) {
	cases := []struct {
		line   string
		want   string // "" = line yields nothing
		isWild bool
	}{
		// comments / blanks
		{"", "", false},
		{"   ", "", false},
		{"! comment", "", false},
		{"# comment", "", false},
		{"  ! indented comment", "", false},
		// plain AdGuard forms
		{"||example.com^", "example.com", false},
		{"@@||example.com^", "example.com", false},
		{"|example.com^", "example.com", false},
		{"||sub.example.com^$third-party", "sub.example.com", false},
		{"||EXAMPLE.COM^", "example.com", false},
		{"||example.com.^", "example.com", false},
		{"||*.example.com^", "example.com", false},
		{"example.com", "example.com", false},
		// "@@" alone is NOT stripped by the awk parser (only "@@||"):
		// the line keeps the '@' and fails plain validation.
		{"@@example.com^", "", false},
		// hosts-style
		{"0.0.0.0 ads.example.com", "ads.example.com", false},
		{"127.0.0.1 ads.example.com", "ads.example.com", false},
		{":: ads.example.com", "ads.example.com", false},
		// Hosts line with trailing fields: awk takes $2 unconditionally,
		// so Go must keep it too (1.1.1 fix — was dropped before).
		{"0.0.0.0 ads.example.com extra", "ads.example.com", false},
		{"0.0.0.0 ads.example.com # note", "ads.example.com", false},
		{"1.2.3.4 ads.example.com", "", false},
		{"ads.example.com extra", "", false},
		// regex lines are skipped by both outputs
		{"@@/.*weixin.*/", "", false},
		{"/.*weixin.*/", "", false},
		// wildcards
		{"*snssdk*", "*snssdk*", true},
		{"||*novel.byteimg.com^", "*novel.byteimg.com", true},
		{"||p*.douyinpic.com^", "p*.douyinpic.com", true},
		{"||dun.163*^", "dun.163*", true},
		{"***", "", false},
		{"*.*", "", false},
		{"||*a-b.c-d.com^", "*a-b.c-d.com", true},
		// invalid plain domains
		{"||-bad.com^", "", false},
		{"||bad-.com^", "", false},
		{"||bad..com^", "", false},
		{"||bad.-com^", "", false},
		{"||bad-.com^", "", false},
		{"||localhost^", "", false}, // no dot
		{"||bad_domain.com^", "", false},
		{"||bad com^", "", false},
		// label length: the awk regex does NOT cap at 63, so a 64-char
		// label is accepted here (differs from isValidDomain on purpose).
		{"||" + strings.Repeat("a", 64) + ".com^", strings.Repeat("a", 64) + ".com", false},
		// wildcard length cap (253) still applies
		{"||*" + strings.Repeat("a", 253) + "^", "", false},
		{"||*" + strings.Repeat("a", 252) + "^", "*" + strings.Repeat("a", 252), true},
		// CRLF / surrounding whitespace
		{"||example.com^\r", "example.com", false},
		{"  ||example.com^  ", "example.com", false},
	}
	for _, tc := range cases {
		got, isWild, ok := mirrorRuleLine(tc.line)
		if tc.want == "" {
			if ok {
				t.Errorf("mirrorRuleLine(%q) = (%q, wild=%v), want skip", tc.line, got, isWild)
			}
			continue
		}
		if !ok || got != tc.want || isWild != tc.isWild {
			t.Errorf("mirrorRuleLine(%q) = (%q, wild=%v, ok=%v), want (%q, wild=%v)",
				tc.line, got, isWild, ok, tc.want, tc.isWild)
		}
	}
}

// TestParseRulesFileGoEquivalence parses the real rule files with the Go
// parser and requires the same SETS (sorted) and the same parsed counts
// as the awk parser extracted from adblock.sh (the awk program is the
// single source of truth — it is read out of the script between the
// AWK-PARSER-BEGIN/END markers). Skips when the rules repo or the markers
// are absent; fallback_test.sh covers the same equivalence end-to-end.
func TestParseRulesFileGoEquivalence(t *testing.T) {
	rulesDir := os.Getenv("NORA_RULES_DIR")
	if rulesDir == "" {
		rulesDir = filepath.Join("..", "..", "ad-dns-rules-clean")
	}
	awkProg, err := extractAwkParser(filepath.Join("..", "module", "adblock.sh"))
	if err != nil {
		t.Skipf("awk parser not found in adblock.sh: %v", err)
	}
	dir := t.TempDir()
	for _, name := range []string{"blacklist.txt", "whitelist.txt"} {
		src := filepath.Join(rulesDir, name)
		if _, err := os.Stat(src); err != nil {
			t.Skipf("rules repo %s missing", src)
		}
		// Reference: run the awk parser from adblock.sh.
		awkPlain := filepath.Join(dir, name+".awk.plain")
		awkWild := filepath.Join(dir, name+".awk.wild")
		if err := runAwkParser(awkProg, src, awkPlain, awkWild); err != nil {
			t.Fatalf("awk parser on %s: %v", name, err)
		}
		// Candidate: Go parser.
		goPlain := filepath.Join(dir, name+".go.plain")
		goWild := filepath.Join(dir, name+".go.wild")
		plainN, wildN, err := parseRulesFileGo(src, goPlain, goWild)
		if err != nil {
			t.Fatalf("parseRulesFileGo(%s): %v", name, err)
		}
		// Parsed counts (incl. duplicates) must match awk's line counts.
		awkPlainN := countLines(t, awkPlain)
		awkWildN := countLines(t, awkWild)
		if plainN != awkPlainN || wildN != awkWildN {
			t.Fatalf("%s: Go parsed plain=%d wild=%d, awk plain=%d wild=%d",
				name, plainN, wildN, awkPlainN, awkWildN)
		}
		// Unique sets must match exactly.
		for _, pair := range [][2]string{{goPlain, awkPlain}, {goWild, awkWild}} {
			got := readSortedUnique(t, pair[0])
			want := readSortedUnique(t, pair[1])
			if len(got) != len(want) {
				t.Fatalf("%s %s: Go %d unique lines, awk %d", name, pair[0], len(got), len(want))
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("%s %s: first difference at line %d: Go %q vs awk %q",
						name, pair[0], i, got[i], want[i])
				}
			}
		}
		t.Logf("%s: plain=%d wild=%d (unique plain=%d wild=%d) — Go == awk",
			name, plainN, wildN, len(readSortedUnique(t, goPlain)), len(readSortedUnique(t, goWild)))
	}
}

// extractAwkParser reads the awk program out of adblock.sh between the
// AWK-PARSER-BEGIN / AWK-PARSER-END marker lines.
func extractAwkParser(scriptPath string) (string, error) {
	b, err := os.ReadFile(scriptPath)
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(b), "\n")
	start, end := -1, -1
	for i, l := range lines {
		if strings.Contains(l, "AWK-PARSER-BEGIN") {
			start = i
		}
		if strings.Contains(l, "AWK-PARSER-END") {
			end = i
		}
	}
	if start < 0 || end <= start {
		return "", fmt.Errorf("markers not found in %s", scriptPath)
	}
	// The program is the LC_ALL=C awk -v ... '...' invocation: strip the
	// leading "LC_ALL=C awk -v plain=... -v wild=... '" line and the
	// trailing "' \"$1\"" line, keep the awk body.
	body := lines[start+1 : end]
	if len(body) == 0 {
		return "", fmt.Errorf("empty awk program")
	}
	first := strings.TrimSpace(body[0])
	if strings.HasPrefix(first, "LC_ALL=C awk") {
		// Remove up to the opening single quote of the program.
		if q := strings.Index(first, "'"); q >= 0 {
			body[0] = first[q+1:]
		}
	}
	last := len(body) - 1
	if strings.HasSuffix(strings.TrimSpace(body[last]), "\"$1\"") {
		// Remove the trailing "' \"$1\"" — the closing quote is the
		// last single quote on the line.
		l := body[last]
		if q := strings.LastIndex(l, "'"); q >= 0 {
			body[last] = l[:q]
		}
	}
	return strings.Join(body, "\n"), nil
}

func runAwkParser(prog, input, plainOut, wildOut string) error {
	if err := os.WriteFile(plainOut, nil, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(wildOut, nil, 0644); err != nil {
		return err
	}
	cmd := exec.Command("awk", "-v", "plain="+plainOut, "-v", "wild="+wildOut, prog, input)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("awk failed: %v: %s", err, string(out))
	}
	return nil
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(b) == 0 {
		return 0
	}
	n := strings.Count(string(b), "\n")
	if !strings.HasSuffix(string(b), "\n") {
		n++
	}
	return n
}

func readSortedUnique(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}
