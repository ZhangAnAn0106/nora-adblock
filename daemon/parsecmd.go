package main

// parse-rules: batch AdGuard-syntax parser for adblock.sh update-rules.
//
// v1.0.15: the shell calls this instead of the awk parse_rules_file when
// the daemon binary supports it — Go parses ~121k rules in tens of ms,
// while toybox awk on the phone takes seconds, and that parse was the
// biggest local (non-network) chunk of an update round. The awk
// implementation stays in adblock.sh as the fallback when the binary is
// missing, too old, or this command fails.
//
// Output contract (must stay byte-identical to the awk parser's):
//   - <plain-out>: plain domains, deduplicated, first-seen order.
//   - <wild-out>: wildcard rules (lines containing '*'), deduplicated,
//     first-seen order. Regex lines (containing '/') are skipped by both.
//   - stdout: "plain=<n> wild=<nw>" where n/nw are the PARSED counts
//     (including duplicates within the file), matching the awk function's
//     wc -l counts. The shell's merge counts come from wc -l on the
//     merged files, so these are only the per-source numbers.
// The per-line logic mirrors adblock.sh parse_rules_file step for step;
// do NOT reuse parseAdGuardDomain here — it strips "@@" alone (awk does
// not) and caps label length at 63 (awk does not).

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// mirrorRuleLine parses one rule line exactly like the awk parser.
// Returns (domain, isWild, ok). ok=false means the line yields nothing.
func mirrorRuleLine(line string) (string, bool, bool) {
	s := strings.Trim(line, " \t\v\f\r")
	if s == "" || s[0] == '!' || s[0] == '#' {
		return "", false, false
	}
	// Prefix strip, awk order: "@@||" then "||" then "|".
	if strings.HasPrefix(s, "@@||") {
		s = s[4:]
	} else if strings.HasPrefix(s, "||") {
		s = s[2:]
	} else if strings.HasPrefix(s, "|") {
		s = s[1:]
	}
	// Cut at the first '^' and the first '$'.
	if i := strings.IndexByte(s, '^'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '$'); i >= 0 {
		s = s[:i]
	}
	// Hosts-style ("0.0.0.0 domain") or a single field; anything else
	// (e.g. two fields with a non-hosts first field) is skipped.
	// A hosts line may carry a trailing comment ("0.0.0.0 domain #
	// note"): take fields[1] regardless of extra fields, matching
	// the awk parser (which uses $2 unconditionally).
	fields := strings.Fields(s)
	var d string
	switch {
	case len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::"):
		d = fields[1]
	case len(fields) == 1:
		d = fields[0]
	default:
		return "", false, false
	}
	if d == "" {
		return "", false, false
	}
	d = strings.ToLower(d)
	// Strip one trailing dot, then a leading "*." (||*.domain^ is a
	// plain domain — suffix matching already covers subdomains).
	if len(d) > 0 && d[len(d)-1] == '.' {
		d = d[:len(d)-1]
	}
	if strings.HasPrefix(d, "*.") {
		d = d[2:]
	}
	if strings.Contains(d, "/") {
		return "", false, false
	}
	if strings.Contains(d, "*") {
		if !validWildcardAwk(d) {
			return "", false, false
		}
		return d, true, true
	}
	if !validPlainDomainAwk(d) {
		return "", false, false
	}
	return d, false, true
}

// validWildcardAwk mirrors the awk wildcard branch: charset [a-z0-9.*-],
// not all '*', contains at least one letter/digit after removing '*',
// at most 253 chars.
func validWildcardAwk(d string) bool {
	if len(d) > 253 {
		return false
	}
	allStar := true
	hasAlnum := false
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '*' || c == '-') {
			return false
		}
		if c != '*' {
			allStar = false
		}
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			hasAlnum = true
		}
	}
	return !allStar && hasAlnum
}

// validPlainDomainAwk mirrors the awk plain regex exactly:
// ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$
// Note: unlike isValidDomain it does NOT cap label length at 63 or the
// total at 253 — the awk regex does not either, and output equivalence
// with the awk parser requires the same acceptance set.
func validPlainDomainAwk(s string) bool {
	if s == "" || !strings.Contains(s, ".") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	if s[0] == '-' || s[0] == '.' || s[len(s)-1] == '-' || s[len(s)-1] == '.' {
		return false
	}
	if strings.Contains(s, "..") || strings.Contains(s, ".-") || strings.Contains(s, "-.") {
		return false
	}
	return true
}

// parseRulesFileGo parses input into plain-out and wild-out files.
// Outputs are written via temp files and renamed into place only on
// success, so a failed run never leaves half-written outputs behind
// (the shell then falls back to the awk parser, which rewrites them).
// Returns the parsed counts (plain, wild), including duplicates.
func parseRulesFileGo(input, plainOut, wildOut string) (int, int, error) {
	f, err := os.Open(input)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	plainSeen := make(map[string]bool)
	wildSeen := make(map[string]bool)
	plainN, wildN := 0, 0

	plainTmp := plainOut + ".tmp"
	wildTmp := wildOut + ".tmp"
	pf, err := os.Create(plainTmp)
	if err != nil {
		return 0, 0, err
	}
	wf, err := os.Create(wildTmp)
	if err != nil {
		pf.Close()
		os.Remove(plainTmp)
		return 0, 0, err
	}
	pw := bufio.NewWriter(pf)
	ww := bufio.NewWriter(wf)

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	scanErr := error(nil)
	for sc.Scan() {
		d, isWild, ok := mirrorRuleLine(sc.Text())
		if !ok {
			continue
		}
		if isWild {
			wildN++
			if wildSeen[d] {
				continue
			}
			wildSeen[d] = true
			if _, err := ww.WriteString(d + "\n"); err != nil {
				scanErr = err
				break
			}
		} else {
			plainN++
			if plainSeen[d] {
				continue
			}
			plainSeen[d] = true
			if _, err := pw.WriteString(d + "\n"); err != nil {
				scanErr = err
				break
			}
		}
	}
	if scanErr == nil {
		scanErr = sc.Err()
	}
	if err := pw.Flush(); err != nil && scanErr == nil {
		scanErr = err
	}
	if err := ww.Flush(); err != nil && scanErr == nil {
		scanErr = err
	}
	pf.Close()
	wf.Close()
	if scanErr != nil {
		os.Remove(plainTmp)
		os.Remove(wildTmp)
		return 0, 0, scanErr
	}
	if err := os.Rename(plainTmp, plainOut); err != nil {
		os.Remove(plainTmp)
		os.Remove(wildTmp)
		return 0, 0, err
	}
	if err := os.Rename(wildTmp, wildOut); err != nil {
		os.Remove(wildTmp)
		return 0, 0, err
	}
	return plainN, wildN, nil
}

// parseRulesCmd implements: nora-adblockd parse-rules <input> <plain-out> <wild-out>
// Prints "plain=<n> wild=<nw>" and exits 0; any error exits 1 with the
// reason on stderr. Silent on success apart from the counts line, so the
// shell can capture it with $(...).
func parseRulesCmd(args []string) int {
	if len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: nora-adblockd parse-rules <input> <plain-out> <wild-out>")
		return 2
	}
	plainN, wildN, err := parseRulesFileGo(args[0], args[1], args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "nora-adblockd: parse-rules: %v\n", err)
		return 1
	}
	fmt.Printf("plain=%d wild=%d\n", plainN, wildN)
	return 0
}
