// Package migrationguard rejects destructive SQL in migrations unless the
// statement carries an explicit, reviewed "-- safe: <reason>" annotation.
// It is deliberately simple and dependency-free so it can run in CI.
package migrationguard

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Finding describes one destructive statement that needs review.
type Finding struct {
	File   string
	Line   int
	SQL    string
	Reason string
}

func (f *Finding) String() string {
	if f == nil {
		return "<nil finding>"
	}
	return fmt.Sprintf("%s:%d: %s (%s)", f.File, f.Line, f.SQL, f.Reason)
}

var destructive = regexp.MustCompile(`(?i)\b(drop\s+(table|column|database|schema|index)|truncate(\s+table)?|delete\s+from)\b`)

// Check scans a single migration stream for unannotated destructive SQL.
func Check(r io.Reader, file string) ([]Finding, error) {
	if r == nil {
		return nil, fmt.Errorf("migration reader is required")
	}
	var findings []Finding
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		text := scanner.Text()
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		match := destructive.FindString(trimmed)
		if match == "" {
			continue
		}
		if strings.Contains(strings.ToLower(text), "-- safe:") {
			continue
		}
		findings = append(findings, Finding{File: file, Line: line, SQL: match, Reason: "destructive statement requires '-- safe: <reason>'"})
	}
	return findings, scanner.Err()
}
