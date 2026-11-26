// Package values provides tolerant, user-input normalization for the enum-like
// strings accepted throughout Kenya Compliance Vault (SQL dialects, DSAR rights,
// transfer mechanisms, routing modes, field types, route categories, ...).
//
// Real applications get these values from config files, CLI flags, HTTP JSON and
// SDKs written by many different people. "PostgreSQL", "postgresql", "PostgreSSQL"
// and "postgress" are all meant to be the same dialect; "standard_contractual_clauses",
// "scc" and "SCC" are all meant to be the same transfer mechanism. Accepting the
// common spellings (and clearly rejecting the rest with a "did you mean" hint)
// prevents a typo from silently selecting the wrong persistence backend or
// bypassing a statutory guardrail.
package values

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// ErrInvalid is the sentinel wrapped by InvalidError so callers can use errors.Is.
var ErrInvalid = errors.New("invalid value")

// InvalidError describes an unrecognized enum-like value and lists everything
// that would have been accepted.
type InvalidError struct {
	Field      string
	Value      string
	Allowed    []string
	Suggestion string
}

func (e *InvalidError) Error() string {
	msg := fmt.Sprintf("invalid %s %q (expected one of: %s)", e.Field, e.Value, strings.Join(e.Allowed, ", "))
	if e.Suggestion != "" {
		msg += fmt.Sprintf(" — did you mean %q?", e.Suggestion)
	}
	return msg
}

// Unwrap makes errors.Is(err, ErrInvalid) work.
func (e *InvalidError) Unwrap() error { return ErrInvalid }

// Canonical reduces a user-supplied token to a comparison form: lower-case,
// trimmed, with every run of spaces, hyphens, dots or other punctuation collapsed
// to a single underscore. "  Will-Codicil " and "will codicil" both become
// "will_codicil".
func Canonical(s string) string {
	var b strings.Builder
	lastSep := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastSep = false
			continue
		}
		if !lastSep {
			b.WriteByte('_')
			lastSep = true
		}
	}
	return strings.Trim(b.String(), "_")
}

// OneOf canonicalizes value and returns the matching entry from allowed.
// It is case-, whitespace- and punctuation-insensitive. On failure it returns
// an *InvalidError listing the allowed values and, when obvious, a suggestion.
func OneOf(field, value string, allowed ...string) (string, error) {
	return OneOfAliases(field, value, nil, allowed...)
}

// OneOfAliases behaves like OneOf but additionally accepts the keys of aliases
// (canonicalized) as synonyms for their values. Alias keys need not appear in
// allowed, e.g. map["scc"] = "standard_contractual_clauses".
func OneOfAliases(field, value string, aliases map[string]string, allowed ...string) (string, error) {
	canonical := Canonical(value)
	allowedCopy := append([]string(nil), allowed...)
	if canonical != "" {
		if target, ok := aliases[canonical]; ok {
			canonical = Canonical(target)
		}
		for _, candidate := range allowed {
			if canonical == Canonical(candidate) {
				return candidate, nil
			}
		}
	}
	return "", &InvalidError{
		Field:      field,
		Value:      value,
		Allowed:    allowedCopy,
		Suggestion: Closest(canonical, allowed),
	}
}

// Closest returns the most similar candidate to value, or "" when none is close
// enough to be a plausible typo. Comparison is canonicalized and case-insensitive.
func Closest(value string, candidates []string) string {
	target := Canonical(value)
	if target == "" {
		return ""
	}
	best := ""
	bestDist := 1 << 30
	// Sort so results are deterministic when several candidates tie.
	sorted := append([]string(nil), candidates...)
	sort.Strings(sorted)
	for _, candidate := range sorted {
		c := Canonical(candidate)
		if c == "" {
			continue
		}
		d := levenshtein(target, c)
		if d < bestDist {
			bestDist = d
			best = candidate
		}
	}
	if best == "" || bestDist > 2 && bestDist > len(target)/3 {
		return ""
	}
	return best
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			curr[j] = min(curr[j-1]+1, min(prev[j]+1, prev[j-1]+cost))
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}
