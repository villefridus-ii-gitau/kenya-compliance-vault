package values

import (
	"errors"
	"strings"
	"testing"
)

func TestCanonicalAndAliases(t *testing.T) {
	for input, want := range map[string]string{
		"  PostgreSQL ":       "postgresql",
		"WILL-CODICIL":        "will_codicil",
		"standard  clauses!!": "standard_clauses",
		"":                    "",
	} {
		if got := Canonical(input); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", input, got, want)
		}
	}

	aliases := map[string]string{"pg": "postgres", "postgresql": "postgres", "post_gres": "postgres"}
	for _, input := range []string{"postgres", "POSTGRES", " post_gres ", "pg", "PostgreSQL", "PG"} {
		got, err := OneOfAliases("dialect", input, aliases, "postgres", "mysql", "sqlite")
		if err != nil || got != "postgres" {
			t.Errorf("OneOfAliases(%q) = %q, %v; want postgres", input, got, err)
		}
	}
}

func TestInvalidErrorSuggestsAndUnwraps(t *testing.T) {
	_, err := OneOf("dialect", "postgress", "postgres", "mysql", "sqlite")
	if err == nil {
		t.Fatal("expected error for misspelled value")
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("error must wrap ErrInvalid: %v", err)
	}
	var inv *InvalidError
	if !errors.As(err, &inv) {
		t.Fatalf("expected *InvalidError, got %T", err)
	}
	if inv.Suggestion != "postgres" {
		t.Fatalf("expected postgres suggestion, got %q in %q", inv.Suggestion, err.Error())
	}
	if !strings.Contains(err.Error(), "postgres, mysql, sqlite") {
		t.Fatalf("error should list allowed values: %q", err.Error())
	}
	if got, err := OneOf("field", "mysql", "postgres", "mysql"); err != nil || got != "mysql" {
		t.Fatalf("valid value rejected: %q %v", got, err)
	}
}

func TestClosestIsDeterministic(t *testing.T) {
	if got := Closest("consnt", []string{"consent", "contract"}); got != "consent" {
		t.Fatalf("Closest = %q, want consent", got)
	}
	if got := Closest("xyzzy", []string{"consent", "contract"}); got != "" {
		t.Fatalf("unrelated value should have no suggestion, got %q", got)
	}
}
