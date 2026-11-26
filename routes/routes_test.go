package routes

import "testing"

func TestPredefinedRoutesAndSuggestions(t *testing.T) {
	all, err := ResolvePredefined("all")
	if err != nil || len(all) < 20 {
		t.Fatalf("ResolvePredefined(all) failed: err=%v len=%d", err, len(all))
	}
	esignRoutes, err := ResolvePredefined("esign")
	if err != nil || len(esignRoutes) == 0 {
		t.Fatalf("ResolvePredefined(esign) failed: err=%v", err)
	}
	if _, err := ResolvePredefined("nonexistent"); err == nil {
		t.Fatalf("expected error on unknown route category")
	}
	for _, alias := range []string{"E-Sign", "e_sign", " SIGNATURE "} {
		got, err := ResolvePredefined(alias)
		if err != nil || len(got) != len(esignRoutes) {
			t.Fatalf("category alias %q failed: %v", alias, err)
		}
	}
	if _, err := ResolvePredefined("esing"); err == nil {
		t.Fatal("misspelled category should be rejected with a suggestion")
	}

	if got := NormalizePrefix("api/compliance/"); got != "/api/compliance" {
		t.Fatalf("unexpected normalized prefix %q", got)
	}
	if err := ValidatePrefix("/api/{oops"); err == nil {
		t.Fatal("invalid wildcard prefix should be rejected before ServeMux panics")
	}
	if err := ValidatePrefix("api/compliance/"); err != nil {
		t.Fatalf("valid prefix rejected: %v", err)
	}
	var paths []string
	for _, r := range all {
		paths = append(paths, r.Path)
	}
	if s := SuggestClosestPath("/v1/consnt", paths); s != PathConsents {
		t.Fatalf("expected suggestion %s, got %q", PathConsents, s)
	}
}
