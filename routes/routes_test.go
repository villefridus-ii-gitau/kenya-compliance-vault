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

	if got := NormalizePrefix("api/compliance/"); got != "/api/compliance" {
		t.Fatalf("unexpected normalized prefix %q", got)
	}
	var paths []string
	for _, r := range all {
		paths = append(paths, r.Path)
	}
	if s := SuggestClosestPath("/v1/consnt", paths); s != PathConsents {
		t.Fatalf("expected suggestion %s, got %q", PathConsents, s)
	}
}
