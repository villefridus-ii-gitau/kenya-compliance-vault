package redaction

import (
	"strings"
	"testing"
)

func TestRecursiveKenyaPIIRedaction(t *testing.T) {
	in := map[string]any{
		"tenant_id": "gck-nairobi-01",
		"patient": map[string]any{
			"full_name":   "Jane Wanjiku",
			"national_id": "32109876",
			"phone":       "+254712345678",
			"diagnosis":   "Type 2 Diabetes",
			"nested_list": []any{
				map[string]any{"email": "jane@example.co.ke", "note": "Called 0712345678 KRA A012345678Z"},
			},
		},
		"free_text": "Contact 0722111222 or john.kamau@hospital.go.ke ID 28901234",
	}

	out := RedactMap(in)
	p := out["patient"].(map[string]any)
	for _, k := range []string{"full_name", "national_id", "phone", "diagnosis"} {
		if p[k] != redactedMarker {
			t.Fatalf("expected %s redacted, got %v", k, p[k])
		}
	}
	note := p["nested_list"].([]any)[0].(map[string]any)["note"].(string)
	if strings.Contains(note, "0712345678") || strings.Contains(note, "A012345678Z") {
		t.Fatalf("nested note leaked PII: %s", note)
	}
	ft := out["free_text"].(string)
	if strings.Contains(ft, "0722111222") || strings.Contains(ft, "john.kamau@hospital.go.ke") || strings.Contains(ft, "28901234") {
		t.Fatalf("free_text leaked PII: %s", ft)
	}
	if out["tenant_id"] != "gck-nairobi-01" {
		t.Fatalf("non-sensitive tenant_id was altered: %v", out["tenant_id"])
	}

	// Original map must remain unmutated
	if in["patient"].(map[string]any)["full_name"] != "Jane Wanjiku" {
		t.Fatalf("input map was mutated")
	}

	jsonOut := string(RedactJSON([]byte(`{"email":"a@b.ke","msg":"Call 0711223344"}`)))
	if strings.Contains(jsonOut, "a@b.ke") || strings.Contains(jsonOut, "0711223344") {
		t.Fatalf("RedactJSON leaked PII: %s", jsonOut)
	}
}
