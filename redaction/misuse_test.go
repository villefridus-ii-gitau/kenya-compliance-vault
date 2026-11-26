package redaction

import (
	"strings"
	"testing"
)

func TestSensitiveKeysWithDifferentSpellings(t *testing.T) {
	in := map[string]any{
		"Full Name":    "Jane Wanjiku",
		"full-name":    "Jane",
		"FULL  NAME":   "Jane",
		"Phone Number": "0712345678",
		"NOTES":        "call 0712345678",
	}
	out := RedactMap(in)
	for _, key := range []string{"Full Name", "full-name", "FULL  NAME", "Phone Number"} {
		if out[key] != "[REDACTED]" {
			t.Errorf("key %q was not redacted: %v", key, out[key])
		}
	}
	if strings.Contains(out["NOTES"].(string), "0712345678") {
		t.Errorf("embedded phone not redacted: %v", out["NOTES"])
	}
}

func TestTypedMapsSlicesAndCycles(t *testing.T) {
	typed := map[string]string{"Email Address": "jane@example.co.ke", "safe": "ok"}
	got := RedactValue(typed).(map[string]string)
	if got["Email Address"] != "[REDACTED]" || got["safe"] != "ok" {
		t.Fatalf("typed map redaction failed: %v", got)
	}

	list := []map[string]any{{"name": "Jane"}, {"diagnosis": "malaria"}}
	out := RedactValue(list).([]map[string]any)
	for _, item := range out {
		for _, v := range item {
			if v != "[REDACTED]" {
				t.Fatalf("nested typed slice not redacted: %v", out)
			}
		}
	}

	cyclic := map[string]any{"phone": "0712345678"}
	cyclic["self"] = cyclic
	result := RedactValue(cyclic).(map[string]any)
	if result["phone"] != "[REDACTED]" {
		t.Fatalf("cycle handling lost redaction: %v", result["phone"])
	}

	// When the value type cannot hold the marker string, clear the field rather
	// than keeping the original PII.
	numbers := map[string]int{"phone": 712345678, "count": 3}
	cleared := RedactValue(numbers).(map[string]int)
	if cleared["phone"] != 0 || cleared["count"] != 3 {
		t.Fatalf("numeric sensitive field was not cleared: %v", cleared)
	}

	arr := []byte(`[{"email":"a@b.ke","note":"0712345678"}]`)
	if string(RedactJSON(arr)) == string(arr) {
		t.Fatalf("JSON array was not redacted: %s", RedactJSON(arr))
	}
}
