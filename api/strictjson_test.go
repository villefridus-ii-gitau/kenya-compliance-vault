package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Regression tests for the "misspelled JSON field silently defaults" class:
// with DisallowUnknownFields a one-letter field typo is a loud 400 naming
// the field instead of silently changing statutory behavior (guardian
// consent, disposal action, verification method, ...).
func TestStrictJSONRejectsMisspelledAndDuplicateFields(t *testing.T) {
	v, err := newTestVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	s := NewServer(v)
	post := func(path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		s.ServeHTTP(rec, req)
		return rec
	}

	// subject_typ typo must not bypass the DPA §33 guardian guard by
	// defaulting to an adult patient.
	rec := post("/v1/consents", `{"tenant_id":"t1","subject_id":"kid1","subject_typ":"child","purpose":"care","policy_version":"v1"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "subject_typ") {
		t.Fatalf("misspelled subject_typ must be 400 naming the field, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "subject_type") {
		t.Fatalf("error should suggest subject_type, got: %s", rec.Body.String())
	}

	// disposal_acton typo must not default to destructive delete.
	rec = post("/v1/retention/policies", `{"tenant_id":"t1","name":"med","retention_days":365,"disposal_acton":"anonymize"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("misspelled disposal_acton must be 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Server-assigned fields on create are rejected.
	rec = post("/v1/retention/policies", `{"tenant_id":"t1","name":"med","retention_days":365,"active":false}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "active") {
		t.Fatalf("client-supplied active must be 400, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = post("/v1/licenses", `{"tenant_id":"t1","entity_id":"e1","license_number":"L1","status":"revoked","expires_at":"2030-01-01T00:00:00Z"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("client-supplied license status must be 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Duplicate keys must not last-win silently.
	rec = post("/v1/consents", `{"tenant_id":"t1","tenant_id":"t2","subject_id":"s1","purpose":"care","policy_version":"v1"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "duplicate") {
		t.Fatalf("duplicate tenant_id must be 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Empty and null bodies get a clear message, not "EOF".
	rec = post("/v1/consents", ``)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "request body is required") {
		t.Fatalf("empty body must explain itself, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = post("/v1/consents", `null`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("null body must be 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Wrong Content-Type is rejected.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/consents", strings.NewReader(`{"tenant_id":"t1"}`))
	req.Header.Set("Content-Type", "text/plain")
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("text/plain JSON body must be 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Correct spelling still works, incl. guardian guard control.
	rec = post("/v1/consents", `{"tenant_id":"t1","subject_id":"kid1","subject_type":"child","purpose":"care","policy_version":"v1"}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("correct child spelling must hit guardian guard (422), got %d: %s", rec.Code, rec.Body.String())
	}

	// Redact with neither payload nor text is a 400, not 200 {}.
	rec = post("/v1/redact", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty redact must be 400, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = post("/v1/redact", `{"tex":"call 0712345678"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("misspelled tex must be 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// Both data_base64 and content is ambiguous and rejected.
	rec = post("/v1/documents", `{"tenant_id":"t1","file_name":"a.pdf","data_base64":"aGVsbG8=","content":"hello"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("both data_base64 and content must be 400, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestQueryParamsValidated(t *testing.T) {
	v, err := newTestVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	s := NewServer(v)
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}

	// Unknown (typo'd) param name must not silently drop the filter.
	rec := get("/v1/consents?tenant_id=t1&statuss=granted")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "statuss") {
		t.Fatalf("unknown param must be 400 naming it, got %d: %s", rec.Code, rec.Body.String())
	}
	// Misspelled/wrong-case status value must be 400 with suggestion.
	rec = get("/v1/consents?tenant_id=t1&status=GRANTED")
	if rec.Code != http.StatusOK {
		t.Fatalf("uppercase GRANTED should be canonicalized, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = get("/v1/consents?tenant_id=t1&status=grantd")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("misspelled status must be 400, got %d: %s", rec.Code, rec.Body.String())
	}
	// Duplicated params rejected.
	rec = get("/v1/envelopes?tenant_id=t1&status=draft&status=completed")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate status must be 400, got %d: %s", rec.Code, rec.Body.String())
	}
	// Trailing slash on a collection behaves like the collection.
	rec = get("/v1/documents/?tenant_id=t1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "documents") {
		t.Fatalf("trailing slash list must work, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = get("/v1/transfers/?tenant_id=t1")
	if rec.Code != http.StatusOK {
		t.Fatalf("trailing slash transfers list must work, got %d: %s", rec.Code, rec.Body.String())
	}
	// Verify-run with whitespace tenant is a clean 400, not a 500.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/verify/run", strings.NewReader(`{"tenant_id":"   "}`))
	req.Header.Set("Content-Type", "application/json")
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("whitespace verify tenant must be 400, got %d: %s", rec.Code, rec.Body.String())
	}
	// Expiring licenses with no results is [] not null.
	rec = get("/v1/licenses/expiring?tenant_id=t1")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"expiring_licenses":[]`) {
		t.Fatalf("empty expiring licenses must be [], got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestBoundedBodyLimitSemantics(t *testing.T) {
	body := newBoundedBody(strings.NewReader("hello world"), 5)
	data, err := io.ReadAll(body)
	if !isTooLarge(err) {
		t.Fatalf("expected MaxBytesError past limit, got data=%q err=%v", data, err)
	}
	if string(data) != "hello" {
		t.Fatalf("expected first 5 bytes before error, got %q", data)
	}
	body = newBoundedBody(strings.NewReader("hi"), 5)
	data, err = io.ReadAll(body)
	if err != nil || string(data) != "hi" {
		t.Fatalf("under-limit body must read cleanly: %q err=%v", data, err)
	}
	body = newBoundedBody(strings.NewReader("hello"), 5)
	data, err = io.ReadAll(body)
	if err != nil || string(data) != "hello" {
		t.Fatalf("at-limit body must read cleanly: %q err=%v", data, err)
	}
}
