package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
)

func newTestVault() (*vault.ComplianceVault, error) {
	return vault.New(vault.Config{AutoMigrate: true})
}

func TestNilVaultServerDoesNotPanic(t *testing.T) {
	s := NewServer(nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for unconfigured server, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMountRejectsInvalidPrefix(t *testing.T) {
	v, err := newTestVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if _, err := Mount(http.NewServeMux(), v, MountOptions{Prefix: "/api/{broken"}); err == nil {
		t.Fatal("invalid mount prefix must be rejected before ServeMux panics")
	}
	mux := http.NewServeMux()
	mux.Handle("/compliance/", http.NotFoundHandler())
	if _, err := Mount(mux, v, MountOptions{Prefix: "/compliance"}); err == nil {
		t.Fatal("duplicate mount prefix must return an error")
	}
}

func TestInvalidQueryAndJSONInput(t *testing.T) {
	v, err := newTestVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	s := NewServer(v)

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/licenses/expiring?tenant_id=test&days=abc", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-numeric days, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/redact", strings.NewReader(`{"text":"hi"}{"text":"smuggled"}`))
	req.Header.Set("Content-Type", "application/json")
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for trailing JSON, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/redact", strings.NewReader(`{"payload":[{"phone":"0712345678"}]}`))
	req.Header.Set("Content-Type", "application/json")
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "0712345678") {
		t.Fatalf("array redaction failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestMountRequiresTrustedIdentity(t *testing.T) {
	v, err := newTestVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	mux := http.NewServeMux()
	if _, err := Mount(mux, v, MountOptions{Prefix: "/compliance", RequireIdentity: true}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, path, body string
		withIdentity       bool
		want               int
	}{
		{http.MethodGet, "/health", "", false, http.StatusOK},
		{http.MethodPost, "/v1/documents", "malformed body", false, http.StatusUnauthorized},
		{http.MethodPost, "/v1/verify/run", "", false, http.StatusUnauthorized},
		{http.MethodPost, "/v1/redact", "", false, http.StatusUnauthorized},
		{http.MethodGet, "/v1/documents?tenant_id=other", "", true, http.StatusForbidden},
		{http.MethodGet, "/v1/documents?tenant_id=trusted&tenant_id=other", "", true, http.StatusBadRequest},
		{http.MethodGet, "/v1/dsar/portability", "", true, http.StatusBadRequest},
		{http.MethodGet, "/v1/consents/check?subject_id=test", "", true, http.StatusBadRequest},
		{http.MethodPost, "/v1/documents", `{"tenant_id":"other","file_name":"test","content":"test"}`, true, http.StatusForbidden},
		{http.MethodPost, "/v1/documents", `{"actor_id":"client-value","file_name":"test","content":"test"}`, true, http.StatusCreated},
	} {
		req := httptest.NewRequest(test.method, "/compliance"+test.path, strings.NewReader(test.body))
		if test.withIdentity {
			req = req.WithContext(WithIdentity(req.Context(), "trusted", "authenticated-actor"))
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != test.want {
			t.Errorf("%s %s = %d, want %d (%s)", test.method, test.path, rec.Code, test.want, rec.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/compliance/ui/", nil)
	ui := httptest.NewRecorder()
	mux.ServeHTTP(ui, req)
	if !strings.Contains(ui.Body.String(), `data-api-prefix="/compliance"`) {
		t.Fatal("mounted UI is missing the API prefix")
	}

	entries, err := v.Audit.List(req.Context(), store.Filter{TenantID: "trusted"})
	if err != nil || len(entries) != 1 || entries[0].ActorID != "authenticated-actor" {
		t.Fatalf("document audit identity = %+v, %v", entries, err)
	}
}
