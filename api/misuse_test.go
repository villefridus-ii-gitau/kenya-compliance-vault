package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/vault"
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
}

func TestInvalidQueryAndJSONInput(t *testing.T) {
	v, err := newTestVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	s := NewServer(v)

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/licenses/expiring?days=abc", nil))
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
