package api_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/api"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/vault"
)

func TestOversizedRequestBodyRejected(t *testing.T) {
	v, err := vault.New(vault.Config{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	srv := api.NewServer(v)

	oversized := strings.Repeat("x", int(api.MaxRequestBodyBytes)+1)
	payload := `{"text":"` + oversized + `"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/redact", bytes.NewBufferString(payload))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestWebhookWithoutSecretRejected(t *testing.T) {
	v, err := vault.New(vault.Config{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	srv := api.NewServer(v)

	req := httptest.NewRequest(http.MethodPost, "/v1/webhooks/signudoc", strings.NewReader(`{"event":"envelope.completed","envelope_id":"x"}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when no webhook secret is configured, got %d: %s", rec.Code, rec.Body.String())
	}
}
