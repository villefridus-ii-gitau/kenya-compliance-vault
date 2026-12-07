package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/api"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
)

func doJSON(t *testing.T, h http.Handler, method, target string, payload any) (int, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	if payload != nil {
		if raw, ok := payload.([]byte); ok {
			body.Write(raw)
		} else if err := json.NewEncoder(&body).Encode(payload); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, target, &body)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAPIEndpointsMountAndSmart404(t *testing.T) {
	webhookSecret := "sd_secret_test"
	signuDocServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/envelopes" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "ext_sd_env_1"})
			return
		}
		http.NotFound(w, r)
	}))
	defer signuDocServer.Close()

	v, err := vault.New(vault.Config{
		AutoMigrate: true,
		SignuDoc: &esign.SignuDocConfig{
			BaseURL:       signuDocServer.URL,
			APIKey:        "sdk_test",
			WebhookSecret: webhookSecret,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	mux := http.NewServeMux()
	if _, err := api.Mount(mux, v, api.MountOptions{Prefix: "/api/compliance"}); err != nil {
		t.Fatal(err)
	}

	// Health, routes, UI, smart 404 typo suggestion
	code, health := doJSON(t, mux, http.MethodGet, "/api/compliance/health", nil)
	if code != http.StatusOK || health["status"] != "ok" {
		t.Fatalf("GET /health: code=%d body=%+v", code, health)
	}
	code, rt := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/routes?category=consent", nil)
	if code != http.StatusOK || rt["routes"] == nil {
		t.Fatalf("GET /v1/routes: code=%d body=%+v", code, rt)
	}
	code, typo := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/consetns", nil)
	if code != http.StatusNotFound || typo["suggestion"] == nil {
		t.Fatalf("expected 404 typo suggestion, got code=%d body=%+v", code, typo)
	}

	uiReq := httptest.NewRequest(http.MethodGet, "/api/compliance/ui/", nil)
	uiRec := httptest.NewRecorder()
	mux.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "Kenya Compliance Vault") {
		t.Fatalf("expected Compliance Studio HTML on /ui/, code=%d", uiRec.Code)
	}

	// Upload + download document
	pdfBytes := []byte("%PDF-1.4 Test Agreement\n%%EOF")
	code, doc := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/documents", map[string]any{
		"tenant_id":      "gck",
		"owner_id":       "P10023",
		"category":       "consent",
		"file_name":      "agree.pdf",
		"classification": "sensitive_health",
		"data_base64":    base64.StdEncoding.EncodeToString(pdfBytes),
	})
	if code != http.StatusCreated {
		t.Fatalf("upload failed: code=%d body=%+v", code, doc)
	}
	docID, _ := doc["id"].(string)

	code, dl := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/documents/"+docID+"?tenant_id=gck&actor_id=admin", nil)
	if code != http.StatusOK {
		t.Fatalf("download failed: code=%d body=%+v", code, dl)
	}
	gotB64, _ := dl["data_base64"].(string)
	if gotB64 != base64.StdEncoding.EncodeToString(pdfBytes) {
		t.Fatalf("decrypted content mismatch")
	}

	// Legal hold blocks disposal (409 Conflict)
	code, _ = doJSON(t, mux, http.MethodPost, "/api/compliance/v1/documents/"+docID+"/legal-hold", map[string]any{
		"tenant_id": "gck", "reason": "Audit preservation", "actor_id": "dpo",
	})
	if code != http.StatusOK {
		t.Fatalf("legal-hold failed: %d", code)
	}
	code, _ = doJSON(t, mux, http.MethodPost, "/api/compliance/v1/documents/"+docID+"/dispose", map[string]any{
		"tenant_id": "gck", "actor_id": "dpo",
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict disposing legally held document, got %d", code)
	}

	// KICA §83B excluded doc rejected with 422
	code, _ = doJSON(t, mux, http.MethodPost, "/api/compliance/v1/envelopes", map[string]any{
		"tenant_id": "gck", "document_id": docID, "title": "Will", "document_type": "will_codicil",
		"signers": []map[string]any{{"id": "s1", "name": "Jane", "email": "j@example.ke", "order": 1}},
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for KICA §83B exclusion, got %d", code)
	}

	// Full e-signature create -> send -> sign -> verify -> certificate
	code, env := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/envelopes", map[string]any{
		"tenant_id": "gck", "document_id": docID, "title": "Care Agreement", "document_type": "care_agreement",
		"routing_mode": "sequential",
		"signers": []map[string]any{
			{"id": "patient", "name": "Jane Wanjiku", "email": "jane@example.ke", "role": "patient", "order": 1},
		},
		"created_by": "coord",
	})
	if code != http.StatusCreated {
		t.Fatalf("create envelope failed: %d %+v", code, env)
	}
	envID, _ := env["id"].(string)

	code, sent := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/envelopes/"+envID+"/send", map[string]any{
		"tenant_id": "gck", "actor_id": "coord",
	})
	if code != http.StatusOK {
		t.Fatalf("send envelope failed: %d %+v", code, sent)
	}
	tokens := sent["signer_tokens"].(map[string]any)
	patientTok := tokens["patient"].(string)

	code, signed := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/envelopes/"+envID+"/sign", map[string]any{
		"tenant_id": "gck", "signer_id": "patient", "token": patientTok, "signature_text": "Jane Wanjiku",
	})
	if code != http.StatusOK || signed["status"] != "completed" {
		t.Fatalf("sign envelope failed: %d %+v", code, signed)
	}
	code, ver := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/envelopes/"+envID+"/verify?tenant_id=gck", nil)
	if code != http.StatusOK || ver["valid"] != true {
		t.Fatalf("verify seal failed: %d %+v", code, ver)
	}
	code, cert := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/envelopes/"+envID+"/certificate?tenant_id=gck", nil)
	if code != http.StatusOK || cert["seal"] == nil {
		t.Fatalf("certificate failed: %d %+v", code, cert)
	}

	// SignuDoc external dispatch + HMAC webhook validation (bad HMAC -> 401, good HMAC -> 200)
	storedDoc, _ := v.Store.GetDocument(context.Background(), "gck", docID)
	extEnv, err := v.SignuDoc.SendToSignuDoc(context.Background(), "gck", storedDoc, pdfBytes, "External Contract", "contract", []store.Signer{
		{ID: "s1", Name: "Signer 1", Email: "s1@example.ke", Order: 1},
	}, []store.SignatureField{{Type: store.FieldSignature, SignerID: "s1", Page: 1, Width: 0.2, Height: 0.1}}, "coord")
	if err != nil {
		t.Fatalf("SendToSignuDoc failed: %v", err)
	}
	// The signer signs first; a bare completed event is not evidence.
	signedBody, _ := json.Marshal(map[string]any{"event": "signer.signed", "envelope_id": extEnv.ExternalID, "signer_id": "s1"})
	signedReq := httptest.NewRequest(http.MethodPost, "/api/compliance/v1/webhooks/signudoc", bytes.NewReader(signedBody))
	signedReq.Header.Set("X-SignuDoc-Signature", "sha256="+crypto.SignWebhookHMAC(webhookSecret, signedBody))
	signedRec := httptest.NewRecorder()
	mux.ServeHTTP(signedRec, signedReq)
	if signedRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on signer.signed webhook, got %d body=%s", signedRec.Code, signedRec.Body.String())
	}
	whBody, _ := json.Marshal(map[string]any{"event": "envelope.completed", "envelope_id": extEnv.ExternalID})

	badReq := httptest.NewRequest(http.MethodPost, "/api/compliance/v1/webhooks/signudoc", bytes.NewReader(whBody))
	badReq.Header.Set("X-SignuDoc-Signature", "deadbeef")
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad webhook HMAC, got %d", badRec.Code)
	}

	goodReq := httptest.NewRequest(http.MethodPost, "/api/compliance/v1/webhooks/signudoc", bytes.NewReader(whBody))
	goodReq.Header.Set("X-SignuDoc-Signature", "sha256="+crypto.SignWebhookHMAC(webhookSecret, whBody))
	goodRec := httptest.NewRecorder()
	mux.ServeHTTP(goodRec, goodReq)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid SignuDoc webhook HMAC, got %d body=%s", goodRec.Code, goodRec.Body.String())
	}

	// Consents, DSAR, Breach, Transfer, Licenses, Redact, Audit Verify, Readiness, Verify Runner
	code, con := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/consents", map[string]any{
		"tenant_id": "gck", "subject_id": "P10023", "purpose": "home_care", "policy_version": "2026.1",
	})
	if code != http.StatusCreated {
		t.Fatalf("grant consent failed: %d %+v", code, con)
	}
	code, chk := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/consents/check?tenant_id=gck&subject_id=P10023&purpose=home_care", nil)
	if code != http.StatusOK || chk["valid"] != true {
		t.Fatalf("consent check failed: %d %+v", code, chk)
	}

	code, dsar := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/dsar", map[string]any{
		"tenant_id": "gck", "subject_id": "P10023", "right_type": "portability",
	})
	if code != http.StatusCreated {
		t.Fatalf("dsar submit failed: %d", code)
	}
	code, port := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/dsar/portability?tenant_id=gck&subject_id=P10023", nil)
	if code != http.StatusOK || port["subject_id"] != "P10023" {
		t.Fatalf("portability failed: %d %+v", code, port)
	}
	_ = dsar

	code, br := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/breaches", map[string]any{
		"tenant_id": "gck", "title": "Misdirected email", "description": "Single summary", "sensitive_data": true, "affected_count": 1,
	})
	if code != http.StatusCreated {
		t.Fatalf("breach report failed: %d", code)
	}
	brID, _ := br["id"].(string)
	code, notice := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/breaches/"+brID+"/odpc-notice?tenant_id=gck", nil)
	if code != http.StatusOK || notice["statutory_basis"] == "" {
		t.Fatalf("odpc-notice failed: %d %+v", code, notice)
	}

	code, _ = doJSON(t, mux, http.MethodPost, "/api/compliance/v1/transfers/evaluate", map[string]any{
		"tenant_id": "gck", "destination_country": "US", "recipient_name": "Cloud", "sensitive_data": true, "mechanism": "standard_contractual_clauses",
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for transfer missing DPIA, got %d", code)
	}

	code, _ = doJSON(t, mux, http.MethodPost, "/api/compliance/v1/licenses", map[string]any{
		"tenant_id": "gck", "entity_type": "caregiver", "entity_id": "CG-1", "license_type": "NCK",
		"license_number": "NCK-8821", "issuing_authority": "Nursing Council of Kenya",
		"issued_at": time.Now().UTC().AddDate(-1, 0, 0), "expires_at": time.Now().UTC().Add(10 * 24 * time.Hour),
	})
	if code != http.StatusCreated {
		t.Fatalf("register license failed: %d", code)
	}
	code, exp := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/licenses/expiring?tenant_id=gck&days=30", nil)
	if code != http.StatusOK || len(exp["expiring_licenses"].([]any)) != 1 {
		t.Fatalf("expected 1 expiring license, got %d %+v", code, exp)
	}

	code, red := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/redact", map[string]any{
		"payload": map[string]any{"national_id": "28374651", "notes": "Call +254712345678"},
	})
	if code != http.StatusOK || red["redacted_payload"].(map[string]any)["national_id"] != "[REDACTED]" {
		t.Fatalf("redact failed: %d %+v", code, red)
	}

	code, aud := doJSON(t, mux, http.MethodGet, "/api/compliance/v1/audit/verify?tenant_id=gck", nil)
	if code != http.StatusOK || aud["valid"] != true {
		t.Fatalf("audit verify failed: %d %+v", code, aud)
	}

	code, run := doJSON(t, mux, http.MethodPost, "/api/compliance/v1/verify/run", map[string]any{"tenant_id": "runner-tenant"})
	if code != http.StatusOK || run["passed"] != true {
		t.Fatalf("verify/run failed: %d %+v", code, run)
	}
}
