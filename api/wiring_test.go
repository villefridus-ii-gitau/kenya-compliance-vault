package api_test

import (
	"bytes"
	"context"
	stdsql "database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/api"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/decision"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/odpc"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/redaction"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
)

func wiredServer(t *testing.T) (http.Handler, *vault.ComplianceVault, api.MountOptions, func()) {
	t.Helper()
	db, err := stdsql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	st, err := sqlstore.NewFromStdDB(db, sqlstore.Options{Dialect: sqlstore.DialectSQLite, TablePrefix: "kcv_"})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := decision.NewEvidenceGate("documents", "consent", "dpia")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := decision.New(gate)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.GenerateAESKey()
	if err != nil {
		t.Fatal(err)
	}
	tokenizer, err := redaction.NewTokenizer(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(vault.Config{
		Store: st, AutoMigrate: true,
		SignuDoc: &esign.SignuDocConfig{BaseURL: "http://127.0.0.1:1", APIKey: "test", WebhookSecret: "wh_secret_test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := api.MountOptions{
		DecisionEngine: engine, OutboxStore: st, Tokenizer: tokenizer,
		ResolveTransferEvidence: func(ctx context.Context, req odpc.EvaluateTransferRequest) ([]decision.Attestation, error) {
			var evidence []decision.Attestation
			if req.ConsentID != "" {
				rec, err := st.GetConsent(ctx, req.TenantID, req.ConsentID)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, err
				}
				if err == nil && rec.SubjectID == req.SubjectID && rec.Status == store.ConsentGranted && rec.Purpose == "cross_border_transfer" {
					evidence = append(evidence, decision.Attestation{
						Kind: "consent", TenantID: req.TenantID, SubjectID: rec.SubjectID, Issuer: "vault", Reference: rec.ID, Valid: true, CollectedAt: time.Now().UTC(),
					})
				}
			}
			if req.DPIAID == "d-1" && req.TenantID == "gck" && req.SubjectID == "P10023" {
				evidence = append(evidence, decision.Attestation{
					Kind: "dpia", TenantID: "gck", SubjectID: "P10023", Issuer: "test-reviewed-dpias", Reference: "d-1", Valid: true, CollectedAt: time.Now().UTC(),
				})
			}
			return evidence, nil
		},
	}
	mux := http.NewServeMux()
	if _, err := api.Mount(mux, v, opts); err != nil {
		t.Fatal(err)
	}
	return mux, v, opts, func() { _ = v.Close() }
}

func withTestIdentity(handler http.Handler, actor string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(api.WithIdentity(r.Context(), "gck", actor)))
	})
}

func TestRedactEndpointTokenizeAndRestoreThroughAPI(t *testing.T) {
	mux, _, _, closeFn := wiredServer(t)
	defer closeFn()
	url := "/v1/redact"
	admin := withTestIdentity(mux, "admin")

	code, tokenized := doJSON(t, admin, http.MethodPost, url, map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "outbound-screening",
		"text": "call 0712345678 or jane@example.co.ke", "tokenize": true,
	})
	if code != http.StatusOK || tokenized["handle"] == nil {
		t.Fatalf("tokenize: %d %+v", code, tokenized)
	}
	text, _ := tokenized["tokenized_text"].(string)
	if bytes.Contains([]byte(text), []byte("0712345678")) || bytes.Contains([]byte(text), []byte("jane@example")) {
		t.Fatalf("raw PII leaked into tokenized response: %s", text)
	}
	handle, _ := tokenized["handle"].(string)

	code, _ = doJSON(t, mux, http.MethodPost, url, map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "outbound-screening",
		"text": text, "restore": true, "handle": handle,
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("body identity must not authorize restoration, got %d", code)
	}

	code, _ = doJSON(t, withTestIdentity(mux, "other"), http.MethodPost, url, map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "outbound-screening",
		"text": text, "restore": true, "handle": handle,
	})
	if code != http.StatusForbidden {
		t.Fatalf("wrong actor should be forbidden, got %d", code)
	}

	code, restored := doJSON(t, admin, http.MethodPost, url, map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "outbound-screening",
		"text": text, "restore": true, "handle": handle,
	})
	if code != http.StatusOK || restored["restored_text"] != "call 0712345678 or jane@example.co.ke" {
		t.Fatalf("restore: %d %+v", code, restored)
	}

	// The same handle cannot be replayed.
	code, _ = doJSON(t, admin, http.MethodPost, url, map[string]any{
		"tenant_id": "gck", "actor_id": "admin", "operation_id": "outbound-screening",
		"text": text, "restore": true, "handle": handle,
	})
	if code != http.StatusForbidden {
		t.Fatalf("replayed handle should be forbidden, got %d", code)
	}
}

func TestTransferEndpointUsesDecisionEngine(t *testing.T) {
	mux, _, _, closeFn := wiredServer(t)
	defer closeFn()
	base := map[string]any{
		"tenant_id": "gck", "subject_id": "P10023", "destination_country": "US",
		"recipient_name": "Cloud", "sensitive_data": false,
		"mechanism": "adequate_safeguards", "safeguards_reference": "safeguards-1",
		"consent_id": "c-1", "dpia_id": "d-1",
	}

	missing := map[string]any{}
	for k, v := range base {
		missing[k] = v
	}
	delete(missing, "consent_id")
	delete(missing, "dpia_id")
	code, denied := doJSON(t, mux, http.MethodPost, "/v1/transfers/evaluate", missing)
	if code != http.StatusUnprocessableEntity || denied["decision"] == nil {
		t.Fatalf("expected decision denial, got %d %+v", code, denied)
	}
	verdict, _ := denied["decision"].(map[string]any)
	if verdict["outcome"] != "DENIED" {
		t.Fatalf("unexpected verdict: %+v", verdict)
	}

	code, denied = doJSON(t, mux, http.MethodPost, "/v1/transfers/evaluate", base)
	if code != http.StatusUnprocessableEntity || denied["decision"] == nil {
		t.Fatalf("unverified consent was accepted: %d %+v", code, denied)
	}
	code, consent := doJSON(t, mux, http.MethodPost, "/v1/consents", map[string]any{
		"tenant_id": "gck", "subject_id": "P10023", "purpose": "cross_border_transfer", "policy_version": "2026.1",
	})
	if code != http.StatusCreated {
		t.Fatalf("grant consent: %d", code)
	}
	base["consent_id"] = consent["id"]
	code, allowed := doJSON(t, mux, http.MethodPost, "/v1/transfers/evaluate", base)
	if code != http.StatusOK {
		t.Fatalf("expected transfer approval, got %d %+v", code, allowed)
	}
	if allowed["transfer"] == nil || allowed["decision"] == nil {
		t.Fatalf("transfer record missing from response: %+v", allowed)
	}
}

func TestSignuDocWebhookEnqueuesDurableFollowUp(t *testing.T) {
	secret := "wh_secret_test"
	sdServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ext_env_wired"})
	}))
	defer sdServer.Close()

	db, err := stdsql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	st, err := sqlstore.NewFromStdDB(db, sqlstore.Options{Dialect: sqlstore.DialectSQLite, TablePrefix: "kcv_"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(vault.Config{
		Store: st, AutoMigrate: true,
		SignuDoc: &esign.SignuDocConfig{BaseURL: sdServer.URL, APIKey: "test", WebhookSecret: secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	mux := http.NewServeMux()
	if _, err := api.Mount(mux, v, api.MountOptions{OutboxStore: st}); err != nil {
		t.Fatal(err)
	}
	// Create a document and dispatch it so the external envelope exists.
	code, docResp := doJSON(t, mux, http.MethodPost, "/v1/documents", map[string]any{
		"tenant_id": "gck", "file_name": "agreement.pdf", "data_base64": "JVBERi0xLjQ=",
	})
	if code != http.StatusCreated {
		t.Fatalf("upload: %d %+v", code, docResp)
	}
	docID, _ := docResp["id"].(string)
	stored, err := v.Store.GetDocument(t.Context(), "gck", docID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.SignuDoc.SendToSignuDoc(t.Context(), "gck", stored, []byte("%PDF-1.4"), "Wired", "contract",
		[]store.Signer{{ID: "s1", Name: "Signer", Email: "s@example.ke", Order: 1}},
		[]store.SignatureField{{Type: store.FieldSignature, SignerID: "s1", Page: 1, Width: 0.2, Height: 0.1}}, "coord"); err != nil {
		t.Fatal(err)
	}

	// Signer signs before completion (bare completed is not evidence).
	signedBody, _ := json.Marshal(map[string]any{"event": "signer.signed", "envelope_id": "ext_env_wired", "signer_id": "s1"})
	signedReq := httptest.NewRequest(http.MethodPost, "/v1/webhooks/signudoc", bytes.NewReader(signedBody))
	signedReq.Header.Set("X-SignuDoc-Signature", "sha256="+crypto.SignWebhookHMAC(secret, signedBody))
	signedRec := httptest.NewRecorder()
	mux.ServeHTTP(signedRec, signedReq)
	if signedRec.Code != http.StatusOK {
		t.Fatalf("signer.signed webhook: %d %s", signedRec.Code, signedRec.Body.String())
	}
	body, _ := json.Marshal(map[string]any{"event": "envelope.completed", "envelope_id": "ext_env_wired"})
	if _, err := db.ExecContext(t.Context(), "CREATE TRIGGER reject_job BEFORE INSERT ON kcv_outbox BEGIN SELECT RAISE(ABORT, 'test write failed'); END"); err != nil {
		t.Fatal(err)
	}
	rejected := httptest.NewRequest(http.MethodPost, "/v1/webhooks/signudoc", bytes.NewReader(body))
	rejected.Header.Set("X-SignuDoc-Signature", "sha256="+crypto.SignWebhookHMAC(secret, body))
	rejectedRec := httptest.NewRecorder()
	mux.ServeHTTP(rejectedRec, rejected)
	if rejectedRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("outbox failure: %d %s", rejectedRec.Code, rejectedRec.Body.String())
	}
	env, err := v.Store.GetEnvelopeByExternalID(t.Context(), "ext_env_wired")
	if err != nil || env.Status != store.EnvelopeInProgress {
		t.Fatalf("enqueue failure committed the envelope transition: %+v %v", env, err)
	}
	if _, err := db.ExecContext(t.Context(), "DROP TRIGGER reject_job"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/webhooks/signudoc", bytes.NewReader(body))
	req.Header.Set("X-SignuDoc-Signature", "sha256="+crypto.SignWebhookHMAC(secret, body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("webhook: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["outbox_job_id"] == nil {
		t.Fatalf("no durable follow-up job in response: %+v", out)
	}

	jobs, err := st.ClaimOutbox(t.Context(), "gck", time.Now().UTC(), time.Minute, 10)
	if err != nil || len(jobs) != 2 || jobs[0].Kind != "esign.webhook.followup" {
		t.Fatalf("durable job missing: jobs=%d err=%v", len(jobs), err)
	}

	// A retried webhook must be deduplicated by body-derived idempotency key.
	req2 := httptest.NewRequest(http.MethodPost, "/v1/webhooks/signudoc", bytes.NewReader(body))
	req2.Header.Set("X-SignuDoc-Signature", "sha256="+crypto.SignWebhookHMAC(secret, body))
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("retried webhook: %d %s", rec2.Code, rec2.Body.String())
	}
	var replay map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &replay); err != nil || replay["outbox_job_id"] != out["outbox_job_id"] {
		t.Fatalf("retry returned a different job: %+v %v", replay, err)
	}
	duplicate, err := st.ClaimOutbox(t.Context(), "gck", time.Now().UTC(), time.Minute, 10)
	if err != nil || len(duplicate) != 0 {
		t.Fatalf("retried webhook enqueued a duplicate job: %d, err=%v", len(duplicate), err)
	}
}
