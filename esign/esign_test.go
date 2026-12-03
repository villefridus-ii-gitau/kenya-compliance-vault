package esign

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/memory"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers"
)

func TestSequentialSigningKICA83BAndSealTamperDetection(t *testing.T) {
	ctx := context.Background()
	st := nosql.NewMemoryStore()
	blobs, _ := memory.NewBlobStore(nil)
	aud := audit.NewLogger(st)
	// Host applications supply OTP/PIN/biometric verification. The test
	// verifier accepts any proof so the sequential signing rules can be tested.
	eng, err := NewEngineWithVerifier(st, blobs, aud, "", nil, nil,
		func(context.Context, SignerChallenge, string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}

	pdf := []byte("%PDF-1.4 Home Care Agreement\n%%EOF")
	sha, size, _ := blobs.Put(ctx, "gck/agree.pdf", pdf)
	doc := &store.Document{
		ID: "doc_agree", TenantID: "gck", OwnerID: "P1", Category: "agreement",
		FileName: "agree.pdf", BlobKey: "gck/agree.pdf", SHA256: sha, SizeBytes: size, CreatedAt: time.Now().UTC(),
	}
	_ = st.SaveDocument(ctx, doc)

	// 1. KICA §83B exclusion blocks wills and negotiable instruments
	if _, err := eng.CreateEnvelope(ctx, CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: doc.ID, Title: "Will", DocumentType: "will_codicil",
		Signers: []store.Signer{{Name: "A", Email: "a@example.ke"}}, CreatedBy: "admin",
	}); !errors.Is(err, ErrKICAExcludedDocument) {
		t.Fatalf("expected ErrKICAExcludedDocument, got %v", err)
	}

	// 2. Sequential 2-signer envelope with SignuDoc field types + OTP sole-control
	env, err := eng.CreateEnvelope(ctx, CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: doc.ID, Title: "Home Care Agreement", DocumentType: "care_agreement",
		RoutingMode: store.RoutingSequential,
		Signers: []store.Signer{
			{ID: "patient", Name: "Jane Wanjiku", Email: "jane@example.ke", Role: "patient", Order: 1, VerificationMethod: "otp"},
			{ID: "admin", Name: "Facility Admin", Email: "admin@gck.co.ke", Role: "admin", Order: 2},
		},
		Fields: []store.SignatureField{
			{ID: "f_sig1", SignerID: "patient", Type: store.FieldSignature, Page: 1, Required: true},
			{ID: "f_chk", SignerID: "patient", Type: store.FieldCheckbox, Page: 1, Required: true},
			{ID: "f_sig2", SignerID: "admin", Type: store.FieldSignature, Page: 1, Required: true},
		},
		CreatedBy: "coord1",
	})
	if err != nil {
		t.Fatal(err)
	}

	sent, err := eng.SendEnvelope(ctx, "gck", env.ID, "coord1")
	if err != nil {
		t.Fatal(err)
	}

	// Out-of-order signer #2 blocked
	if _, err := eng.Sign(ctx, SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "admin", Token: sent.SignerTokens["admin"], SignatureText: "Admin",
	}); !errors.Is(err, ErrOutOfOrderSigner) {
		t.Fatalf("expected ErrOutOfOrderSigner, got %v", err)
	}

	// Signer #1 without OTP verification code blocked
	if _, err := eng.Sign(ctx, SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "patient", Token: sent.SignerTokens["patient"],
		FieldValues: map[string]any{"f_chk": true}, SignatureText: "Jane Wanjiku",
	}); err == nil {
		t.Fatalf("expected OTP sole-control check to fail without verification_code")
	}

	// Signer #1 succeeds
	if _, err := eng.Sign(ctx, SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "patient", Token: sent.SignerTokens["patient"],
		VerificationCode: "482910", FieldValues: map[string]any{"f_chk": true}, SignatureText: "Jane Wanjiku",
	}); err != nil {
		t.Fatalf("signer 1 failed: %v", err)
	}

	// Signer #2 completes and seals envelope under KICA §83P
	completed, err := eng.Sign(ctx, SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "admin", Token: sent.SignerTokens["admin"], SignatureText: "Dr. Kamau",
	})
	if err != nil || completed.Status != store.EnvelopeCompleted || completed.Seal == nil {
		t.Fatalf("expected sealed completed envelope, got err=%v env=%+v", err, completed)
	}

	ver, err := eng.VerifySeal(ctx, "gck", env.ID)
	if err != nil || !ver.Valid || ver.KICACompliant || completed.Seal.KICACompliant {
		t.Fatalf("expected valid KICA §83P seal, got %+v err=%v", ver, err)
	}

	// Tampering with vaulted PDF breaks seal verification!
	_, _, _ = blobs.Put(ctx, "gck/agree.pdf", []byte("%PDF-1.4 TAMPERED\n%%EOF"))
	verTampered, _ := eng.VerifySeal(ctx, "gck", env.ID)
	if verTampered.Valid || verTampered.DocumentMatch {
		t.Fatalf("expected tampered document to invalidate seal, got %+v", verTampered)
	}
}

func TestSignuDocExternalAdapterAndWebhookHMAC(t *testing.T) {
	ctx := context.Background()
	st := nosql.NewMemoryStore()
	aud := audit.NewLogger(st)

	sdMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/envelopes" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sdk_live_abc" || r.Header.Get("Idempotency-Key") == "" {
			t.Error("dispatch is missing authentication or an idempotency key")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var data struct {
			Signers []struct{ Ref string }
			Fields  []struct {
				Signer   string
				Required bool
			}
			Send struct{ PermittedUseConfirmed bool }
		}
		if err := json.Unmarshal([]byte(r.FormValue("data")), &data); err != nil ||
			len(data.Signers) != 1 || data.Signers[0].Ref != "s1" ||
			len(data.Fields) != 1 || data.Fields[0].Signer != "s1" || !data.Fields[0].Required || !data.Send.PermittedUseConfirmed {
			t.Errorf("invalid dispatch data: %+v (%v)", data, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer r.MultipartForm.RemoveAll()
		file, _, err := r.FormFile("file")
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil || string(raw) != "%PDF-1.4" {
			t.Errorf("dispatch file = %q (%v)", raw, err)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sd_ext_999", "status": "sent"})
	}))
	defer sdMock.Close()

	webhookKey := make([]byte, 32)
	secret := "whsec_" + base64.StdEncoding.EncodeToString(webhookKey)
	client := NewSignuDocClient(SignuDocConfig{
		BaseURL:       sdMock.URL,
		APIKey:        "sdk_live_abc",
		WebhookSecret: secret,
	}, st, aud)

	pdf := []byte("%PDF-1.4")
	doc := &store.Document{ID: "doc_1", TenantID: "gck", FileName: "consent.pdf", SHA256: crypto.SHA256Hex(pdf)}
	env, err := client.SendToSignuDoc(ctx, "gck", doc, pdf, "Care Consent", "consent_form",
		[]store.Signer{{ID: "s1", Name: "Jane", Email: "jane@example.ke", Order: 1}},
		[]store.SignatureField{{Type: store.FieldSignature, SignerID: "s1", Page: 1, Width: 0.2, Height: 0.1}},
		"admin")
	if err != nil {
		t.Fatal(err)
	}
	if env.ExternalID != "sd_ext_999" {
		t.Fatalf("unexpected dispatch: %+v", env)
	}

	whBody := []byte(`{"type":"envelope.completed","timestamp":"2026-11-20T09:00:00Z","data":{"envelope":{"id":"sd_ext_999","signers":[{"ref":"s1","status":"signed","signedAt":"2026-11-20T08:59:00Z"}]}}}`)
	signed := func(body []byte, at time.Time) http.Header {
		return signTestDelivery(webhookKey, "msg_signudoc_test", body, at)
	}
	headers := signed(whBody, time.Now())
	if _, err := client.VerifyAndIngestWebhookDelivery(ctx, headers, []byte("{}")); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("changed delivery should fail signature verification: %v", err)
	}
	if _, err := client.VerifyAndIngestWebhookDelivery(ctx, signed(whBody, time.Now().Add(-6*time.Minute)), whBody); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("stale delivery should fail timestamp verification: %v", err)
	}
	updated, err := client.VerifyAndIngestWebhookDelivery(ctx, headers, whBody)
	if err != nil || updated.Status != store.EnvelopeCompleted || updated.Signers[0].Status != store.SignerSigned {
		t.Fatalf("webhook ingest failed: err=%v updated=%+v", err, updated)
	}
	if repeated, err := client.VerifyAndIngestWebhookDelivery(ctx, headers, whBody); err != nil || repeated.Revision != updated.Revision {
		t.Fatalf("repeated delivery changed state: %+v (%v)", repeated, err)
	}
	testBody := []byte(`{"type":"webhook.test"}`)
	if env, err := client.VerifyAndIngestWebhookDelivery(ctx, signed(testBody, time.Now()), testBody); env != nil || err != nil {
		t.Fatalf("signudoc webhook.test = %+v (%v)", env, err)
	}
}

func signTestDelivery(key []byte, id string, body []byte, at time.Time) http.Header {
	timestamp := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, id+"."+timestamp+".")
	_, _ = mac.Write(body)
	headers := make(http.Header)
	headers.Set("Webhook-Id", id)
	headers.Set("Webhook-Timestamp", timestamp)
	headers.Set("Webhook-Signature", "v1,invalid v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return headers
}

func TestStandardWebhookOutboxBindsDeliveryIDToContent(t *testing.T) {
	ctx := t.Context()
	st, err := sqlstore.OpenContext(ctx, sqlstore.DialectSQLite, ":memory:", sqlstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	env := &store.Envelope{ID: "env_1", TenantID: "gck", ExternalProvider: "signudoc", ExternalID: "ext_1", Status: store.EnvelopeSent}
	if err := st.SaveEnvelope(ctx, env); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	client := NewSignuDocClient(SignuDocConfig{WebhookSecret: "whsec_" + base64.StdEncoding.EncodeToString(key)}, st, audit.NewLogger(st))
	deliver := func(body []byte) (*store.Envelope, string, error) {
		return client.VerifyAndEnqueueWebhookDelivery(ctx, signTestDelivery(key, "msg_1", body, time.Now()), body)
	}
	viewed := []byte(`{"type":"envelope.viewed","data":{"envelope":{"id":"ext_1"}}}`)
	updated, jobID, err := deliver(viewed)
	if err != nil || jobID == "" || updated.Status != store.EnvelopeInProgress {
		t.Fatalf("first delivery: %+v %q %v", updated, jobID, err)
	}
	replay, repeatedID, err := deliver(viewed)
	if err != nil || repeatedID != jobID || replay.Revision != updated.Revision {
		t.Fatalf("replay: %+v %q %v", replay, repeatedID, err)
	}
	completed := []byte(`{"type":"envelope.completed","data":{"envelope":{"id":"ext_1"}}}`)
	if _, _, err := deliver(completed); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("changed delivery was not rejected: %v", err)
	}
	current, err := st.GetEnvelope(ctx, env.TenantID, env.ID)
	if err != nil || current.Status != updated.Status || current.Revision != updated.Revision {
		t.Fatalf("changed delivery mutated the envelope: %+v %v", current, err)
	}
}
