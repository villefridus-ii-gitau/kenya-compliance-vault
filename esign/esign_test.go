package esign

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mwangigitau/kenya-compliance-vault/audit"
	"github.com/mwangigitau/kenya-compliance-vault/crypto"
	"github.com/mwangigitau/kenya-compliance-vault/storage/memory"
	"github.com/mwangigitau/kenya-compliance-vault/store"
	"github.com/mwangigitau/kenya-compliance-vault/store/nosql"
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
	if err != nil || !ver.Valid || !ver.KICACompliant {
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

	var seenAuth, seenIdem string
	sdMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/envelopes" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		seenAuth = r.Header.Get("Authorization")
		seenIdem = r.Header.Get("Idempotency-Key")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sd_ext_999", "status": "sent"})
	}))
	defer sdMock.Close()

	secret := "whsec_test_123"
	client := NewSignuDocClient(SignuDocConfig{
		BaseURL:       sdMock.URL,
		APIKey:        "sdk_live_abc",
		WebhookSecret: secret,
	}, st, aud)

	pdf := []byte("%PDF-1.4")
	doc := &store.Document{ID: "doc_1", TenantID: "gck", FileName: "consent.pdf", SHA256: crypto.SHA256Hex(pdf)}
	env, err := client.SendToSignuDoc(ctx, "gck", doc, pdf, "Care Consent", "consent_form",
		[]store.Signer{{ID: "s1", Name: "Jane", Email: "jane@example.ke", Order: 1}}, nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if seenAuth != "Bearer sdk_live_abc" || seenIdem == "" || env.ExternalID != "sd_ext_999" {
		t.Fatalf("unexpected SignuDoc dispatch: auth=%q idem=%q env=%+v", seenAuth, seenIdem, env)
	}

	whBody := []byte(`{"event":"envelope.completed","envelope_id":"sd_ext_999"}`)
	if _, err := client.VerifyAndIngestWebhook(ctx, "sha256=bad", whBody); !errors.Is(err, ErrInvalidWebhookSignature) {
		t.Fatalf("expected ErrInvalidWebhookSignature, got %v", err)
	}
	sig := "sha256=" + crypto.SignWebhookHMAC(secret, whBody)
	updated, err := client.VerifyAndIngestWebhook(ctx, sig, whBody)
	if err != nil || updated.Status != store.EnvelopeCompleted {
		t.Fatalf("webhook ingest failed: err=%v updated=%+v", err, updated)
	}
	if !strings.Contains(updated.ExternalProvider, "signudoc") {
		t.Fatalf("expected signudoc provider, got %s", updated.ExternalProvider)
	}
}
