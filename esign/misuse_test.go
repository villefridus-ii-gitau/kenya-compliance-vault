package esign

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/memory"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
)

func newMisuseEngine(t *testing.T) (*Engine, store.Store) {
	t.Helper()
	st := nosql.NewMemoryStore()
	blobs, err := memory.NewBlobStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngineWithVerifier(st, blobs, audit.NewLogger(st), "", nil, nil,
		func(context.Context, SignerChallenge, string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return eng, st
}

func TestNewEngineRejectsMisconfiguredKeysAndStores(t *testing.T) {
	st := nosql.NewMemoryStore()
	blobs, _ := memory.NewBlobStore(nil)
	if _, err := NewEngine(nil, blobs, nil, "", nil, nil); err == nil {
		t.Fatal("nil store must be rejected")
	}
	if _, err := NewEngine(st, nil, nil, "", nil, nil); err == nil {
		t.Fatal("nil blob store must be rejected")
	}
	if _, err := NewEngine(st, blobs, nil, "", nil, ed25519.PrivateKey{1, 2}); !errors.Is(err, crypto.ErrInvalidSigningKey) {
		t.Fatalf("expected ErrInvalidSigningKey for malformed private key, got %v", err)
	}
	if _, err := NewEngine(st, blobs, nil, "", nil, []byte("short")); !errors.Is(err, crypto.ErrInvalidSigningKey) {
		t.Fatalf("expected ErrInvalidSigningKey, got %v", err)
	}
	pubOnly, _, _ := crypto.GenerateSigningKeyPair()
	if _, err := NewEngine(st, blobs, nil, "", pubOnly, nil); err == nil {
		t.Fatal("public key without private key must be rejected")
	}
	_, priv, _ := crypto.GenerateSigningKeyPair()
	otherPub, _, _ := crypto.GenerateSigningKeyPair()
	if _, err := NewEngine(st, blobs, nil, "", otherPub, priv); !errors.Is(err, crypto.ErrInvalidSigningKey) {
		t.Fatalf("expected mismatch error, got %v", err)
	}
	if _, err := NewEngine(st, blobs, nil, "", nil, priv); err != nil {
		t.Fatalf("private key should derive public key: %v", err)
	}
}

func TestCreateEnvelopeNormalizesEnumsAndBlocksExclusionVariants(t *testing.T) {
	eng, st := newMisuseEngine(t)
	ctx := context.Background()
	if err := st.SaveDocument(ctx, &store.Document{ID: "doc", TenantID: "gck", FileName: "a.pdf", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	for _, docType := range []string{"Will Codicil", "WILL-CODICIL", "  title   deed ", "Last Will and Testament", "Cheque"} {
		_, err := eng.CreateEnvelope(ctx, CreateEnvelopeRequest{
			TenantID: "gck", DocumentID: "doc", Title: "x", DocumentType: docType,
			Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}},
		})
		if !errors.Is(err, ErrKICAExcludedDocument) {
			t.Errorf("exclusion variant %q was not blocked: %v", docType, err)
		}
	}

	env, err := eng.CreateEnvelope(ctx, CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: "doc", Title: "Care Agreement", DocumentType: "care_agreement",
		RoutingMode: "SEQ",
		Signers: []store.Signer{{
			ID: "s1", Name: "A", Email: "a@example.ke", VerificationMethod: " OTP ",
		}},
		Fields: []store.SignatureField{{ID: "f1", SignerID: "s1", Type: "Sig", Required: true}},
	})
	if err != nil {
		t.Fatalf("valid aliases rejected: %v", err)
	}
	if env.RoutingMode != store.RoutingSequential || env.Signers[0].VerificationMethod != "otp" || env.Fields[0].Type != store.FieldSignature {
		t.Fatalf("aliases not normalized: %+v", env)
	}

	for _, bad := range []struct {
		name string
		req  CreateEnvelopeRequest
	}{
		{"bad verification method", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke", VerificationMethod: "otpp"}}}},
		{"bad email", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", Signers: []store.Signer{{ID: "s1", Name: "A", Email: "not-an-email"}}}},
		{"bad routing", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", RoutingMode: "paralel", Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}}}},
		{"negative expiry", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", ExpiresDays: -3, Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}}}},
	} {
		if _, err := eng.CreateEnvelope(ctx, bad.req); err == nil {
			t.Errorf("%s was silently accepted", bad.name)
		} else if strings.Contains(bad.name, "verification") && !strings.Contains(err.Error(), "otp") {
			t.Errorf("expected a helpful suggestion for verification method: %v", err)
		}
	}
}

func TestSendEnvelopeWithNoSignersDoesNotPanic(t *testing.T) {
	eng, st := newMisuseEngine(t)
	ctx := context.Background()
	if err := st.SaveEnvelope(ctx, &store.Envelope{ID: "empty", TenantID: "gck", Status: store.EnvelopeDraft}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SendEnvelope(ctx, "gck", "empty", "admin"); err == nil || !strings.Contains(err.Error(), "no signers") {
		t.Fatalf("expected a clear no-signers error, got %v", err)
	}
}

func TestWebhookRejectsUnknownEventsAndSigners(t *testing.T) {
	eng, st := newMisuseEngine(t)
	ctx := context.Background()
	secret := "legacy_misuse_secret"
	client := NewSignuDocClient(SignuDocConfig{WebhookSecret: secret}, st, audit.NewLogger(st))
	if err := st.SaveEnvelope(ctx, &store.Envelope{
		ID: "env1", TenantID: "gck", ExternalID: "sd1", Status: store.EnvelopeSent,
		ExternalProvider: "signudoc",
		Signers:          []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []struct {
		body string
		want string
	}{
		{`{"event":"envelope.bogus","envelope_id":"sd1"}`, "webhook event"},
		{`{"event":"signer.signed","envelope_id":"sd1","signer_id":"unknown"}`, "unknown signer"},
	} {
		body := []byte(ev.body)
		_, err := client.VerifyAndIngestWebhook(ctx, "sha256="+crypto.SignWebhookHMAC(secret, body), body)
		if err == nil || !strings.Contains(err.Error(), ev.want) {
			t.Errorf("expected %q error for %s, got %v", ev.want, ev.body, err)
		}
	}
	// A malformed external URL is rejected before any network call.
	if _, err := NewSignuDocClient(SignuDocConfig{BaseURL: "sign.hospital.co.ke"}, st, nil).SendToSignuDoc(
		ctx, "gck", &store.Document{}, nil, "t", "consent_form", nil, nil, "a"); err == nil {
		t.Fatal("expected relative BaseURL to be rejected")
	}
	_ = eng
}
