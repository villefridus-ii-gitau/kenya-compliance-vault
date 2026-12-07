package esign

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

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
		{"bad verification method", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", DocumentType: "agreement", Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke", VerificationMethod: "otpp"}}}},
		{"bad email", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", DocumentType: "agreement", Signers: []store.Signer{{ID: "s1", Name: "A", Email: "not-an-email"}}}},
		{"bad routing", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", DocumentType: "agreement", RoutingMode: "paralel", Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}}}},
		{"negative expiry", CreateEnvelopeRequest{TenantID: "gck", DocumentID: "doc", Title: "x", DocumentType: "agreement", ExpiresDays: -3, Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}}}},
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

func TestKICAExclusionBlocksPluralsAndRephrasings(t *testing.T) {
	eng, st := newMisuseEngine(t)
	ctx := context.Background()
	if err := st.SaveDocument(ctx, &store.Document{ID: "doc", TenantID: "gck", FileName: "a.pdf", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	for _, docType := range []string{"wills", "codicils", "promissory_notes", "deed_of_title", "last will & testament", "testamentary_will", "bill_of_exchanges"} {
		if _, err := eng.CreateEnvelope(ctx, CreateEnvelopeRequest{
			TenantID: "gck", DocumentID: "doc", Title: "x", DocumentType: docType,
			Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}},
		}); !errors.Is(err, ErrKICAExcludedDocument) {
			t.Errorf("document_type %q must be KICA-blocked, got %v", docType, err)
		}
	}
	if _, err := eng.CreateEnvelope(ctx, CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: "doc", Title: "x",
		Signers: []store.Signer{{ID: "s1", Name: "A", Email: "a@example.ke"}},
	}); err == nil {
		t.Fatal("empty document_type must be rejected")
	}
	if kicaExcluded("care_agreement"); false {
		t.Fatal("unreachable")
	}
	if excluded, _ := kicaExcluded("care_agreement"); excluded {
		t.Fatal("care_agreement must not be excluded")
	}
}

func TestSignRejectsMistypedAndUnassignedFieldValues(t *testing.T) {
	eng, st := newMisuseEngine(t)
	ctx := context.Background()
	if err := st.SaveDocument(ctx, &store.Document{ID: "doc", TenantID: "gck", FileName: "a.pdf", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	env, err := eng.CreateEnvelope(ctx, CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: "doc", Title: "Form", DocumentType: "consent_form",
		// Second pending signer keeps the envelope in-progress at s1's
		// signature, so no document blob is needed for sealing.
		Signers: []store.Signer{
			{ID: "s1", Name: "A", Email: "a@example.ke", Order: 1},
			{ID: "s2", Name: "B", Email: "b@example.ke", Order: 2},
		},
		Fields: []store.SignatureField{
			{ID: "amt", SignerID: "s1", Type: store.FieldNumber, Required: true},
			{ID: "choice", SignerID: "s1", Type: store.FieldDropdown, Required: true, Options: []string{"yes", "no"}},
			{ID: "sig", SignerID: "s1", Type: store.FieldSignature, Required: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sent, err := eng.SendEnvelope(ctx, "gck", env.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	tok := sent.SignerTokens["s1"]
	sign := func(values map[string]any) error {
		_, err := eng.Sign(ctx, SignRequest{TenantID: "gck", EnvelopeID: env.ID, SignerID: "s1", Token: tok, FieldValues: values})
		return err
	}
	if err := sign(map[string]any{"amt": "banana", "choice": "yes", "sig": "A"}); err == nil {
		t.Fatal("non-numeric number field must be rejected")
	}
	if err := sign(map[string]any{"amt": 42, "choice": "maybe", "sig": "A"}); err == nil {
		t.Fatal("non-option dropdown value must be rejected")
	}
	if err := sign(map[string]any{"amt": 42, "choice": "yes", "sig": "A", "typo_field": 1}); err == nil {
		t.Fatal("unknown field_values key must be rejected")
	}
	if err := sign(map[string]any{"amt": 42, "choice": "YES", "sig": "A"}); err != nil {
		t.Fatalf("valid typed values must sign: %v", err)
	}
}

func TestNativeEnvelopeRejectsDuplicateOrderEmailAndBadGeometry(t *testing.T) {
	eng, st := newMisuseEngine(t)
	ctx := context.Background()
	if err := st.SaveDocument(ctx, &store.Document{ID: "doc", TenantID: "gck", FileName: "a.pdf", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	base := CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: "doc", Title: "x", DocumentType: "agreement",
		Signers: []store.Signer{
			{ID: "s1", Name: "A", Email: "a@example.ke", Order: 1},
			{ID: "s2", Name: "B", Email: "b@example.ke", Order: 1},
		},
	}
	if _, err := eng.CreateEnvelope(ctx, base); err == nil {
		t.Fatal("duplicate sequential order must be rejected")
	}
	base.Signers[1].Order = 2
	base.Signers[1].Email = "A@EXAMPLE.KE"
	if _, err := eng.CreateEnvelope(ctx, base); err == nil {
		t.Fatal("duplicate signer email must be rejected")
	}
	base.Signers[1].Email = "b@example.ke"
	base.Fields = []store.SignatureField{{ID: "f1", SignerID: "s1", Type: store.FieldSignature, Page: -99}}
	if _, err := eng.CreateEnvelope(ctx, base); err == nil {
		t.Fatal("negative page must be rejected")
	}
}

func TestWebhookStateMachineRejectsOutOfOrderAndBareCompletion(t *testing.T) {
	st := nosql.NewMemoryStore()
	ctx := context.Background()
	past := time.Now().UTC().Add(time.Hour)
	env := &store.Envelope{
		ID: "env1", TenantID: "gck", Status: store.EnvelopeSent, ExternalProvider: "signudoc", ExternalID: "sd1",
		ExpiresAt: &past,
		Signers: []store.Signer{
			{ID: "s1", Order: 1, Status: store.SignerPending},
			{ID: "s2", Order: 2, Status: store.SignerPending},
		},
	}
	if err := st.SaveEnvelope(ctx, env); err != nil {
		t.Fatal(err)
	}
	apply := func(evType, signer string, snapshot []signuDocSignerState) error {
		_, err := applyWebhook(ctx, st, env, &webhookDelivery{
			event:    SignuDocWebhookEvent{Event: evType, EnvelopeID: "sd1", SignerID: signer, Timestamp: time.Now().UTC().Format(time.RFC3339Nano)},
			snapshot: snapshot,
		})
		return err
	}
	if err := apply("signer.signed", "s2", nil); err == nil {
		t.Fatal("s2 signing before s1 must be rejected")
	}
	if err := apply("envelope.completed", "", nil); err == nil {
		t.Fatal("bare envelope.completed without signatures must be rejected")
	}
	if err := apply("signer.signed", "s1", nil); err != nil {
		t.Fatalf("in-order signed must apply: %v", err)
	}
	if err := apply("signer.signed", "s2", nil); err != nil {
		t.Fatalf("second signer after first must apply: %v", err)
	}
	if err := apply("envelope.completed", "", nil); err != nil {
		t.Fatalf("completion after all signed must apply: %v", err)
	}
	if env.Status != store.EnvelopeCompleted {
		t.Fatalf("envelope must be completed, got %q", env.Status)
	}
}

func TestEngineAcceptsHexAndBase64SigningKeys(t *testing.T) {
	st := nosql.NewMemoryStore()
	blobs, _ := memory.NewBlobStore(nil)
	pub, priv, err := crypto.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	hexPub := ed25519.PublicKey([]byte(hex.EncodeToString(pub)))
	hexPriv := ed25519.PrivateKey([]byte(hex.EncodeToString(priv.Seed())))
	eng, err := NewEngine(st, blobs, nil, "test", hexPub, hexPriv)
	if err != nil {
		t.Fatalf("hex seed/pubkey must be accepted: %v", err)
	}
	if !bytes.Equal(eng.pubKey, pub) {
		t.Fatal("hex pubkey not decoded to the raw key")
	}
	// Raw key still wins over hex reinterpretation.
	eng2, err := NewEngine(st, blobs, nil, "test", pub, priv)
	if err != nil || !bytes.Equal(eng2.pubKey, pub) {
		t.Fatalf("raw keys must keep working: %v", err)
	}
}
