// Command esign_workflow demonstrates sequential multi-signer signing (Patient ->
// Caregiver -> Facility Admin), KICA §83B statutory exclusion blocking, KICA §83P
// Ed25519 seal verification, and NYLLON-SOFTWARE/SignuDoc API + webhook integration.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	sdk "github.com/villefridus-ii-gitau/kenya-compliance-vault/sdk/go"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
)

func main() {
	ctx := context.Background()

	// Mock external NYLLON-SOFTWARE/SignuDoc server
	sdMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sd_env_2026_01", "status": "sent"})
	}))
	defer sdMock.Close()

	whSecret := "legacy_demo_webhook_secret"
	demoProof, err := crypto.RandomToken(8)
	if err != nil {
		log.Fatal(err)
	}
	var challenge esign.SignerChallenge
	v, err := sdk.NewVault(sdk.Config{
		// The example uses an in-process proof. The host application supplies
		// its own verifier and securely delivers proof to the signer.
		VerifySigner: func(_ context.Context, received esign.SignerChallenge, proof string) error {
			if received != challenge || subtle.ConstantTimeCompare([]byte(proof), []byte(demoProof)) != 1 {
				return esign.ErrSignerVerificationFailed
			}
			return nil
		},
		SignuDoc: &esign.SignuDocConfig{
			BaseURL:       sdMock.URL,
			APIKey:        "sdk_demo_key",
			WebhookSecret: whSecret,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	pdf := []byte("%PDF-1.4\nGoval Care Contract\n%%EOF")
	doc, err := v.UploadDocument(ctx, vault.UploadDocumentRequest{
		TenantID: "gck", OwnerID: "P10023", Category: "care_agreement",
		FileName: "care_plan_contract.pdf", Data: pdf,
	})
	if err != nil {
		log.Fatal(err)
	}

	// 1. KICA §83B blocks excluded document types (title deeds, wills, cheques)
	if _, err := v.ESign.CreateEnvelope(ctx, esign.CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: doc.ID, Title: "Title Deed", DocumentType: "document_of_title",
		Signers: []store.Signer{{Name: "A", Email: "a@example.ke"}}, CreatedBy: "admin",
	}); errors.Is(err, sdk.ErrKICAExcludedDocument) {
		fmt.Printf("1. KICA §83B blocked excluded document: %v\n", err)
	}

	// 2. Sequential 3-party agreement
	env, err := v.ESign.CreateEnvelope(ctx, esign.CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: doc.ID, Title: "Tri-Party Care Agreement", DocumentType: "care_agreement",
		RoutingMode: store.RoutingSequential,
		Signers: []store.Signer{
			{ID: "patient", Name: "Jane Wanjiku", Email: "jane@example.ke", Role: "patient", Order: 1, VerificationMethod: "otp"},
			{ID: "caregiver", Name: "Grace Mutua", Email: "grace@gck.co.ke", Role: "caregiver", Order: 2},
			{ID: "admin", Name: "Facility Admin", Email: "admin@gck.co.ke", Role: "admin", Order: 3},
		},
		Fields: []store.SignatureField{
			{ID: "sig_p", SignerID: "patient", Type: store.FieldSignature, Page: 1, Required: true},
			{ID: "chk_p", SignerID: "patient", Type: store.FieldCheckbox, Page: 1, Required: true},
			{ID: "sig_c", SignerID: "caregiver", Type: store.FieldSignature, Page: 1, Required: true},
			{ID: "sig_a", SignerID: "admin", Type: store.FieldSignature, Page: 1, Required: true},
		},
		CreatedBy: "coord1",
	})
	if err != nil {
		log.Fatal(err)
	}

	challenge = esign.SignerChallenge{TenantID: "gck", EnvelopeID: env.ID, SignerID: "patient", Method: "otp"}
	sent, err := v.ESign.SendEnvelope(ctx, "gck", env.ID, "coord1")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := v.ESign.Sign(ctx, esign.SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "patient", Token: sent.SignerTokens["patient"],
		VerificationCode: demoProof, FieldValues: map[string]any{"chk_p": true}, SignatureText: "Jane Wanjiku",
	}); err != nil {
		log.Fatal(err)
	}
	if _, err := v.ESign.Sign(ctx, esign.SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "caregiver", Token: sent.SignerTokens["caregiver"], SignatureText: "Grace Mutua",
	}); err != nil {
		log.Fatal(err)
	}
	done, err := v.ESign.Sign(ctx, esign.SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "admin", Token: sent.SignerTokens["admin"], SignatureText: "Dr. Kamau",
	})
	if err != nil {
		log.Fatal(err)
	}
	verified, err := v.ESign.VerifySeal(ctx, "gck", env.ID)
	if err != nil {
		log.Fatal(err)
	}
	if !verified.Valid {
		log.Fatal(verified.Reason)
	}
	fmt.Printf("2. Native envelope %s status=%s algorithm=%s valid=%v\n",
		done.ID, done.Status, done.Seal.Algorithm, verified.Valid)

	// 3. External NYLLON-SOFTWARE/SignuDoc dispatch + signed webhook ingest
	extEnv, err := v.SignuDoc.SendToSignuDoc(ctx, "gck", doc, pdf, "External SignuDoc Agreement", "care_agreement",
		[]store.Signer{{ID: "s1", Name: "Jane", Email: "jane@example.ke", Order: 1}},
		[]store.SignatureField{{Type: store.FieldSignature, SignerID: "s1", Page: 1, Width: 0.2, Height: 0.1}},
		"coord1")
	if err != nil {
		log.Fatal(err)
	}
	// SignuDoc reports each signer signing, then envelope completion; the
	// vault rejects a bare completed event with no signatures behind it.
	sendWebhook := func(body []byte) (*store.Envelope, error) {
		sig := "sha256=" + crypto.SignWebhookHMAC(whSecret, body)
		return v.SignuDoc.VerifyAndIngestWebhook(ctx, sig, body)
	}
	if _, err := sendWebhook([]byte(`{"event":"signer.signed","envelope_id":"sd_env_2026_01","signer_id":"s1"}`)); err != nil {
		log.Fatal(err)
	}
	updated, err := sendWebhook([]byte(`{"event":"envelope.completed","envelope_id":"sd_env_2026_01"}`))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("3. External SignuDoc %s (%s) updated via HMAC webhook -> status=%s\n",
		extEnv.ID, extEnv.ExternalID, updated.Status)
}
