// Command esign_workflow demonstrates sequential multi-signer signing (Patient ->
// Caregiver -> Facility Admin), KICA §83B statutory exclusion blocking, KICA §83P
// Ed25519 seal verification, and NYLLON-SOFTWARE/SignuDoc API + webhook integration.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/esign"
	sdk "github.com/kenya-compliance-vault/kenya-compliance-vault/sdk/go"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/vault"
)

func main() {
	ctx := context.Background()

	// Mock external NYLLON-SOFTWARE/SignuDoc server
	sdMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "sd_env_2026_01", "status": "sent"})
	}))
	defer sdMock.Close()

	whSecret := "whsec_demo_secret"
	v, err := sdk.NewVault(sdk.Config{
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

	doc, err := v.UploadDocument(ctx, vault.UploadDocumentRequest{
		TenantID: "gck", OwnerID: "P10023", Category: "care_agreement",
		FileName: "care_plan_contract.pdf", Data: []byte("%PDF-1.4\nGoval Care Contract\n%%EOF"),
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

	sent, _ := v.ESign.SendEnvelope(ctx, "gck", env.ID, "coord1")
	_, _ = v.ESign.Sign(ctx, esign.SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "patient", Token: sent.SignerTokens["patient"],
		VerificationCode: "918273", FieldValues: map[string]any{"chk_p": true}, SignatureText: "Jane Wanjiku",
	})
	_, _ = v.ESign.Sign(ctx, esign.SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "caregiver", Token: sent.SignerTokens["caregiver"], SignatureText: "Grace Mutua",
	})
	done, _ := v.ESign.Sign(ctx, esign.SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "admin", Token: sent.SignerTokens["admin"], SignatureText: "Dr. Kamau",
	})
	cert, _ := v.ESign.GetCertificate(ctx, "gck", env.ID)
	fmt.Printf("2. Native envelope %s status=%s algorithm=%s valid=%v\n",
		done.ID, done.Status, done.Seal.Algorithm, cert["verification"].(*esign.SealVerification).Valid)

	// 3. External NYLLON-SOFTWARE/SignuDoc dispatch + signed webhook ingest
	extEnv, err := v.SignuDoc.SendToSignuDoc(ctx, "gck", doc, []byte("%PDF-1.4"), "External SignuDoc Agreement", "care_agreement",
		[]store.Signer{{ID: "s1", Name: "Jane", Email: "jane@example.ke", Order: 1}}, nil, "coord1")
	if err != nil {
		log.Fatal(err)
	}
	whBody := []byte(`{"event":"envelope.completed","envelope_id":"sd_env_2026_01"}`)
	sig := "sha256=" + crypto.SignWebhookHMAC(whSecret, whBody)
	updated, err := v.SignuDoc.VerifyAndIngestWebhook(ctx, sig, whBody)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("3. External SignuDoc %s (%s) updated via HMAC webhook -> status=%s\n",
		extEnv.ID, extEnv.ExternalID, updated.Status)
}
