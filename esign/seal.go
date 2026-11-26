package esign

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
)

// SealVerification describes the cryptographic integrity result for a completed Envelope.
type SealVerification struct {
	EnvelopeID      string `json:"envelope_id"`
	Valid           bool   `json:"valid"`
	DocumentMatch   bool   `json:"document_match"`
	TranscriptMatch bool   `json:"transcript_match"`
	SignatureValid  bool   `json:"signature_valid"`
	KICACompliant   bool   `json:"kica_compliant"`
	Reason          string `json:"reason,omitempty"`
}

func (e *Engine) buildSeal(ctx context.Context, env *store.Envelope) (*store.CryptographicSeal, error) {
	doc, err := e.store.GetDocument(ctx, env.TenantID, env.DocumentID)
	if err != nil {
		return nil, err
	}
	docBytes, err := e.blobs.Get(ctx, doc.BlobKey)
	if err != nil {
		return nil, err
	}
	docSHA := crypto.SHA256Hex(docBytes)
	transcriptSHA := computeTranscriptHash(env)
	payload := []byte(docSHA + "|" + transcriptSHA)
	sig, err := crypto.SignEd25519Checked(e.privKey, payload)
	if err != nil {
		return nil, err
	}

	return &store.CryptographicSeal{
		Algorithm:      "Ed25519-SHA256",
		KeyID:          e.keyID,
		PublicKeyB64:   encodePubB64(e.pubKey),
		DocumentSHA256: docSHA,
		TranscriptSHA:  transcriptSHA,
		SignatureB64:   sig,
		SealedAt:       time.Now().UTC(),
		KICACompliant:  true,
		StandardRef:    "Kenya Information and Communications Act (KICA) §83P",
	}, nil
}

// VerifySeal re-reads the encrypted document blob, recomputes the signing transcript
// hash, and verifies the Ed25519 signature to detect any post-signing tampering.
func (e *Engine) VerifySeal(ctx context.Context, tenantID, envelopeID string) (*SealVerification, error) {
	env, err := e.store.GetEnvelope(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	res := &SealVerification{EnvelopeID: envelopeID}
	if env.Seal == nil {
		res.Reason = "envelope is not sealed yet"
		return res, nil
	}

	doc, err := e.store.GetDocument(ctx, env.TenantID, env.DocumentID)
	if err != nil {
		res.Reason = fmt.Sprintf("document lookup failed: %v", err)
		return res, nil
	}
	docBytes, err := e.blobs.Get(ctx, doc.BlobKey)
	if err != nil {
		res.Reason = fmt.Sprintf("document blob integrity check failed: %v", err)
		return res, nil
	}
	actualDocSHA := crypto.SHA256Hex(docBytes)
	res.DocumentMatch = actualDocSHA == env.Seal.DocumentSHA256 && actualDocSHA == env.DocumentSHA256

	actualTranscript := computeTranscriptHash(env)
	res.TranscriptMatch = actualTranscript == env.Seal.TranscriptSHA

	payload := []byte(actualDocSHA + "|" + actualTranscript)
	res.SignatureValid = crypto.VerifyEd25519(e.pubKey, payload, env.Seal.SignatureB64)
	res.KICACompliant = env.Seal.KICACompliant
	res.Valid = res.DocumentMatch && res.TranscriptMatch && res.SignatureValid

	if !res.Valid {
		switch {
		case !res.DocumentMatch:
			res.Reason = "document SHA-256 mismatch (document altered after sealing)"
		case !res.TranscriptMatch:
			res.Reason = "signing transcript SHA-256 mismatch (signer record tampered)"
		default:
			res.Reason = "Ed25519 seal signature invalid"
		}
	}
	return res, nil
}

// GetCertificate returns a KICA §83P completion certificate summarizing the sealed envelope.
func (e *Engine) GetCertificate(ctx context.Context, tenantID, envelopeID string) (map[string]any, error) {
	env, err := e.store.GetEnvelope(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	ver, err := e.VerifySeal(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	signerSummary := make([]map[string]any, 0, len(env.Signers))
	for _, s := range env.Signers {
		signerSummary = append(signerSummary, map[string]any{
			"id":                  s.ID,
			"name":                s.Name,
			"role":                s.Role,
			"order":               s.Order,
			"status":              s.Status,
			"verification_method": s.VerificationMethod,
			"signed_at":           s.SignedAt,
			"signature_hash":      s.SignatureHash,
		})
	}
	return map[string]any{
		"certificate_type": "KICA_SECTION_83P_COMPLETION_CERTIFICATE",
		"envelope_id":      env.ID,
		"title":            env.Title,
		"document_id":      env.DocumentID,
		"document_type":    env.DocumentType,
		"status":           env.Status,
		"completed_at":     env.CompletedAt,
		"seal":             env.Seal,
		"verification":     ver,
		"signers":          signerSummary,
	}, nil
}

func computeTranscriptHash(env *store.Envelope) string {
	lines := make([]string, 0, len(env.Signers))
	sorted := append([]store.Signer(nil), env.Signers...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	for _, s := range sorted {
		signedStr := ""
		if s.SignedAt != nil {
			signedStr = s.SignedAt.UTC().Format(time.RFC3339Nano)
		}
		lines = append(lines, fmt.Sprintf("%s|%s|%s|%d|%s|%s|%s",
			s.ID, s.Email, s.Role, s.Order, s.Status, signedStr, s.SignatureHash))
	}
	return crypto.SHA256Hex([]byte(env.ID + "|" + env.DocumentSHA256 + "|" + strings.Join(lines, ";")))
}
