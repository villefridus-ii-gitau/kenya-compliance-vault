package esign

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
)

// SealVerification describes the cryptographic integrity result for a completed Envelope.
type SealVerification struct {
	EnvelopeID      string `json:"envelope_id"`
	Valid           bool   `json:"valid"`
	DocumentMatch   bool   `json:"document_match"`
	TranscriptMatch bool   `json:"transcript_match"`
	SignatureValid  bool   `json:"signature_valid"`
	KICACompliant   bool   `json:"kica_compliant"` // Retained for compatibility. Verification evaluates cryptographic integrity.
	Reason          string `json:"reason,omitempty"`
}

func (e *Engine) buildSeal(ctx context.Context, env *store.Envelope) (*store.CryptographicSeal, error) {
	doc, err := e.store.GetDocument(ctx, env.TenantID, env.DocumentID)
	if err != nil {
		return nil, err
	}
	if doc.TenantID != env.TenantID || doc.DisposedAt != nil || doc.DisposalPending {
		return nil, storage.ErrBlobTampered
	}
	docBytes, err := e.blobs.Get(ctx, doc.BlobKey)
	if err != nil {
		return nil, err
	}
	docSHA := crypto.SHA256Hex(docBytes)
	if docSHA != doc.SHA256 || docSHA != env.DocumentSHA256 {
		return nil, storage.ErrBlobTampered
	}
	transcriptSHA, err := computeTranscriptHash(env, 2)
	if err != nil {
		return nil, err
	}
	seal := &store.CryptographicSeal{
		Version:        2,
		Algorithm:      "Ed25519-SHA256",
		KeyID:          e.keyID,
		PublicKeyB64:   encodePubB64(e.pubKey),
		DocumentSHA256: docSHA,
		TranscriptSHA:  transcriptSHA,
		SealedAt:       time.Now().UTC(),
		StandardRef:    "Kenya Information and Communications Act (KICA) §§83O–83P",
	}
	payload, err := sealPayload(seal)
	if err != nil {
		return nil, err
	}
	seal.SignatureB64, err = crypto.SignEd25519Checked(e.privKey, payload)
	return seal, err
}

// VerifySeal re-reads the encrypted document blob, recomputes the signing transcript
// hash, and verifies the Ed25519 signature to detect any post-signing tampering.
func (e *Engine) VerifySeal(ctx context.Context, tenantID, envelopeID string) (*SealVerification, error) {
	ctx = safeCtx(ctx)
	if err := e.configured(); err != nil {
		return nil, err
	}
	env, err := e.Get(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	return e.verifySeal(ctx, env), nil
}

func (e *Engine) verifySeal(ctx context.Context, env *store.Envelope) *SealVerification {
	res := &SealVerification{EnvelopeID: env.ID}
	if env.Seal == nil {
		res.Reason = "envelope is not sealed yet"
		return res
	}

	doc, err := e.store.GetDocument(ctx, env.TenantID, env.DocumentID)
	if err != nil {
		res.Reason = "document lookup failed"
		return res
	}
	if doc.TenantID != env.TenantID || doc.DisposedAt != nil || doc.DisposalPending {
		res.Reason = "document is unavailable for seal verification"
		return res
	}
	docBytes, err := e.blobs.Get(ctx, doc.BlobKey)
	if err != nil {
		res.Reason = "document blob integrity check failed"
		return res
	}
	actualDocSHA := crypto.SHA256Hex(docBytes)
	res.DocumentMatch = actualDocSHA == doc.SHA256 &&
		actualDocSHA == env.Seal.DocumentSHA256 && actualDocSHA == env.DocumentSHA256

	actualTranscript, hashErr := computeTranscriptHash(env, env.Seal.Version)
	res.TranscriptMatch = hashErr == nil && actualTranscript == env.Seal.TranscriptSHA

	proof := *env.Seal
	proof.DocumentSHA256, proof.TranscriptSHA = actualDocSHA, actualTranscript
	payload, err := sealPayload(&proof)
	res.SignatureValid = err == nil && crypto.VerifyEd25519(e.pubKey, payload, env.Seal.SignatureB64)
	res.Valid = env.Status == store.EnvelopeCompleted && res.DocumentMatch && res.TranscriptMatch && res.SignatureValid

	if !res.Valid {
		switch {
		case !res.DocumentMatch:
			res.Reason = "document SHA-256 mismatch (document altered after sealing)"
		case !res.TranscriptMatch:
			res.Reason = "signing transcript SHA-256 mismatch (signer record tampered)"
		case env.Status != store.EnvelopeCompleted:
			res.Reason = "envelope is not completed"
		default:
			res.Reason = "Ed25519 seal signature invalid"
		}
	}
	return res
}

// GetCertificate returns a KICA §83P completion certificate summarizing the sealed envelope.
func (e *Engine) GetCertificate(ctx context.Context, tenantID, envelopeID string) (map[string]any, error) {
	ctx = safeCtx(ctx)
	if err := e.configured(); err != nil {
		return nil, err
	}
	env, err := e.Get(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	ver := e.verifySeal(ctx, env)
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

func sealPayload(seal *store.CryptographicSeal) ([]byte, error) {
	switch seal.Version {
	case 0:
		return []byte(seal.DocumentSHA256 + "|" + seal.TranscriptSHA), nil
	case 2:
		payload := *seal
		payload.SignatureB64 = ""
		return json.Marshal(payload)
	default:
		return nil, fmt.Errorf("unsupported seal version %d", seal.Version)
	}
}

func computeTranscriptHash(env *store.Envelope, version int) (string, error) {
	switch version {
	case 2:
		transcript := *env
		transcript.Seal = nil
		transcript.Revision = 0
		encoded, err := json.Marshal(transcript)
		if err != nil {
			return "", err
		}
		return crypto.SHA256Hex(encoded), nil
	case 0:
		return computeLegacyTranscriptHash(env), nil
	default:
		return "", fmt.Errorf("unsupported seal version %d", version)
	}
}

func computeLegacyTranscriptHash(env *store.Envelope) string {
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
