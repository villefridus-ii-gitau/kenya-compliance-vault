package esign

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/audit"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
)

var (
	// ErrInvalidWebhookSignature is returned when a SignuDoc webhook fails HMAC-SHA256 verification.
	ErrInvalidWebhookSignature = errors.New("invalid SignuDoc webhook HMAC-SHA256 signature")
	// ErrWebhookNotConfigured is returned when a webhook arrives without a configured
	// signing secret. Accepting it would let any caller forge envelope state changes.
	ErrWebhookNotConfigured = errors.New("SignuDoc webhook secret is not configured; webhooks are disabled")
)

// maxSignuDocResponseBytes bounds responses from an external SignuDoc instance
// so a misbehaving or compromised peer cannot exhaust vault memory.
const maxSignuDocResponseBytes = 1 << 20

// SignuDocConfig configures integration with a self-hosted NYLLON-SOFTWARE/SignuDoc instance.
type SignuDocConfig struct {
	BaseURL       string // e.g. https://sign.hospital.co.ke
	APIKey        string // Bearer token (sdk_...)
	WebhookSecret string
	Timeout       time.Duration
}

// SignuDocWebhookEvent represents an incoming webhook payload from SignuDoc.
type SignuDocWebhookEvent struct {
	Event      string `json:"event"` // envelope.viewed, signer.signed, envelope.completed, envelope.declined
	EnvelopeID string `json:"envelope_id"`
	SignerID   string `json:"signer_id,omitempty"`
	Timestamp  string `json:"timestamp,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// SignuDocClient dispatches PDFs to an external NYLLON-SOFTWARE/SignuDoc server via
// POST /api/v1/envelopes and verifies/ingests signed webhooks into the compliance vault.
type SignuDocClient struct {
	cfg        SignuDocConfig
	httpClient *http.Client
	store      store.Store
	audit      *audit.Logger
}

// NewSignuDocClient creates a SignuDocClient backed by st and aud.
func NewSignuDocClient(cfg SignuDocConfig, st store.Store, aud *audit.Logger) *SignuDocClient {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	return &SignuDocClient{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: cfg.Timeout},
		store:      st,
		audit:      aud,
	}
}

// SendToSignuDoc uploads a vaulted document via multipart/form-data to SignuDoc's
// POST /api/v1/envelopes endpoint with Bearer auth and Idempotency-Key, and links
// the returned external envelope ID to a local Envelope record.
func (c *SignuDocClient) SendToSignuDoc(
	ctx context.Context,
	tenantID string,
	doc *store.Document,
	pdfBytes []byte,
	title string,
	documentType string,
	signers []store.Signer,
	fields []store.SignatureField,
	createdBy string,
) (*store.Envelope, error) {
	if ExcludedDocumentTypes[strings.ToLower(strings.TrimSpace(documentType))] {
		return nil, fmt.Errorf("%w: %q", ErrKICAExcludedDocument, documentType)
	}
	if c.cfg.BaseURL == "" {
		return nil, fmt.Errorf("SignuDoc BaseURL is required")
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", doc.FileName)
	if err != nil {
		return nil, err
	}
	if _, err := fw.Write(pdfBytes); err != nil {
		return nil, err
	}
	metaBytes, _ := json.Marshal(map[string]any{
		"title":   title,
		"signers": signers,
		"fields":  fields,
	})
	_ = mw.WriteField("metadata", string(metaBytes))
	_ = mw.Close()

	idemKey, _ := crypto.RandomToken(16)
	endpoint := strings.TrimRight(c.cfg.BaseURL, "/") + "/api/v1/envelopes"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Idempotency-Key", idemKey)
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("calling SignuDoc API: %w", err)
	}
	defer resp.Body.Close()
	respRaw, err := io.ReadAll(io.LimitReader(resp.Body, maxSignuDocResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading SignuDoc API response: %w", err)
	}
	if len(respRaw) > maxSignuDocResponseBytes {
		return nil, fmt.Errorf("SignuDoc API response exceeds %d bytes", maxSignuDocResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("SignuDoc API HTTP %d: %s", resp.StatusCode, string(respRaw))
	}

	var parsed map[string]any
	_ = json.Unmarshal(respRaw, &parsed)
	extID, _ := parsed["id"].(string)
	if extID == "" {
		extID, _ = parsed["envelope_id"].(string)
	}
	if extID == "" {
		extID = crypto.RandomID("sd")
	}

	env := &store.Envelope{
		ID:               crypto.RandomID("env"),
		TenantID:         tenantID,
		DocumentID:       doc.ID,
		DocumentSHA256:   doc.SHA256,
		Title:            title,
		DocumentType:     documentType,
		RoutingMode:      store.RoutingSequential,
		Status:           store.EnvelopeSent,
		Signers:          signers,
		Fields:           fields,
		ExternalProvider: "signudoc",
		ExternalID:       extID,
		CreatedBy:        createdBy,
		CreatedAt:        time.Now().UTC(),
	}
	if err := c.store.SaveEnvelope(ctx, env); err != nil {
		return nil, err
	}
	if c.audit != nil {
		_, _ = c.audit.Record(ctx, audit.Event{
			TenantID: tenantID, ActorID: createdBy, Action: "signudoc.envelope.dispatched",
			ResourceType: "envelope", ResourceID: env.ID,
			Details: map[string]any{"external_id": extID},
		})
	}
	return env, nil
}

// VerifyAndIngestWebhook validates the HMAC-SHA256 signature of a SignuDoc webhook,
// updates the corresponding local Envelope status, and appends a hash-chained audit entry.
func (c *SignuDocClient) VerifyAndIngestWebhook(ctx context.Context, signatureHeader string, body []byte) (*store.Envelope, error) {
	// Fail closed: an unsigned webhook must never be able to mutate envelope state.
	if c.cfg.WebhookSecret == "" {
		return nil, ErrWebhookNotConfigured
	}
	if !crypto.VerifyWebhookHMAC(c.cfg.WebhookSecret, body, signatureHeader) {
		return nil, ErrInvalidWebhookSignature
	}
	var ev SignuDocWebhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, fmt.Errorf("parsing SignuDoc webhook JSON: %w", err)
	}
	if ev.EnvelopeID == "" {
		return nil, fmt.Errorf("webhook missing envelope_id")
	}

	env, err := c.store.GetEnvelopeByExternalID(ctx, ev.EnvelopeID)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	switch ev.Event {
	case "envelope.viewed":
		if env.Status == store.EnvelopeSent {
			env.Status = store.EnvelopeInProgress
		}
	case "signer.signed":
		env.Status = store.EnvelopeInProgress
		for i := range env.Signers {
			if env.Signers[i].ID == ev.SignerID {
				env.Signers[i].Status = store.SignerSigned
				env.Signers[i].SignedAt = &now
			}
		}
	case "envelope.completed":
		env.Status = store.EnvelopeCompleted
		env.CompletedAt = &now
	case "envelope.declined":
		env.Status = store.EnvelopeDeclined
	}

	if err := c.store.SaveEnvelope(ctx, env); err != nil {
		return nil, err
	}
	if c.audit != nil {
		_, _ = c.audit.Record(ctx, audit.Event{
			TenantID: env.TenantID, ActorID: "signudoc-webhook", Action: "signudoc.webhook." + ev.Event,
			ResourceType: "envelope", ResourceID: env.ID,
			Details: map[string]any{"external_id": ev.EnvelopeID, "signer_id": ev.SignerID},
		})
	}
	return env, nil
}

func encodePubB64(pub []byte) string {
	return base64.StdEncoding.EncodeToString(pub)
}
