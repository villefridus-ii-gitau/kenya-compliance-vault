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
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mwangigitau/kenya-compliance-vault/audit"
	"github.com/mwangigitau/kenya-compliance-vault/crypto"
	"github.com/mwangigitau/kenya-compliance-vault/storage"
	"github.com/mwangigitau/kenya-compliance-vault/store"
	"github.com/mwangigitau/kenya-compliance-vault/values"
)

// supportedWebhookEvents are the SignuDoc events this adapter knows how to
// apply. Unknown events are rejected rather than silently acknowledged.
var supportedWebhookEvents = []string{"envelope.viewed", "signer.signed", "envelope.completed", "envelope.declined"}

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

// MaxWebhookBytes bounds SignuDoc event payloads before HMAC verification.
const MaxWebhookBytes int64 = 1 << 20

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
		httpClient: &http.Client{
			Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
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
	if c == nil || c.store == nil {
		return nil, fmt.Errorf("SignuDoc client has no store configured")
	}
	if doc == nil {
		return nil, fmt.Errorf("document is required to dispatch to SignuDoc")
	}
	docType := values.Canonical(documentType)
	if excluded, ok := excludedDocumentAliases[docType]; ok {
		docType = excluded
	}
	if ExcludedDocumentTypes[docType] {
		return nil, fmt.Errorf("%w: %q", ErrKICAExcludedDocument, documentType)
	}
	if strings.TrimSpace(c.cfg.BaseURL) == "" {
		return nil, fmt.Errorf("SignuDoc BaseURL is required")
	}
	parsedURL, err := url.Parse(c.cfg.BaseURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Hostname() == "" ||
		parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.ForceQuery || parsedURL.Fragment != "" {
		return nil, fmt.Errorf("SignuDoc BaseURL must be an absolute HTTP(S) URL without credentials, query, or fragment")
	}
	if parsedURL.Scheme == "http" && parsedURL.Hostname() != "localhost" && !net.ParseIP(parsedURL.Hostname()).IsLoopback() {
		return nil, fmt.Errorf("SignuDoc BaseURL requires HTTPS outside loopback")
	}
	if doc.TenantID != tenantID || doc.DisposedAt != nil || doc.DisposalPending {
		return nil, store.ErrNotFound
	}
	if int64(len(pdfBytes)) > storage.MaxBlobBytes {
		return nil, storage.ErrBlobTooLarge
	}
	if len(pdfBytes) == 0 || !crypto.HashEqual(doc.SHA256, crypto.SHA256Hex(pdfBytes)) {
		return nil, storage.ErrBlobTampered
	}
	if strings.ContainsAny(doc.FileName, "\r\n\x00") {
		return nil, fmt.Errorf("invalid SignuDoc attachment filename")
	}

	var frame bytes.Buffer
	mw := multipart.NewWriter(&frame)
	_, err = mw.CreateFormFile("file", doc.FileName)
	if err != nil {
		return nil, err
	}
	fileStart := frame.Len()
	metaBytes, err := json.Marshal(map[string]any{
		"title":   title,
		"signers": signers,
		"fields":  fields,
	})
	if err != nil {
		return nil, err
	}
	if err := mw.WriteField("metadata", string(metaBytes)); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	raw := frame.Bytes()
	body := io.MultiReader(bytes.NewReader(raw[:fileStart]), bytes.NewReader(pdfBytes), bytes.NewReader(raw[fileStart:]))
	idemKey, err := crypto.RandomToken(16)
	if err != nil {
		return nil, err
	}
	endpoint := parsedURL.JoinPath("api", "v1", "envelopes")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Idempotency-Key", idemKey)
	req.ContentLength = int64(len(raw)) + int64(len(pdfBytes))
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("calling SignuDoc API: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("SignuDoc API HTTP %d", resp.StatusCode)
	}
	respRaw, err := io.ReadAll(io.LimitReader(resp.Body, maxSignuDocResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading SignuDoc API response: %w", err)
	}
	if len(respRaw) > maxSignuDocResponseBytes {
		return nil, fmt.Errorf("SignuDoc API response exceeds %d bytes", maxSignuDocResponseBytes)
	}
	var parsed struct {
		ID         string `json:"id"`
		EnvelopeID string `json:"envelope_id"`
	}
	if err := json.Unmarshal(respRaw, &parsed); err != nil {
		return nil, fmt.Errorf("invalid SignuDoc API response")
	}
	extID := strings.TrimSpace(parsed.ID)
	if extID == "" {
		extID = strings.TrimSpace(parsed.EnvelopeID)
	}
	if extID == "" || len(extID) > 128 {
		return nil, fmt.Errorf("SignuDoc API response is missing a valid envelope ID")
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
		c.audit.RecordBestEffort(ctx, audit.Event{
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
	if c == nil || c.store == nil {
		return nil, fmt.Errorf("SignuDoc client has no store configured")
	}
	// Fail closed: an unsigned webhook must never be able to mutate envelope state.
	if c.cfg.WebhookSecret == "" {
		return nil, ErrWebhookNotConfigured
	}
	if int64(len(body)) > MaxWebhookBytes {
		return nil, fmt.Errorf("SignuDoc webhook payload is too large")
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
	event, err := values.OneOf("webhook event", ev.Event, supportedWebhookEvents...)
	if err != nil {
		return nil, err
	}
	ev.Event = event

	env, err := c.store.GetEnvelopeByExternalID(ctx, ev.EnvelopeID)
	if err != nil {
		return nil, err
	}
	if env.ExternalProvider != "signudoc" {
		return nil, store.ErrNotFound
	}
	switch env.Status {
	case store.EnvelopeCompleted, store.EnvelopeDeclined, store.EnvelopeVoided, store.EnvelopeExpired:
		return env, nil
	}

	now := time.Now().UTC()
	switch ev.Event {
	case "envelope.viewed":
		if env.Status == store.EnvelopeSent {
			env.Status = store.EnvelopeInProgress
		} else {
			return env, nil
		}
	case "signer.signed":
		if strings.TrimSpace(ev.SignerID) == "" {
			return nil, fmt.Errorf("webhook signer.signed is missing signer_id")
		}
		found := false
		for i := range env.Signers {
			if env.Signers[i].ID == ev.SignerID {
				if env.Signers[i].Status == store.SignerSigned {
					return env, nil
				}
				found = true
				env.Signers[i].Status = store.SignerSigned
				env.Signers[i].SignedAt = &now
			}
		}
		if !found {
			return nil, fmt.Errorf("webhook references unknown signer_id %q on envelope %q", ev.SignerID, env.ID)
		}
		env.Status = store.EnvelopeInProgress
	case "envelope.completed":
		env.Status = store.EnvelopeCompleted
		env.CompletedAt = &now
	case "envelope.declined":
		env.Status = store.EnvelopeDeclined
	}

	if err := store.UpdateEnvelope(ctx, c.store, env); err != nil {
		return nil, err
	}
	if c.audit != nil {
		c.audit.RecordBestEffort(ctx, audit.Event{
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
