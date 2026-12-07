package esign

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

// supportedWebhookEvents are the SignuDoc events this adapter knows how to
// apply. Unknown events are rejected rather than silently acknowledged.
var supportedWebhookEvents = []string{
	"envelope.sent", "envelope.viewed", "signer.viewed", "signer.signed",
	"envelope.completed", "envelope.declined", "envelope.voided", "envelope.expired",
}

var signuDocSignerRef = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)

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
	Event      string `json:"event"`
	EnvelopeID string `json:"envelope_id"`
	SignerID   string `json:"signer_id,omitempty"`
	Timestamp  string `json:"timestamp,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type signuDocSignerState struct {
	ID       string     `json:"id"`
	Ref      string     `json:"ref"`
	Status   string     `json:"status"`
	SignedAt *time.Time `json:"signedAt"`
}

func (s signuDocSignerState) localID() string {
	if s.Ref != "" {
		return s.Ref
	}
	return s.ID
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
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		store: st,
		audit: aud,
	}
}

// SendToSignuDoc uploads a vaulted document via multipart/form-data to SignuDoc's
// POST /api/v1/envelopes endpoint with Bearer auth and Idempotency-Key, and links
// the returned external envelope ID to a local Envelope record.
// Call it after confirming that the document meets the provider's permitted-use
// rules. Each signer needs a signature field with page-relative coordinates.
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
	ctx = safeCtx(ctx)
	if c == nil || c.store == nil {
		return nil, fmt.Errorf("SignuDoc client has no store configured")
	}
	if doc == nil {
		return nil, fmt.Errorf("document is required to dispatch to SignuDoc")
	}
	docType := values.Canonical(documentType)
	if docType == "" {
		return nil, fmt.Errorf("document_type is required")
	}
	if excluded, label := kicaExcluded(docType); excluded {
		return nil, fmt.Errorf("%w: %q (matched excluded type %q)", ErrKICAExcludedDocument, documentType, label)
	}
	if alias, ok := excludedDocumentAliases[docType]; ok {
		docType = alias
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
	payload, localSigners, localFields, err := signuDocDispatchPayload(title, signers, fields)
	if err != nil {
		return nil, err
	}

	var frame bytes.Buffer
	mw := multipart.NewWriter(&frame)
	_, err = mw.CreateFormFile("file", doc.FileName)
	if err != nil {
		return nil, err
	}
	fileStart := frame.Len()
	if err := mw.WriteField("data", string(payload)); err != nil {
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
		ID         string     `json:"id"`
		EnvelopeID string     `json:"envelope_id"`
		ExpiresAt  *time.Time `json:"expiresAt"`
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
	if parsed.ExpiresAt != nil && !parsed.ExpiresAt.After(time.Now().UTC()) {
		return nil, fmt.Errorf("SignuDoc API returned an expiry in the past (%s)", parsed.ExpiresAt.Format(time.RFC3339))
	}
	existing, err := c.store.GetEnvelopeByExternalID(ctx, extID)
	if err == nil {
		if existing.ExternalProvider == "signudoc" && existing.TenantID == tenantID && existing.DocumentID == doc.ID {
			return existing, nil
		}
		return nil, store.ErrConflict
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("checking SignuDoc envelope mapping: %w", err)
	}

	env := &store.Envelope{
		ID:               crypto.RandomID("env"),
		TenantID:         tenantID,
		DocumentID:       doc.ID,
		DocumentSHA256:   doc.SHA256,
		Title:            title,
		DocumentType:     docType,
		RoutingMode:      store.RoutingSequential,
		Status:           store.EnvelopeSent,
		Signers:          localSigners,
		Fields:           localFields,
		ExternalProvider: "signudoc",
		ExternalID:       extID,
		ExpiresAt:        parsed.ExpiresAt,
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

func signuDocDispatchPayload(title string, signers []store.Signer, fields []store.SignatureField) ([]byte, []store.Signer, []store.SignatureField, error) {
	type recipient struct {
		Ref              string `json:"ref"`
		Name             string `json:"name"`
		Email            string `json:"email"`
		Step             int    `json:"step"`
		RequireEmailCode bool   `json:"requireEmailCode,omitempty"`
	}
	type field struct {
		Signer   string          `json:"signer"`
		Type     store.FieldType `json:"type"`
		Page     int             `json:"page"`
		X        float64         `json:"x"`
		Y        float64         `json:"y"`
		Width    float64         `json:"width"`
		Height   float64         `json:"height"`
		Required bool            `json:"required"`
		Label    string          `json:"label,omitempty"`
		Options  []string        `json:"options,omitempty"`
	}
	if strings.TrimSpace(title) == "" || len(signers) == 0 || len(signers) > 10 {
		return nil, nil, nil, fmt.Errorf("SignuDoc dispatch requires a title and between 1 and 10 signers")
	}
	refs := make(map[string]bool, len(signers))
	localSigners := make([]store.Signer, 0, len(signers))
	for i, signer := range signers {
		if signer.ID == "" {
			signer.ID = fmt.Sprintf("sig_%d", i+1)
		}
		if !signuDocSignerRef.MatchString(signer.ID) || strings.TrimSpace(signer.Name) == "" || !looksLikeEmail(signer.Email) {
			return nil, nil, nil, fmt.Errorf("invalid SignuDoc signer at position %d", i+1)
		}
		if _, exists := refs[signer.ID]; exists {
			return nil, nil, nil, fmt.Errorf("duplicate SignuDoc signer reference %q", signer.ID)
		}
		refs[signer.ID] = false
		if signer.Order <= 0 {
			signer.Order = i + 1
		}
		method := "link"
		if signer.VerificationMethod != "" {
			var err error
			method, err = values.OneOfAliases("SignuDoc verification method", signer.VerificationMethod, verificationAliases, "link", "otp")
			if err != nil {
				return nil, nil, nil, err
			}
		}
		localSigners = append(localSigners, store.Signer{
			ID: signer.ID, Name: signer.Name, Email: signer.Email, Role: signer.Role,
			Order: signer.Order, VerificationMethod: method, Status: store.SignerPending,
		})
	}
	sort.SliceStable(localSigners, func(i, j int) bool { return localSigners[i].Order < localSigners[j].Order })
	recipients := make([]recipient, 0, len(localSigners))
	step := 0
	for i, signer := range localSigners {
		if i == 0 || signer.Order != localSigners[i-1].Order {
			step++
		}
		recipients = append(recipients, recipient{
			Ref: signer.ID, Name: signer.Name, Email: signer.Email, Step: step, RequireEmailCode: signer.VerificationMethod == "otp",
		})
	}
	positions := make([]field, 0, len(fields))
	localFields := make([]store.SignatureField, 0, len(fields))
	fieldIDs := make(map[string]bool, len(fields))
	for i, f := range fields {
		f.SignerID = strings.TrimSpace(f.SignerID)
		if _, exists := refs[f.SignerID]; !exists {
			return nil, nil, nil, fmt.Errorf("SignuDoc field references unknown signer %q", f.SignerID)
		}
		kind, err := validFieldType(f.Type)
		if err != nil {
			return nil, nil, nil, err
		}
		if err := validateFieldGeometry(f); err != nil {
			return nil, nil, nil, fmt.Errorf("SignuDoc field[%d]: %w", i, err)
		}
		if kind == store.FieldSignature && (f.Page < 1 || f.Width <= 0 || f.Height <= 0) {
			return nil, nil, nil, fmt.Errorf("SignuDoc signature field[%d] requires page >= 1 and positive width/height", i)
		}
		if kind == store.FieldSignature {
			refs[f.SignerID] = true
		}
		f.Type = kind
		if kind == store.FieldSignature || kind == store.FieldInitials || kind == store.FieldDate {
			f.Required = true
		}
		if f.ID == "" {
			f.ID = fmt.Sprintf("fld_%d", i+1)
		}
		if fieldIDs[f.ID] {
			return nil, nil, nil, fmt.Errorf("duplicate SignuDoc field id %q", f.ID)
		}
		fieldIDs[f.ID] = true
		localFields = append(localFields, f)
		positions = append(positions, field{
			Signer: f.SignerID, Type: f.Type, Page: f.Page, X: f.X, Y: f.Y, Width: f.Width, Height: f.Height,
			Required: f.Required, Label: f.Label, Options: f.Options,
		})
	}
	for _, signer := range localSigners {
		if !refs[signer.ID] {
			return nil, nil, nil, fmt.Errorf("SignuDoc signer %q requires a signature field", signer.ID)
		}
	}
	data, err := json.Marshal(map[string]any{
		"title":   title,
		"signers": recipients,
		"fields":  positions,
		"send": map[string]any{
			"expiresInDays": defaultSigningExpiryDays, "permittedUseConfirmed": true,
		},
	})
	return data, localSigners, localFields, err
}

// VerifyAndIngestWebhook accepts the legacy raw-body HMAC format for custom integrations.
func (c *SignuDocClient) VerifyAndIngestWebhook(ctx context.Context, signatureHeader string, body []byte) (*store.Envelope, error) {
	ctx = safeCtx(ctx)
	if c == nil {
		return nil, store.ErrNotConfigured
	}
	delivery, err := c.verifyLegacyWebhook(signatureHeader, body)
	if err != nil {
		return nil, err
	}
	return c.ingestWebhook(ctx, delivery)
}

type webhookDelivery struct {
	event    SignuDocWebhookEvent
	snapshot []signuDocSignerState
	id       string
}

var errInvalidWebhookEvent = errors.New("invalid webhook event")

func (c *SignuDocClient) verifyLegacyWebhook(signatureHeader string, body []byte) (*webhookDelivery, error) {
	if c == nil || c.store == nil {
		return nil, fmt.Errorf("SignuDoc client has no store configured")
	}
	if c.cfg.WebhookSecret == "" {
		return nil, ErrWebhookNotConfigured
	}
	if int64(len(body)) > MaxWebhookBytes {
		return nil, fmt.Errorf("SignuDoc webhook payload is too large")
	}
	if strings.HasPrefix(c.cfg.WebhookSecret, "whsec_") || !crypto.VerifyWebhookHMAC(c.cfg.WebhookSecret, body, signatureHeader) {
		return nil, ErrInvalidWebhookSignature
	}
	var ev SignuDocWebhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, fmt.Errorf("parsing SignuDoc webhook JSON: %w", err)
	}
	return newWebhookDelivery(ev, nil, "")
}

// VerifyAndIngestWebhookDelivery verifies Standard Webhooks deliveries from SignuDoc.
// A verified webhook.test message returns nil, nil. A legacy secret selects
// the raw-body HMAC protocol for custom providers.
func (c *SignuDocClient) VerifyAndIngestWebhookDelivery(ctx context.Context, headers http.Header, body []byte) (*store.Envelope, error) {
	ctx = safeCtx(ctx)
	if c == nil {
		return nil, store.ErrNotConfigured
	}
	delivery, err := c.verifyWebhookDelivery(headers, body)
	if err != nil || delivery == nil {
		return nil, err
	}
	return c.ingestWebhook(ctx, delivery)
}

func (c *SignuDocClient) verifyWebhookDelivery(headers http.Header, body []byte) (*webhookDelivery, error) {
	if c == nil || !strings.HasPrefix(c.cfg.WebhookSecret, "whsec_") {
		signature := headers.Get("X-SignuDoc-Signature")
		if signature == "" {
			signature = headers.Get("X-Webhook-Signature")
		}
		return c.verifyLegacyWebhook(signature, body)
	}
	if c.store == nil {
		return nil, fmt.Errorf("SignuDoc client has no store configured")
	}
	if int64(len(body)) > MaxWebhookBytes {
		return nil, fmt.Errorf("SignuDoc webhook payload is too large")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(c.cfg.WebhookSecret, "whsec_"))
	if err != nil || len(key) < 32 {
		return nil, ErrWebhookNotConfigured
	}
	if !verifyDeliverySignature(key, headers, body, time.Now()) {
		return nil, ErrInvalidWebhookSignature
	}
	var delivery struct {
		Type      string `json:"type"`
		Timestamp string `json:"timestamp"`
		Data      struct {
			Envelope struct {
				ID      string                `json:"id"`
				Signers []signuDocSignerState `json:"signers"`
			} `json:"envelope"`
			Signer signuDocSignerState `json:"signer"`
			Reason string              `json:"reason"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &delivery); err != nil {
		return nil, fmt.Errorf("parsing SignuDoc webhook JSON: %w", err)
	}
	if delivery.Type == "webhook.test" {
		return nil, nil
	}
	ev := SignuDocWebhookEvent{
		Event: delivery.Type, EnvelopeID: delivery.Data.Envelope.ID, SignerID: delivery.Data.Signer.localID(),
		Timestamp: delivery.Timestamp, Reason: delivery.Data.Reason,
	}
	return newWebhookDelivery(ev, delivery.Data.Envelope.Signers, headers.Get("Webhook-Id"))
}

func verifyDeliverySignature(key []byte, headers http.Header, body []byte, now time.Time) bool {
	id, timestamp := headers.Get("Webhook-Id"), headers.Get("Webhook-Timestamp")
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if id == "" || len(id) > 128 || strings.ContainsAny(id, ". \t\r\n") || err != nil ||
		seconds < now.Unix()-300 || seconds > now.Unix()+300 {
		return false
	}
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, id+"."+timestamp+".")
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	for _, header := range headers.Values("Webhook-Signature") {
		for _, part := range strings.Fields(header) {
			if sig, ok := strings.CutPrefix(part, "v1,"); ok && len(sig) == base64.StdEncoding.EncodedLen(sha256.Size) {
				decoded, err := base64.StdEncoding.Strict().DecodeString(sig)
				if err == nil && hmac.Equal(decoded, expected) {
					return true
				}
			}
		}
	}
	return false
}

func newWebhookDelivery(ev SignuDocWebhookEvent, snapshot []signuDocSignerState, id string) (*webhookDelivery, error) {
	if strings.TrimSpace(ev.EnvelopeID) == "" || len(ev.EnvelopeID) > 128 {
		return nil, fmt.Errorf("webhook missing envelope_id")
	}
	event, err := values.OneOf("webhook event", ev.Event, supportedWebhookEvents...)
	if err != nil {
		return nil, err
	}
	ev.Event = event
	return &webhookDelivery{event: ev, snapshot: snapshot, id: id}, nil
}

func getWebhookEnvelope(ctx context.Context, st store.Store, delivery *webhookDelivery) (*store.Envelope, error) {
	env, err := st.GetEnvelopeByExternalID(ctx, delivery.event.EnvelopeID)
	if err != nil {
		return nil, err
	}
	if env.ExternalProvider != "signudoc" {
		return nil, store.ErrNotFound
	}
	return env, nil
}

func (c *SignuDocClient) ingestWebhook(ctx context.Context, delivery *webhookDelivery) (*store.Envelope, error) {
	env, err := getWebhookEnvelope(ctx, c.store, delivery)
	if err != nil {
		return nil, err
	}
	changed, err := applyWebhook(ctx, c.store, env, delivery)
	if err != nil {
		return nil, err
	}
	if changed {
		c.auditWebhook(ctx, env, delivery.event)
	}
	return env, nil
}

func applyWebhook(ctx context.Context, st store.Store, env *store.Envelope, delivery *webhookDelivery) (bool, error) {
	ev := delivery.event
	switch env.Status {
	case store.EnvelopeCompleted, store.EnvelopeDeclined, store.EnvelopeVoided, store.EnvelopeExpired:
		return false, nil
	}

	eventTime := time.Now().UTC()
	if strings.TrimSpace(ev.Timestamp) != "" {
		parsed, perr := time.Parse(time.RFC3339Nano, ev.Timestamp)
		if perr != nil {
			return false, fmt.Errorf("%w: unparseable event timestamp %q", errInvalidWebhookEvent, ev.Timestamp)
		}
		eventTime = parsed.UTC()
		// A wildly future timestamp (wrong year, clock typo) must not be
		// sealed into SignedAt evidence. Allow small clock skew only.
		if eventTime.After(time.Now().UTC().Add(5 * time.Minute)) {
			return false, fmt.Errorf("%w: event timestamp is in the future (%s)", errInvalidWebhookEvent, ev.Timestamp)
		}
	}
	// Events arriving after the envelope expiry are not evidence of timely
	// signing; only the expiry event itself may still be applied.
	if env.ExpiresAt != nil && time.Now().UTC().After(*env.ExpiresAt) && ev.Event != "envelope.expired" {
		return false, fmt.Errorf("%w: event %q received after envelope expiry", errInvalidWebhookEvent, ev.Event)
	}
	switch ev.Event {
	case "envelope.sent":
		return false, nil // Dispatch already records the sent state.
	case "envelope.viewed", "signer.viewed":
		if env.Status == store.EnvelopeSent {
			env.Status = store.EnvelopeInProgress
		} else {
			return false, nil
		}
	case "signer.signed":
		if strings.TrimSpace(ev.SignerID) == "" {
			return false, fmt.Errorf("%w: signer.signed is missing signer_id", errInvalidWebhookEvent)
		}
		if env.Status != store.EnvelopeSent && env.Status != store.EnvelopeInProgress {
			return false, fmt.Errorf("%w: signer.signed received while envelope is %q", errInvalidWebhookEvent, env.Status)
		}
		index := slices.IndexFunc(env.Signers, func(s store.Signer) bool { return s.ID == ev.SignerID })
		if index < 0 {
			return false, fmt.Errorf("%w: unknown signer_id %q on envelope %q", errInvalidWebhookEvent, ev.SignerID, env.ID)
		}
		signer := &env.Signers[index]
		if signer.Status == store.SignerSigned {
			return false, nil
		}
		if signer.Status == store.SignerDeclined {
			return false, fmt.Errorf("%w: signer %q already declined", errInvalidWebhookEvent, ev.SignerID)
		}
		// Sequential steps: a signer may only sign once every earlier-order
		// signer has signed (same-order groups act as one step). Without
		// this, an out-of-order signed event seals a broken sequence.
		for _, other := range env.Signers {
			if other.Order < signer.Order && other.Status != store.SignerSigned {
				return false, fmt.Errorf("%w: signer %q signed before earlier signer %q completed", errInvalidWebhookEvent, ev.SignerID, other.ID)
			}
		}
		signer.Status = store.SignerSigned
		signer.SignedAt = &eventTime
		env.Status = store.EnvelopeInProgress
	case "envelope.completed":
		for i := range env.Signers {
			signer := &env.Signers[i]
			index := slices.IndexFunc(delivery.snapshot, func(s signuDocSignerState) bool { return s.localID() == signer.ID })
			if index >= 0 && strings.EqualFold(strings.TrimSpace(delivery.snapshot[index].Status), "signed") {
				signer.Status = store.SignerSigned
				if delivery.snapshot[index].SignedAt != nil {
					signer.SignedAt = delivery.snapshot[index].SignedAt
				} else if signer.SignedAt == nil {
					signer.SignedAt = &eventTime
				}
			}
		}
		if len(env.Signers) == 0 {
			return false, fmt.Errorf("%w: envelope.completed for envelope with no signers", errInvalidWebhookEvent)
		}
		// Completion requires every signer signed; a bare completed event
		// (or a snapshot with unsigned/misspelled statuses) must not seal
		// an envelope whose signers never actually signed.
		for _, signer := range env.Signers {
			if signer.Status != store.SignerSigned {
				return false, fmt.Errorf("%w: envelope.completed received before signer %q signed", errInvalidWebhookEvent, signer.ID)
			}
		}
		env.Status = store.EnvelopeCompleted
		env.CompletedAt = &eventTime
	case "envelope.declined":
		env.Status = store.EnvelopeDeclined
	case "envelope.voided":
		env.Status = store.EnvelopeVoided
	case "envelope.expired":
		env.Status = store.EnvelopeExpired
	}

	if err := store.UpdateEnvelope(ctx, st, env); err != nil {
		return false, err
	}
	return true, nil
}

func (c *SignuDocClient) auditWebhook(ctx context.Context, env *store.Envelope, ev SignuDocWebhookEvent) {
	if c.audit != nil {
		c.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: env.TenantID, ActorID: "signudoc-webhook", Action: "signudoc.webhook." + ev.Event,
			ResourceType: "envelope", ResourceID: env.ID,
			Details: map[string]any{"external_id": ev.EnvelopeID, "signer_id": ev.SignerID},
		})
	}
}

func encodePubB64(pub []byte) string {
	return base64.StdEncoding.EncodeToString(pub)
}
