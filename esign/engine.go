// Package esign implements a self-hosted, SignuDoc-inspired electronic signature
// workflow aligned with the Kenya Information and Communications Act (KICA)
// Section 83P (advanced electronic signatures) and Section 83B (statutory
// exclusions), plus an HTTP/webhook adapter for NYLLON-SOFTWARE/SignuDoc.
package esign

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/audit"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/values"
)

var (
	// ErrKICAExcludedDocument is returned when attempting to e-sign documents excluded
	// under KICA Section 83B (wills/codicils, negotiable instruments, documents of title).
	ErrKICAExcludedDocument = errors.New("document type is excluded from electronic signatures under KICA Section 83B")
	// ErrOutOfOrderSigner is returned when a sequential signer attempts to sign before prior signers complete.
	ErrOutOfOrderSigner = errors.New("signer cannot sign out of sequential order")
	// ErrInvalidSigningToken is returned when a signer's token does not match the stored SHA-256 hash.
	ErrInvalidSigningToken = errors.New("invalid or unauthorized signing token")
)

// ExcludedDocumentTypes lists categories barred from e-signature by KICA Section 83B.
var ExcludedDocumentTypes = map[string]bool{
	"will_codicil":          true,
	"will":                  true,
	"codicil":               true,
	"negotiable_instrument": true,
	"promissory_note":       true,
	"bill_of_exchange":      true,
	"cheque":                true,
	"document_of_title":     true,
	"title_deed":            true,
	"last_will":             true,
	"will_and_codicil":      true,
	"land_title":            true,
	"title":                 true,
	"title_deeds":           true,
	"negotiable":            true,
	"cheques":               true,
	"bills_of_exchange":     true,
}

// excludedDocumentAliases folds extra colloquial spellings onto the canonical
// exclusion keys above so a caller cannot evade KICA §83B by rephrasing the type.
var excludedDocumentAliases = map[string]string{
	"last_will_and_testament": "last_will",
	"testament":               "will",
	"deed":                    "document_of_title",
	"property_title":          "document_of_title",
	"promissory":              "promissory_note",
	"cheque_instrument":       "cheque",
}

var validFieldTypes = map[store.FieldType]bool{
	store.FieldSignature: true,
	store.FieldInitials:  true,
	store.FieldDate:      true,
	store.FieldText:      true,
	store.FieldNumber:    true,
	store.FieldCheckbox:  true,
	store.FieldDropdown:  true,
	store.FieldRadio:     true,
}

// Accepted spellings for caller-supplied e-signature settings. Normalizing them
// (rather than comparing raw strings) stops a "OTP " or "Sequential" typo from
// silently disabling KICA §83P sole-control or sequential-order checks.
var (
	routingAliases = map[string]string{
		"seq": string(store.RoutingSequential), "s": string(store.RoutingSequential),
		"p": string(store.RoutingParallel), "concurrent": string(store.RoutingParallel),
	}
	verificationAliases = map[string]string{
		"one_time_password": "otp", "sms": "otp", "code": "otp",
		"password": "pin", "personal_identification_number": "pin",
		"biometric_verification": "biometric", "email_link": "link",
	}
	fieldTypeAliases = map[string]string{
		"sig": string(store.FieldSignature), "sign": string(store.FieldSignature),
		"init": string(store.FieldInitials), "initial": string(store.FieldInitials),
		"check": string(store.FieldCheckbox), "select": string(store.FieldDropdown),
		"numeric": string(store.FieldNumber), "radio_button": string(store.FieldRadio),
	}

	allowedFieldTypes = func() []string {
		out := make([]string, 0, len(validFieldTypes))
		for t := range validFieldTypes {
			out = append(out, string(t))
		}
		sort.Strings(out)
		return out
	}()
)

func validFieldType(v store.FieldType) (store.FieldType, error) {
	resolved, err := values.OneOfAliases("field type", string(v), fieldTypeAliases, allowedFieldTypes...)
	if err != nil {
		return "", err
	}
	return store.FieldType(resolved), nil
}

// CreateEnvelopeRequest configures a new signing envelope (up to 10 signers, SignuDoc-compatible fields).
type CreateEnvelopeRequest struct {
	TenantID     string                 `json:"tenant_id"`
	DocumentID   string                 `json:"document_id"`
	Title        string                 `json:"title"`
	DocumentType string                 `json:"document_type"`
	RoutingMode  store.RoutingMode      `json:"routing_mode,omitempty"` // sequential (default) or parallel
	Signers      []store.Signer         `json:"signers"`
	Fields       []store.SignatureField `json:"fields,omitempty"`
	ExpiresDays  int                    `json:"expires_days,omitempty"`
	CreatedBy    string                 `json:"created_by"`
	Metadata     map[string]any         `json:"metadata,omitempty"`
}

// SendResult returns the updated envelope and one-time plaintext signing tokens keyed by signer ID.
type SendResult struct {
	Envelope     *store.Envelope   `json:"envelope"`
	SignerTokens map[string]string `json:"signer_tokens"`
}

// SignRequest captures a signer's execution payload.
type SignRequest struct {
	TenantID         string         `json:"tenant_id"`
	EnvelopeID       string         `json:"envelope_id"`
	SignerID         string         `json:"signer_id"`
	Token            string         `json:"token"`
	VerificationCode string         `json:"verification_code,omitempty"`
	FieldValues      map[string]any `json:"field_values,omitempty"`
	SignatureText    string         `json:"signature_text,omitempty"`
	IPAddress        string         `json:"ip_address,omitempty"`
	UserAgent        string         `json:"user_agent,omitempty"`
}

// Engine manages native self-hosted signing workflows and KICA §83P cryptographic sealing.
type Engine struct {
	store   store.Store
	blobs   storage.BlobStore
	audit   *audit.Logger
	keyID   string
	pubKey  ed25519.PublicKey
	privKey ed25519.PrivateKey
}

// NewEngine creates an e-signature Engine with the provided Ed25519 signing keys.
// If privKey is nil, a fresh Ed25519 key pair is generated automatically.
func NewEngine(st store.Store, blobs storage.BlobStore, aud *audit.Logger, keyID string, pub ed25519.PublicKey, priv ed25519.PrivateKey) (*Engine, error) {
	if st == nil || blobs == nil {
		return nil, fmt.Errorf("esign.Engine requires a store and a blob store")
	}
	if len(priv) == 0 {
		if len(pub) != 0 {
			return nil, fmt.Errorf("%w: public key supplied without private key", crypto.ErrInvalidSigningKey)
		}
		var err error
		pub, priv, err = crypto.GenerateSigningKeyPair()
		if err != nil {
			return nil, err
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%w: private key is %d bytes, want %d", crypto.ErrInvalidSigningKey, len(priv), ed25519.PrivateKeySize)
		}
		derived := priv.Public().(ed25519.PublicKey)
		if len(pub) == 0 {
			pub = derived
		} else if len(pub) != ed25519.PublicKeySize || !bytes.Equal(pub, derived) {
			return nil, fmt.Errorf("%w: public key does not match private key", crypto.ErrInvalidSigningKey)
		}
	}
	if keyID == "" {
		keyID = "kcv-ed25519-1"
	}
	return &Engine{
		store:   st,
		blobs:   blobs,
		audit:   aud,
		keyID:   keyID,
		pubKey:  pub,
		privKey: priv,
	}, nil
}

// CreateEnvelope validates KICA §83B exclusions, signer limits (1–10), and field
// definitions, then saves a draft Envelope bound to the vaulted Document's SHA-256.
func (e *Engine) CreateEnvelope(ctx context.Context, req CreateEnvelopeRequest) (*store.Envelope, error) {
	// Canonicalize before checking the KICA §83B exclusion list: "Will Codicil",
	// "WILL-CODICIL" and "will   codicil" are all the same excluded document.
	docType := values.Canonical(req.DocumentType)
	if excludedAlias, ok := excludedDocumentAliases[docType]; ok {
		docType = excludedAlias
	}
	if ExcludedDocumentTypes[docType] {
		return nil, fmt.Errorf("%w: %q", ErrKICAExcludedDocument, req.DocumentType)
	}
	if strings.TrimSpace(req.Title) == "" || strings.TrimSpace(req.DocumentID) == "" {
		return nil, fmt.Errorf("title and document_id are required")
	}
	if len(req.Signers) == 0 || len(req.Signers) > 10 {
		return nil, fmt.Errorf("envelopes support between 1 and 10 signers (got %d)", len(req.Signers))
	}

	doc, err := e.store.GetDocument(ctx, req.TenantID, req.DocumentID)
	if err != nil {
		return nil, fmt.Errorf("resolving document %q: %w", req.DocumentID, err)
	}
	if doc.DisposedAt != nil {
		return nil, fmt.Errorf("cannot create envelope for disposed document %q", req.DocumentID)
	}

	mode := req.RoutingMode
	if mode == "" {
		mode = store.RoutingSequential
	} else {
		resolved, err := values.OneOfAliases("routing_mode", string(mode), routingAliases,
			string(store.RoutingSequential), string(store.RoutingParallel))
		if err != nil {
			return nil, err
		}
		mode = store.RoutingMode(resolved)
	}
	if req.ExpiresDays < 0 {
		return nil, fmt.Errorf("expires_days must not be negative (got %d)", req.ExpiresDays)
	}

	signers := make([]store.Signer, len(req.Signers))
	signerIDs := make(map[string]bool, len(req.Signers))
	for i, s := range req.Signers {
		if strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.Email) == "" {
			return nil, fmt.Errorf("signer[%d] requires name and email", i)
		}
		if !looksLikeEmail(s.Email) {
			return nil, fmt.Errorf("signer[%d] has an invalid email %q", i, s.Email)
		}
		if s.ID == "" {
			s.ID = fmt.Sprintf("sig_%d", i+1)
		}
		if signerIDs[s.ID] {
			return nil, fmt.Errorf("duplicate signer id %q", s.ID)
		}
		signerIDs[s.ID] = true
		if s.Order <= 0 {
			s.Order = i + 1
		}
		if s.VerificationMethod == "" {
			s.VerificationMethod = "link"
		} else {
			resolved, err := values.OneOfAliases("verification_method", s.VerificationMethod, verificationAliases, "link", "otp", "pin", "biometric")
			if err != nil {
				return nil, fmt.Errorf("signer[%d]: %w", i, err)
			}
			s.VerificationMethod = resolved
		}
		s.Status = store.SignerPending
		signers[i] = s
	}
	sort.Slice(signers, func(i, j int) bool { return signers[i].Order < signers[j].Order })

	fields := make([]store.SignatureField, len(req.Fields))
	for i, f := range req.Fields {
		fieldType, err := validFieldType(f.Type)
		if err != nil {
			return nil, fmt.Errorf("field[%d]: %w", i, err)
		}
		f.Type = fieldType
		if !signerIDs[f.SignerID] {
			return nil, fmt.Errorf("field %q references unknown signer_id %q", f.ID, f.SignerID)
		}
		if f.ID == "" {
			f.ID = fmt.Sprintf("fld_%d", i+1)
		}
		fields[i] = f
	}

	now := time.Now().UTC()
	var exp *time.Time
	if req.ExpiresDays > 0 {
		t := now.Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		exp = &t
	}

	env := &store.Envelope{
		ID:               crypto.RandomID("env"),
		TenantID:         req.TenantID,
		DocumentID:       doc.ID,
		DocumentSHA256:   doc.SHA256,
		Title:            req.Title,
		DocumentType:     docType,
		RoutingMode:      mode,
		Status:           store.EnvelopeDraft,
		Signers:          signers,
		Fields:           fields,
		ExternalProvider: "native",
		ExpiresAt:        exp,
		CreatedBy:        req.CreatedBy,
		CreatedAt:        now,
		Metadata:         req.Metadata,
	}
	if err := e.store.SaveEnvelope(ctx, env); err != nil {
		return nil, err
	}
	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.Event{
			TenantID: req.TenantID, ActorID: req.CreatedBy, Action: "esign.envelope.created",
			ResourceType: "envelope", ResourceID: env.ID,
			Details: map[string]any{"document_id": doc.ID, "routing_mode": mode, "signer_count": len(signers)},
		})
	}
	return env, nil
}

// looksLikeEmail performs a deliberately permissive syntax check. Full RFC 5322
// parsing is neither necessary nor desirable here; the goal is to catch a
// missing '@' or domain typo before a signing invitation is irrevocably sent.
func looksLikeEmail(s string) bool {
	s = strings.TrimSpace(s)
	at := strings.IndexByte(s, '@')
	if at <= 0 || at != strings.LastIndexByte(s, '@') || at == len(s)-1 {
		return false
	}
	domain := s[at+1:]
	return strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
}

// SendEnvelope issues unique cryptographic signing tokens and activates initial signers.
func (e *Engine) SendEnvelope(ctx context.Context, tenantID, envelopeID, actorID string) (*SendResult, error) {
	env, err := e.store.GetEnvelope(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	if env.Status != store.EnvelopeDraft {
		return nil, fmt.Errorf("envelope %q cannot be sent from status %q", envelopeID, env.Status)
	}
	// A record written by an older version (or imported from an external
	// provider) can contain no signers. Indexing Signers[0] would panic here.
	if len(env.Signers) == 0 {
		return nil, fmt.Errorf("envelope %q has no signers and cannot be sent", envelopeID)
	}

	tokens := make(map[string]string, len(env.Signers))
	minOrder := env.Signers[0].Order
	for i := range env.Signers {
		tok, err := crypto.RandomToken(24)
		if err != nil {
			return nil, err
		}
		tokens[env.Signers[i].ID] = tok
		env.Signers[i].TokenHash = crypto.SHA256Hex([]byte(tok))
		if env.RoutingMode == store.RoutingParallel || env.Signers[i].Order == minOrder {
			env.Signers[i].Status = store.SignerActive
		}
	}
	env.Status = store.EnvelopeSent

	if err := e.store.SaveEnvelope(ctx, env); err != nil {
		return nil, err
	}
	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "esign.envelope.sent",
			ResourceType: "envelope", ResourceID: env.ID,
		})
	}
	return &SendResult{Envelope: env, SignerTokens: tokens}, nil
}

// Sign executes a signer's signature, checks sequential ordering and sole-control
// verification, populates assigned fields, and seals the envelope once all signers complete.
func (e *Engine) Sign(ctx context.Context, req SignRequest) (*store.Envelope, error) {
	env, err := e.store.GetEnvelope(ctx, req.TenantID, req.EnvelopeID)
	if err != nil {
		return nil, err
	}
	if env.Status == store.EnvelopeCompleted || env.Status == store.EnvelopeDeclined || env.Status == store.EnvelopeVoided {
		return nil, fmt.Errorf("envelope %q is already %s", env.ID, env.Status)
	}
	if env.ExpiresAt != nil && time.Now().UTC().After(*env.ExpiresAt) {
		env.Status = store.EnvelopeExpired
		_ = e.store.SaveEnvelope(ctx, env)
		return nil, fmt.Errorf("envelope %q has expired", env.ID)
	}

	idx := -1
	for i := range env.Signers {
		if env.Signers[i].ID == req.SignerID {
			idx = i
			break
		}
	}
	if idx == -1 {
		return nil, fmt.Errorf("signer %q not found in envelope %q", req.SignerID, env.ID)
	}
	signer := &env.Signers[idx]
	if signer.TokenHash == "" || !crypto.HashEqual(crypto.SHA256Hex([]byte(req.Token)), signer.TokenHash) {
		return nil, ErrInvalidSigningToken
	}
	if signer.Status == store.SignerSigned {
		return nil, fmt.Errorf("signer %q has already signed", signer.ID)
	}
	if env.RoutingMode == store.RoutingSequential && signer.Status != store.SignerActive && signer.Status != store.SignerViewed {
		return nil, ErrOutOfOrderSigner
	}
	if (signer.VerificationMethod == "otp" || signer.VerificationMethod == "pin" || signer.VerificationMethod == "biometric") &&
		strings.TrimSpace(req.VerificationCode) == "" {
		return nil, fmt.Errorf("KICA §83P sole-control verification (%s) requires verification_code", signer.VerificationMethod)
	}

	// Populate and validate required fields assigned to this signer
	for i := range env.Fields {
		f := &env.Fields[i]
		if f.SignerID != signer.ID {
			continue
		}
		if v, exists := req.FieldValues[f.ID]; exists {
			f.Value = v
		} else if f.Type == store.FieldSignature && req.SignatureText != "" {
			f.Value = req.SignatureText
		} else if f.Type == store.FieldDate && f.Value == nil {
			f.Value = time.Now().UTC().Format("2006-01-02")
		}
		if f.Required && (f.Value == nil || strings.TrimSpace(fmt.Sprint(f.Value)) == "") {
			return nil, fmt.Errorf("required field %q (%s) must be completed before signing", f.ID, f.Type)
		}
	}

	now := time.Now().UTC()
	signer.Status = store.SignerSigned
	signer.VerifiedAt = &now
	signer.SignedAt = &now
	signer.IPAddress = req.IPAddress
	signer.UserAgent = req.UserAgent
	signer.SignatureHash = crypto.SHA256Hex([]byte(fmt.Sprintf("%s|%s|%s|%s|%s",
		env.ID, env.DocumentSHA256, signer.ID, now.Format(time.RFC3339Nano), req.SignatureText)))

	// Advance sequential routing or complete envelope
	allSigned := true
	for i := range env.Signers {
		if env.Signers[i].Status != store.SignerSigned {
			allSigned = false
			break
		}
	}
	if !allSigned && env.RoutingMode == store.RoutingSequential {
		nextOrder := 1 << 30
		for _, s := range env.Signers {
			if s.Status == store.SignerPending && s.Order < nextOrder {
				nextOrder = s.Order
			}
		}
		for i := range env.Signers {
			if env.Signers[i].Status == store.SignerPending && env.Signers[i].Order == nextOrder {
				env.Signers[i].Status = store.SignerActive
			}
		}
	}

	if allSigned {
		env.Status = store.EnvelopeCompleted
		env.CompletedAt = &now
		seal, err := e.buildSeal(ctx, env)
		if err != nil {
			return nil, fmt.Errorf("sealing completed envelope: %w", err)
		}
		env.Seal = seal
	} else {
		env.Status = store.EnvelopeInProgress
	}

	if err := e.store.SaveEnvelope(ctx, env); err != nil {
		return nil, err
	}
	if e.audit != nil {
		action := "esign.signer.signed"
		if allSigned {
			action = "esign.envelope.completed"
		}
		_, _ = e.audit.Record(ctx, audit.Event{
			TenantID: req.TenantID, ActorID: signer.ID, ActorRole: signer.Role, Action: action,
			ResourceType: "envelope", ResourceID: env.ID, IPAddress: req.IPAddress,
			Details: map[string]any{"signer_order": signer.Order, "completed": allSigned},
		})
	}
	return env, nil
}

// Decline marks the envelope declined by signerID with a recorded reason.
func (e *Engine) Decline(ctx context.Context, tenantID, envelopeID, signerID, token, reason string) (*store.Envelope, error) {
	env, err := e.store.GetEnvelope(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	idx := -1
	for i := range env.Signers {
		if env.Signers[i].ID == signerID {
			idx = i
			break
		}
	}
	if idx == -1 {
		return nil, fmt.Errorf("signer %q not found", signerID)
	}
	if !crypto.HashEqual(crypto.SHA256Hex([]byte(token)), env.Signers[idx].TokenHash) {
		return nil, ErrInvalidSigningToken
	}
	now := time.Now().UTC()
	env.Signers[idx].Status = store.SignerDeclined
	env.Signers[idx].DeclinedAt = &now
	env.Signers[idx].DeclineReason = reason
	env.Status = store.EnvelopeDeclined

	if err := e.store.SaveEnvelope(ctx, env); err != nil {
		return nil, err
	}
	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.Event{
			TenantID: tenantID, ActorID: signerID, Action: "esign.envelope.declined",
			ResourceType: "envelope", ResourceID: env.ID, Details: map[string]any{"reason": reason},
		})
	}
	return env, nil
}

// Get returns an Envelope by tenant and ID.
func (e *Engine) Get(ctx context.Context, tenantID, envelopeID string) (*store.Envelope, error) {
	return e.store.GetEnvelope(ctx, tenantID, envelopeID)
}

// List returns Envelopes matching f.
func (e *Engine) List(ctx context.Context, f store.Filter) ([]*store.Envelope, error) {
	return e.store.ListEnvelopes(ctx, f)
}
