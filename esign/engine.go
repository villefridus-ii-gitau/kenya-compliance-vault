// Package esign implements a self-hosted, SignuDoc-inspired electronic signature
// workflow aligned with the Kenya Information and Communications Act (KICA)
// Section 83P (advanced electronic signatures) and Section 83B (statutory
// exclusions), plus an HTTP/webhook adapter for NYLLON-SOFTWARE/SignuDoc.
package esign

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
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

var (
	// ErrKICAExcludedDocument is returned when attempting to e-sign documents excluded
	// under KICA Section 83B (wills/codicils, negotiable instruments, documents of title).
	ErrKICAExcludedDocument = errors.New("document type is excluded from electronic signatures under KICA Section 83B")
	// ErrOutOfOrderSigner is returned when a sequential signer attempts to sign before prior signers complete.
	ErrOutOfOrderSigner = errors.New("signer cannot sign out of sequential order")
	// ErrInvalidSigningToken is returned when a signer's token does not match the stored SHA-256 hash.
	ErrInvalidSigningToken = errors.New("invalid or unauthorized signing token")
	// ErrSignerVerificationFailed indicates the application did not verify the supplied proof.
	ErrSignerVerificationFailed = errors.New("signer verification failed")
	// ErrSignerVerificationUnavailable indicates a verifier is required but unconfigured.
	ErrSignerVerificationUnavailable = errors.New("signer verification is not configured")
)

// ExcludedDocumentTypes is a snapshot of the built-in KICA Section 83B categories.
var ExcludedDocumentTypes = maps.Clone(excludedDocumentTypes)

var excludedDocumentTypes = map[string]bool{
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

// singularizeDocumentTypeToken strips a simple trailing plural ("wills" ->
// "will", "titles" -> "title") so rephrasings cannot evade the §83B list.
func singularize(token string) string {
	if len(token) > 3 && strings.HasSuffix(token, "s") && !strings.HasSuffix(token, "ss") {
		return token[:len(token)-1]
	}
	return token
}

// kicaExcluded reports whether a canonical document type falls under KICA
// §83B, including plural/rephrased forms and near-miss spellings that are
// clearly the excluded type in disguise. It returns the matched label.
func kicaExcluded(docType string) (bool, string) {
	tokens := strings.FieldsFunc(docType, func(r rune) bool { return r == '_' })
	singular := make([]string, len(tokens))
	for i, tok := range tokens {
		singular[i] = singularize(tok)
	}
	sing := strings.Join(singular, "_")
	if alias, ok := excludedDocumentAliases[sing]; ok {
		sing = alias
	}
	if excludedDocumentTypes[sing] || excludedDocumentTypes[docType] {
		return true, sing
	}
	has := func(w string) bool {
		for _, tok := range singular {
			if tok == w {
				return true
			}
		}
		return false
	}
	switch {
	case has("will"), has("codicil"), has("testament"), has("cheque"), has("negotiable"), has("promissory"):
		return true, sing
	case has("title") && (has("deed") || has("document") || has("land") || has("property")):
		return true, sing
	}
	candidates := make([]string, 0, len(excludedDocumentTypes))
	for k := range excludedDocumentTypes {
		candidates = append(candidates, k)
	}
	if sug := values.Closest(sing, candidates); sug != "" {
		return true, sug
	}
	return false, ""
}

// validateFieldGeometry rejects negative or non-finite page/coordinate
// values (zero means unplaced and remains acceptable for native fields).
func validateFieldGeometry(f store.SignatureField) error {
	if f.Page < 0 {
		return fmt.Errorf("page must not be negative (got %d)", f.Page)
	}
	for name, v := range map[string]float64{"x": f.X, "y": f.Y, "width": f.Width, "height": f.Height} {
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("%s must be a finite non-negative number (got %v)", name, v)
		}
	}
	return nil
}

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

const defaultSigningExpiryDays = 7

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

// SignerChallenge identifies the exact signer and verification method for a proof.
type SignerChallenge struct {
	TenantID, EnvelopeID, SignerID, Method string
}

// SignerVerifier checks an OTP, PIN, or biometric proof using the host application's
// verification service. A nil error means the host verified the proof.
type SignerVerifier func(ctx context.Context, challenge SignerChallenge, proof string) error

// Engine manages native self-hosted signing workflows and KICA §83P cryptographic sealing.
type Engine struct {
	store        store.Store
	blobs        storage.BlobStore
	audit        *audit.Logger
	keyID        string
	pubKey       ed25519.PublicKey
	privKey      ed25519.PrivateKey
	verifySigner SignerVerifier
}

// safeCtx substitutes a background context for a nil one so a nil-context
// caller mistake does not panic inside context helpers or store calls.
func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

func (e *Engine) configured() error {
	if e == nil || isNilValue(e.store) || isNilValue(e.blobs) {
		return store.ErrNotConfigured
	}
	return nil
}

// NewEngine creates an e-signature Engine with the provided Ed25519 signing keys.
// If privKey is nil, a fresh Ed25519 key pair is generated automatically.
func NewEngine(st store.Store, blobs storage.BlobStore, aud *audit.Logger, keyID string, pub ed25519.PublicKey, priv ed25519.PrivateKey) (*Engine, error) {
	return NewEngineWithVerifier(st, blobs, aud, keyID, pub, priv, nil)
}

// NewEngineWithVerifier constructs an engine that can verify non-link signing proofs.
// coerceSigningKeys accepts hex/base64 encodings of Ed25519 keys (the forms
// key generators and config files actually emit) in addition to raw bytes:
// a 32-byte public key as 64 hex chars or 44 base64 chars, a private key as
// 128 hex chars, 88 base64 chars, a 44-char base64 seed, or a 64-char hex
// seed. Raw interpretations always win when they are valid, so a genuinely
// raw key is never reinterpreted.
func coerceSigningKeys(pub ed25519.PublicKey, priv ed25519.PrivateKey) (ed25519.PublicKey, ed25519.PrivateKey) {
	decode := func(s string, want int) []byte {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if dec, err := enc.DecodeString(s); err == nil && len(dec) == want {
				return dec
			}
		}
		if dec, err := hex.DecodeString(s); err == nil && len(dec) == want {
			return dec
		}
		return nil
	}
	if len(pub) != ed25519.PublicKeySize && len(pub) > 0 {
		if dec := decode(string(pub), ed25519.PublicKeySize); dec != nil {
			pub = ed25519.PublicKey(dec)
		}
	}
	if len(priv) != ed25519.PrivateKeySize && len(priv) > 0 {
		if dec := decode(string(priv), ed25519.PrivateKeySize); dec != nil {
			priv = ed25519.PrivateKey(dec)
		} else if dec := decode(string(priv), ed25519.SeedSize); dec != nil {
			priv = ed25519.NewKeyFromSeed(dec)
		}
	}
	// A 64-byte value that is hex for a 32-byte seed (and not a valid raw
	// private key encoding) is treated as the seed.
	if len(priv) == ed25519.PrivateKeySize {
		canonical := ed25519.NewKeyFromSeed(priv.Seed())
		if !bytes.Equal(priv, canonical) {
			if dec, err := hex.DecodeString(string(priv)); err == nil && len(dec) == ed25519.SeedSize {
				priv = ed25519.NewKeyFromSeed(dec)
			}
		}
	}
	return pub, priv
}

func NewEngineWithVerifier(st store.Store, blobs storage.BlobStore, aud *audit.Logger, keyID string, pub ed25519.PublicKey, priv ed25519.PrivateKey, verify SignerVerifier) (*Engine, error) {
	pub, priv = coerceSigningKeys(pub, priv)
	if isNilValue(st) || isNilValue(blobs) {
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
		canonical := ed25519.NewKeyFromSeed(priv.Seed())
		if !bytes.Equal(priv, canonical) {
			return nil, fmt.Errorf("%w: invalid private key encoding", crypto.ErrInvalidSigningKey)
		}
		priv = canonical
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
		store:        st,
		blobs:        blobs,
		audit:        aud,
		keyID:        keyID,
		pubKey:       bytes.Clone(pub),
		privKey:      priv,
		verifySigner: verify,
	}, nil
}

// CreateEnvelope validates KICA §83B exclusions, signer limits (1–10), and field
// definitions, then saves a draft Envelope bound to the vaulted Document's SHA-256.
func (e *Engine) CreateEnvelope(ctx context.Context, req CreateEnvelopeRequest) (*store.Envelope, error) {
	ctx = safeCtx(ctx)
	if err := e.configured(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.TenantID) == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	req.TenantID = strings.TrimSpace(req.TenantID)
	// Canonicalize before checking the KICA §83B exclusion list: "Will Codicil",
	// "WILL-CODICIL", "wills" and "last will & testament" are all the same
	// excluded document.
	docType := values.Canonical(req.DocumentType)
	if docType == "" {
		return nil, fmt.Errorf("document_type is required")
	}
	if excluded, label := kicaExcluded(docType); excluded {
		return nil, fmt.Errorf("%w: %q (matched excluded type %q)", ErrKICAExcludedDocument, req.DocumentType, label)
	}
	if alias, ok := excludedDocumentAliases[docType]; ok {
		docType = alias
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
	if doc.DisposedAt != nil || doc.DisposalPending {
		return nil, fmt.Errorf("cannot create envelope for disposed document %q", req.DocumentID)
	}
	if doc.TenantID != req.TenantID {
		return nil, store.ErrNotFound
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
	if req.ExpiresDays < 0 || req.ExpiresDays > 36500 {
		return nil, fmt.Errorf("expires_days must be between 0 and 36500")
	}

	signers := make([]store.Signer, len(req.Signers))
	signerIDs := make(map[string]bool, len(req.Signers))
	signerEmails := make(map[string]bool, len(req.Signers))
	explicitOrders := make(map[int]bool, len(req.Signers))
	for i, s := range req.Signers {
		s.Name = strings.TrimSpace(s.Name)
		s.Email = strings.TrimSpace(s.Email)
		if s.Name == "" || s.Email == "" {
			return nil, fmt.Errorf("signer[%d] requires name and email", i)
		}
		if !looksLikeEmail(s.Email) {
			return nil, fmt.Errorf("signer[%d] has an invalid email %q", i, s.Email)
		}
		if signerEmails[strings.ToLower(s.Email)] {
			return nil, fmt.Errorf("duplicate signer email %q", s.Email)
		}
		signerEmails[strings.ToLower(s.Email)] = true
		if s.ID == "" {
			s.ID = fmt.Sprintf("sig_%d", i+1)
		}
		if signerIDs[s.ID] {
			return nil, fmt.Errorf("duplicate signer id %q", s.ID)
		}
		signerIDs[s.ID] = true
		if s.Order <= 0 {
			s.Order = i + 1
		} else if mode == store.RoutingSequential {
			// Two signers sharing an explicit order in sequential routing
			// would both activate at send, silently parallelizing the
			// workflow the sender asked to be sequential.
			if explicitOrders[s.Order] {
				return nil, fmt.Errorf("duplicate signer order %d in sequential routing", s.Order)
			}
			explicitOrders[s.Order] = true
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
		signers[i] = store.Signer{
			ID: s.ID, Name: s.Name, Email: s.Email, Phone: s.Phone, Role: s.Role,
			Order: s.Order, VerificationMethod: s.VerificationMethod, Status: store.SignerPending,
		}
	}
	sort.SliceStable(signers, func(i, j int) bool { return signers[i].Order < signers[j].Order })

	fields := make([]store.SignatureField, len(req.Fields))
	fieldIDs := make(map[string]bool, len(req.Fields))
	for i, f := range req.Fields {
		fieldType, err := validFieldType(f.Type)
		if err != nil {
			return nil, fmt.Errorf("field[%d]: %w", i, err)
		}
		f.Type = fieldType
		if err := validateFieldGeometry(f); err != nil {
			return nil, fmt.Errorf("field[%d]: %w", i, err)
		}
		if !signerIDs[f.SignerID] {
			return nil, fmt.Errorf("field %q references unknown signer_id %q", f.ID, f.SignerID)
		}
		if f.ID == "" {
			f.ID = fmt.Sprintf("fld_%d", i+1)
		}
		if fieldIDs[f.ID] {
			return nil, fmt.Errorf("duplicate field id %q", f.ID)
		}
		fieldIDs[f.ID] = true
		if f.Type == store.FieldSignature || f.Type == store.FieldInitials {
			f.Value = nil
		}
		fields[i] = f
	}

	now := time.Now().UTC()
	var exp *time.Time
	if req.ExpiresDays > 0 {
		t := now.AddDate(0, 0, req.ExpiresDays)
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
		e.audit.RecordBestEffort(ctx, audit.Event{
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
	ctx = safeCtx(ctx)
	if err := e.configured(); err != nil {
		return nil, err
	}
	env, err := e.Get(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	if env.Status != store.EnvelopeDraft {
		return nil, fmt.Errorf("envelope %q cannot be sent from status %q", envelopeID, env.Status)
	}
	if env.ExternalProvider != "" && env.ExternalProvider != "native" {
		return nil, fmt.Errorf("envelope %q is managed by an external provider", env.ID)
	}
	if env.ExpiresAt != nil && !time.Now().Before(*env.ExpiresAt) {
		return nil, fmt.Errorf("envelope %q has expired", env.ID)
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
	if env.ExpiresAt == nil {
		expires := time.Now().UTC().AddDate(0, 0, defaultSigningExpiryDays)
		env.ExpiresAt = &expires
	}

	if err := store.UpdateEnvelope(ctx, e.store, env); err != nil {
		return nil, err
	}
	if e.audit != nil {
		e.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: env.TenantID, ActorID: actorID, Action: "esign.envelope.sent",
			ResourceType: "envelope", ResourceID: env.ID,
		})
	}
	return &SendResult{Envelope: env, SignerTokens: tokens}, nil
}

// validateFieldValue checks a signer-supplied value against the field's
// declared type so garbage ("banana" into a number field, a non-option into
// a dropdown) cannot be sealed into the envelope as if it were signed data.
// It returns the value to store (dropdown selections are canonicalized to
// the sender-declared option spelling).
func validateFieldValue(f *store.SignatureField, v any) (any, error) {
	if v == nil {
		return v, nil
	}
	switch f.Type {
	case store.FieldNumber:
		switch n := v.(type) {
		case json.Number:
			if _, err := n.Float64(); err != nil {
				return nil, fmt.Errorf("field %q (%s) must be a number", f.ID, f.Type)
			}
		case string:
			if _, err := strconv.ParseFloat(strings.TrimSpace(n), 64); err != nil {
				return nil, fmt.Errorf("field %q (%s) must be a number", f.ID, f.Type)
			}
		case float32, float64, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		default:
			return nil, fmt.Errorf("field %q (%s) must be a number", f.ID, f.Type)
		}
	case store.FieldCheckbox:
		switch b := v.(type) {
		case bool:
		case string:
			if !strings.EqualFold(b, "true") && !strings.EqualFold(b, "false") {
				return nil, fmt.Errorf("field %q (%s) must be true or false", f.ID, f.Type)
			}
		default:
			return nil, fmt.Errorf("field %q (%s) must be true or false", f.ID, f.Type)
		}
	case store.FieldDate:
		switch d := v.(type) {
		case time.Time:
		case string:
			s := strings.TrimSpace(d)
			if _, err := time.Parse("2006-01-02", s); err != nil {
				if _, err2 := time.Parse(time.RFC3339, s); err2 != nil {
					return nil, fmt.Errorf("field %q (%s) must be a date (YYYY-MM-DD)", f.ID, f.Type)
				}
			}
		default:
			return nil, fmt.Errorf("field %q (%s) must be a date (YYYY-MM-DD)", f.ID, f.Type)
		}
	case store.FieldDropdown, store.FieldRadio:
		if len(f.Options) > 0 {
			got := strings.TrimSpace(fmt.Sprint(v))
			for _, opt := range f.Options {
				if strings.EqualFold(got, strings.TrimSpace(opt)) {
					return opt, nil
				}
			}
			return nil, fmt.Errorf("field %q (%s) must be one of: %s", f.ID, f.Type, strings.Join(f.Options, ", "))
		}
	}
	return v, nil
}

// Sign executes a signer's signature, checks sequential ordering and sole-control
// verification, populates assigned fields, and seals the envelope once all signers complete.
func (e *Engine) Sign(ctx context.Context, req SignRequest) (*store.Envelope, error) {
	ctx = safeCtx(ctx)
	if err := e.configured(); err != nil {
		return nil, err
	}
	env, err := e.Get(ctx, req.TenantID, req.EnvelopeID)
	if err != nil {
		return nil, err
	}
	signer, err := activeSigner(env, req.SignerID, req.Token)
	if err != nil {
		return nil, err
	}

	// Reject field values that do not belong to this signer instead of
	// silently dropping them (a mistyped field id would otherwise lose data
	// the signer believed they had supplied).
	for key := range req.FieldValues {
		assigned := false
		for i := range env.Fields {
			if env.Fields[i].ID == key && env.Fields[i].SignerID == signer.ID {
				assigned = true
				break
			}
		}
		if !assigned {
			return nil, fmt.Errorf("field_values contains %q which is not a field assigned to signer %q", key, signer.ID)
		}
	}
	// Populate and validate required fields assigned to this signer
	for i := range env.Fields {
		f := &env.Fields[i]
		if f.SignerID != signer.ID {
			continue
		}
		if v, exists := req.FieldValues[f.ID]; exists {
			validated, err := validateFieldValue(f, v)
			if err != nil {
				return nil, err
			}
			f.Value = validated
		} else if f.Type == store.FieldSignature && req.SignatureText != "" {
			f.Value = req.SignatureText
		} else if f.Type == store.FieldSignature || f.Type == store.FieldInitials {
			// Legacy drafts could carry values supplied by the sender.
			f.Value = nil
		} else if f.Type == store.FieldDate && f.Value == nil {
			f.Value = time.Now().UTC().Format("2006-01-02")
		}
		if f.Required && (f.Value == nil || strings.TrimSpace(fmt.Sprint(f.Value)) == "") {
			return nil, fmt.Errorf("required field %q (%s) must be completed before signing", f.ID, f.Type)
		}
	}

	switch signer.VerificationMethod {
	case "", "link":
	case "otp", "pin", "biometric":
		if e.verifySigner == nil {
			return nil, ErrSignerVerificationUnavailable
		}
		if strings.TrimSpace(req.VerificationCode) == "" {
			return nil, fmt.Errorf("%w: %s requires verification_code", ErrSignerVerificationFailed, signer.VerificationMethod)
		}
		challenge := SignerChallenge{TenantID: env.TenantID, EnvelopeID: env.ID, SignerID: signer.ID, Method: signer.VerificationMethod}
		if err := e.verifySigner(ctx, challenge, req.VerificationCode); err != nil {
			return nil, ErrSignerVerificationFailed
		}
	default:
		return nil, ErrSignerVerificationUnavailable
	}

	now := time.Now().UTC()
	signer.Status = store.SignerSigned
	signer.TokenHash = ""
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
		activateNextSigners(env.Signers)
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

	if err := store.UpdateEnvelope(ctx, e.store, env); err != nil {
		return nil, err
	}
	if e.audit != nil {
		action := "esign.signer.signed"
		if allSigned {
			action = "esign.envelope.completed"
		}
		e.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: env.TenantID, ActorID: signer.ID, ActorRole: signer.Role, Action: action,
			ResourceType: "envelope", ResourceID: env.ID, IPAddress: req.IPAddress,
			Details: map[string]any{"signer_order": signer.Order, "completed": allSigned},
		})
	}
	return env, nil
}

func activeSigner(env *store.Envelope, signerID, token string) (*store.Signer, error) {
	if env.Status != store.EnvelopeSent && env.Status != store.EnvelopeInProgress {
		return nil, fmt.Errorf("envelope %q cannot be signed or declined from status %q", env.ID, env.Status)
	}
	if env.ExpiresAt != nil && !time.Now().Before(*env.ExpiresAt) {
		return nil, fmt.Errorf("envelope %q has expired", env.ID)
	}
	if env.ExternalProvider != "" && env.ExternalProvider != "native" {
		return nil, fmt.Errorf("envelope %q is managed by an external provider", env.ID)
	}
	for i := range env.Signers {
		signer := &env.Signers[i]
		if signer.ID != signerID {
			continue
		}
		if signer.TokenHash == "" || !crypto.HashEqual(crypto.SHA256Hex([]byte(token)), signer.TokenHash) {
			return nil, ErrInvalidSigningToken
		}
		if signer.Status != store.SignerActive && signer.Status != store.SignerViewed {
			return nil, ErrOutOfOrderSigner
		}
		return signer, nil
	}
	return nil, ErrInvalidSigningToken
}

func activateNextSigners(signers []store.Signer) {
	nextOrder := math.MaxInt
	for _, s := range signers {
		if s.Status == store.SignerActive || s.Status == store.SignerViewed {
			return
		}
		if s.Status == store.SignerPending {
			nextOrder = min(nextOrder, s.Order)
		}
	}
	for i := range signers {
		if signers[i].Status == store.SignerPending && signers[i].Order == nextOrder {
			signers[i].Status = store.SignerActive
		}
	}
}

// Decline marks the envelope declined by signerID with a recorded reason.
func (e *Engine) Decline(ctx context.Context, tenantID, envelopeID, signerID, token, reason string) (*store.Envelope, error) {
	ctx = safeCtx(ctx)
	if err := e.configured(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(reason) == "" {
		return nil, fmt.Errorf("decline reason is required")
	}
	env, err := e.Get(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	signer, err := activeSigner(env, signerID, token)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	signer.Status = store.SignerDeclined
	signer.DeclinedAt = &now
	signer.DeclineReason = reason
	env.Status = store.EnvelopeDeclined
	for i := range env.Signers {
		env.Signers[i].TokenHash = ""
	}

	if err := store.UpdateEnvelope(ctx, e.store, env); err != nil {
		return nil, err
	}
	if e.audit != nil {
		e.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: env.TenantID, ActorID: signerID, Action: "esign.envelope.declined",
			ResourceType: "envelope", ResourceID: env.ID, Details: map[string]any{"reason": reason},
		})
	}
	return env, nil
}

// Get returns an Envelope by tenant and ID.
func (e *Engine) Get(ctx context.Context, tenantID, envelopeID string) (*store.Envelope, error) {
	ctx = safeCtx(ctx)
	if e == nil || isNilValue(e.store) {
		return nil, store.ErrNotConfigured
	}
	env, err := e.store.GetEnvelope(ctx, tenantID, envelopeID)
	if err != nil {
		return nil, err
	}
	if env.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	return env, nil
}

// List returns Envelopes matching f.
func (e *Engine) List(ctx context.Context, f store.Filter) ([]*store.Envelope, error) {
	ctx = safeCtx(ctx)
	if e == nil || isNilValue(e.store) {
		return nil, store.ErrNotConfigured
	}
	return e.store.ListEnvelopes(ctx, f)
}
