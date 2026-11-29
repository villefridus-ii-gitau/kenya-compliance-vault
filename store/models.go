// Package store defines the database-agnostic persistence contracts, domain
// models, and SplitStore hybrid routing for Kenya Compliance Vault.
//
// Implementations in store/sql and store/nosql allow the compliance vault to:
//   - Share the host application's PostgreSQL, MySQL, or SQLite database (with kcv_ table prefix or dedicated schema)
//   - Run in a separate dedicated compliance database
//   - Isolate immutable audit logs into a dedicated secondary database via SplitStore
//   - Run over NoSQL document stores (MongoDB, Redis, DynamoDB, or in-memory)
package store

import (
	"bytes"
	"encoding/json"
	"time"
)

// DataClassification tracks Kenya DPA sensitivity levels for vaulted documents.
type DataClassification string

const (
	ClassPublic          DataClassification = "public"
	ClassInternal        DataClassification = "internal"
	ClassPersonal        DataClassification = "personal"
	ClassSensitiveHealth DataClassification = "sensitive_health"
)

// Document records metadata for an encrypted file stored in BlobStore.
type Document struct {
	Revision          uint64             `json:"revision,omitempty"`
	ID                string             `json:"id"`
	TenantID          string             `json:"tenant_id"`
	OwnerID           string             `json:"owner_id"`
	Category          string             `json:"category"`
	FileName          string             `json:"file_name"`
	ContentType       string             `json:"content_type"`
	BlobKey           string             `json:"blob_key"`
	SHA256            string             `json:"sha256"`
	SizeBytes         int64              `json:"size_bytes"`
	Encrypted         bool               `json:"encrypted"`
	Classification    DataClassification `json:"classification"`
	RetentionPolicyID string             `json:"retention_policy_id,omitempty"`
	RetainUntil       *time.Time         `json:"retain_until,omitempty"`
	LegalHold         bool               `json:"legal_hold"`
	LegalHoldReason   string             `json:"legal_hold_reason,omitempty"`
	DisposalPending   bool               `json:"disposal_pending,omitempty"`
	DisposedAt        *time.Time         `json:"disposed_at,omitempty"`
	CreatedAt         time.Time          `json:"created_at"`
	Metadata          map[string]any     `json:"metadata,omitempty"`
}

// UnmarshalJSON preserves exact numeric metadata across document state changes.
func (d *Document) UnmarshalJSON(raw []byte) error {
	type document Document
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode((*document)(d))
}

// RoutingMode controls whether signers execute sequentially or in parallel.
type RoutingMode string

const (
	RoutingSequential RoutingMode = "sequential"
	RoutingParallel   RoutingMode = "parallel"
)

// EnvelopeStatus tracks the lifecycle of an electronic signature envelope.
type EnvelopeStatus string

const (
	EnvelopeDraft      EnvelopeStatus = "draft"
	EnvelopeSent       EnvelopeStatus = "sent"
	EnvelopeInProgress EnvelopeStatus = "in_progress"
	EnvelopeCompleted  EnvelopeStatus = "completed"
	EnvelopeDeclined   EnvelopeStatus = "declined"
	EnvelopeVoided     EnvelopeStatus = "voided"
	EnvelopeExpired    EnvelopeStatus = "expired"
)

// SignerStatus tracks an individual recipient's signing state.
type SignerStatus string

const (
	SignerPending  SignerStatus = "pending"
	SignerActive   SignerStatus = "active"
	SignerViewed   SignerStatus = "viewed"
	SignerSigned   SignerStatus = "signed"
	SignerDeclined SignerStatus = "declined"
)

// Signer represents a participant in a SignuDoc-compatible signing envelope.
type Signer struct {
	ID                 string       `json:"id"`
	Name               string       `json:"name"`
	Email              string       `json:"email"`
	Phone              string       `json:"phone,omitempty"`
	Role               string       `json:"role"`
	Order              int          `json:"order"`
	Status             SignerStatus `json:"status"`
	TokenHash          string       `json:"token_hash,omitempty"`
	VerificationMethod string       `json:"verification_method,omitempty"` // link, otp, biometric, pin
	VerifiedAt         *time.Time   `json:"verified_at,omitempty"`
	SignedAt           *time.Time   `json:"signed_at,omitempty"`
	DeclinedAt         *time.Time   `json:"declined_at,omitempty"`
	DeclineReason      string       `json:"decline_reason,omitempty"`
	IPAddress          string       `json:"ip_address,omitempty"`
	UserAgent          string       `json:"user_agent,omitempty"`
	SignatureHash      string       `json:"signature_hash,omitempty"`
}

// FieldType enumerates SignuDoc-compatible form field types.
type FieldType string

const (
	FieldSignature FieldType = "signature"
	FieldInitials  FieldType = "initials"
	FieldDate      FieldType = "date"
	FieldText      FieldType = "text"
	FieldNumber    FieldType = "number"
	FieldCheckbox  FieldType = "checkbox"
	FieldDropdown  FieldType = "dropdown"
	FieldRadio     FieldType = "radio"
)

// SignatureField defines a fillable or signable field placed on a document page.
type SignatureField struct {
	ID       string    `json:"id"`
	SignerID string    `json:"signer_id"`
	Type     FieldType `json:"type"`
	Page     int       `json:"page"`
	X        float64   `json:"x"`
	Y        float64   `json:"y"`
	Width    float64   `json:"width"`
	Height   float64   `json:"height"`
	Required bool      `json:"required"`
	Label    string    `json:"label,omitempty"`
	Value    any       `json:"value,omitempty"`
	Options  []string  `json:"options,omitempty"`
}

// CryptographicSeal records an Ed25519 seal over the document and signing transcript.
type CryptographicSeal struct {
	Version        int       `json:"version,omitempty"`
	Algorithm      string    `json:"algorithm"`
	KeyID          string    `json:"key_id"`
	PublicKeyB64   string    `json:"public_key_b64"`
	DocumentSHA256 string    `json:"document_sha256"`
	TranscriptSHA  string    `json:"transcript_sha256"`
	SignatureB64   string    `json:"signature_b64"`
	SealedAt       time.Time `json:"sealed_at"`
	KICACompliant  bool      `json:"kica_compliant"` // Historical field retained in signed payloads.
	StandardRef    string    `json:"standard_ref"`
}

// Envelope manages a multi-signer document agreement workflow.
type Envelope struct {
	Revision         uint64             `json:"revision,omitempty"`
	ID               string             `json:"id"`
	TenantID         string             `json:"tenant_id"`
	DocumentID       string             `json:"document_id"`
	DocumentSHA256   string             `json:"document_sha256"`
	Title            string             `json:"title"`
	DocumentType     string             `json:"document_type"` // e.g. care_agreement, consent_form, franchise_contract
	RoutingMode      RoutingMode        `json:"routing_mode"`
	Status           EnvelopeStatus     `json:"status"`
	Signers          []Signer           `json:"signers"`
	Fields           []SignatureField   `json:"fields,omitempty"`
	Seal             *CryptographicSeal `json:"seal,omitempty"`
	ExternalProvider string             `json:"external_provider,omitempty"` // "native" or "signudoc"
	ExternalID       string             `json:"external_id,omitempty"`
	ExpiresAt        *time.Time         `json:"expires_at,omitempty"`
	CreatedBy        string             `json:"created_by"`
	CreatedAt        time.Time          `json:"created_at"`
	CompletedAt      *time.Time         `json:"completed_at,omitempty"`
	Metadata         map[string]any     `json:"metadata,omitempty"`
}

// UnmarshalJSON preserves exact numeric field values for seal verification.
func (e *Envelope) UnmarshalJSON(raw []byte) error {
	type envelope Envelope
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode((*envelope)(e))
}

// ConsentStatus tracks the active/withdrawn/expired state of a consent record.
type ConsentStatus string

const (
	ConsentGranted   ConsentStatus = "granted"
	ConsentWithdrawn ConsentStatus = "withdrawn"
	ConsentExpired   ConsentStatus = "expired"
)

// ConsentRecord captures Kenya DPA 2019 §§32–33 proof of explicit consent.
type ConsentRecord struct {
	ID               string         `json:"id"`
	TenantID         string         `json:"tenant_id"`
	SubjectID        string         `json:"subject_id"`
	SubjectType      string         `json:"subject_type"` // patient, caregiver, franchisee, customer
	IsMinor          bool           `json:"is_minor"`
	GuardianID       string         `json:"guardian_id,omitempty"`
	GuardianName     string         `json:"guardian_name,omitempty"`
	GuardianRelation string         `json:"guardian_relation,omitempty"`
	Purpose          string         `json:"purpose"`
	LawfulBasis      string         `json:"lawful_basis"` // consent, contract, legal_obligation, vital_interest
	PolicyVersion    string         `json:"policy_version"`
	Scope            []string       `json:"scope,omitempty"`
	Status           ConsentStatus  `json:"status"`
	GrantedAt        time.Time      `json:"granted_at"`
	WithdrawnAt      *time.Time     `json:"withdrawn_at,omitempty"`
	ExpiresAt        *time.Time     `json:"expires_at,omitempty"`
	ProofIP          string         `json:"proof_ip,omitempty"`
	ProofUserAgent   string         `json:"proof_user_agent,omitempty"`
	ProofMethod      string         `json:"proof_method,omitempty"` // checkbox, esign, paper_scan, otp
	ProofSignature   string         `json:"proof_signature,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

// DSARRight enumerates statutory Data Subject Rights under Kenya DPA 2019 §§26–36.
type DSARRight string

const (
	RightAccess        DSARRight = "access"
	RightRectification DSARRight = "rectification"
	RightErasure       DSARRight = "erasure"
	RightObjection     DSARRight = "objection"
	RightRestriction   DSARRight = "restriction"
	RightPortability   DSARRight = "portability"
)

// DSARStatus tracks processing state of a Data Subject Access Request.
type DSARStatus string

const (
	DSARReceived  DSARStatus = "received"
	DSARInReview  DSARStatus = "in_review"
	DSARCompleted DSARStatus = "completed"
	DSARRejected  DSARStatus = "rejected"
)

// DSARRequest tracks a statutory data subject request and its ODPC response deadline.
type DSARRequest struct {
	ID              string         `json:"id"`
	TenantID        string         `json:"tenant_id"`
	SubjectID       string         `json:"subject_id"`
	RightType       DSARRight      `json:"right_type"`
	Status          DSARStatus     `json:"status"`
	Details         string         `json:"details,omitempty"`
	SubmittedAt     time.Time      `json:"submitted_at"`
	DueAt           time.Time      `json:"due_at"`
	CompletedAt     *time.Time     `json:"completed_at,omitempty"`
	ResponseSummary string         `json:"response_summary,omitempty"`
	ExportPayload   map[string]any `json:"export_payload,omitempty"`
	RejectionReason string         `json:"rejection_reason,omitempty"`
}

// BreachIncident tracks a personal data breach under Kenya DPA 2019 Section 43
// (48-hour processor-to-controller SLA and 72-hour controller-to-ODPC SLA).
type BreachIncident struct {
	ID                 string     `json:"id"`
	TenantID           string     `json:"tenant_id"`
	ReportedByRole     string     `json:"reported_by_role"` // controller or processor
	Title              string     `json:"title"`
	Description        string     `json:"description"`
	DataCategories     []string   `json:"data_categories,omitempty"`
	SensitiveData      bool       `json:"sensitive_data"`
	AffectedCount      int        `json:"affected_count"`
	RiskLevel          string     `json:"risk_level"` // low, medium, high, critical
	DiscoveredAt       time.Time  `json:"discovered_at"`
	ProcessorNotifyBy  time.Time  `json:"processor_notify_by"`
	ODPCNotifyBy       time.Time  `json:"odpc_notify_by"`
	ODPCNotifiedAt     *time.Time `json:"odpc_notified_at,omitempty"`
	SubjectsNotifiedAt *time.Time `json:"subjects_notified_at,omitempty"`
	MitigationMeasures string     `json:"mitigation_measures,omitempty"`
	Status             string     `json:"status"` // open, assessed, odpc_notified, resolved
}

// TransferMechanism enumerates lawful cross-border mechanisms under Kenya DPA §§48–49.
type TransferMechanism string

const (
	MechanismDomestic           TransferMechanism = "domestic"
	MechanismAdequateSafeguards TransferMechanism = "adequate_safeguards"
	MechanismSCC                TransferMechanism = "standard_contractual_clauses"
	MechanismBCR                TransferMechanism = "binding_corporate_rules"
	MechanismExplicitConsent    TransferMechanism = "explicit_consent"
	MechanismContractNecessity  TransferMechanism = "contract_necessity"
	MechanismPublicInterest     TransferMechanism = "public_interest"
	MechanismLegalClaims        TransferMechanism = "legal_claims"
)

// CrossBorderTransfer records a §48–§49 cross-border personal data transfer evaluation.
type CrossBorderTransfer struct {
	ID                  string            `json:"id"`
	TenantID            string            `json:"tenant_id"`
	SourceCountry       string            `json:"source_country"`
	DestinationCountry  string            `json:"destination_country"`
	RecipientName       string            `json:"recipient_name"`
	SubjectID           string            `json:"subject_id,omitempty"`
	DataCategories      []string          `json:"data_categories,omitempty"`
	SensitiveData       bool              `json:"sensitive_data"`
	Mechanism           TransferMechanism `json:"mechanism"`
	ConsentID           string            `json:"consent_id,omitempty"`
	DPIAID              string            `json:"dpia_id,omitempty"`
	SafeguardsReference string            `json:"safeguards_reference,omitempty"`
	Approved            bool              `json:"approved"`
	RejectionReason     string            `json:"rejection_reason,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
}

// RetentionPolicy defines a storage-limitation schedule under DPA §25 & Reg. 35.
type RetentionPolicy struct {
	ID             string    `json:"id"`
	TenantID       string    `json:"tenant_id"`
	Name           string    `json:"name"`
	Category       string    `json:"category"`
	RetentionDays  int       `json:"retention_days"`
	DisposalAction string    `json:"disposal_action"` // delete, anonymize, archive
	StatutoryBasis string    `json:"statutory_basis,omitempty"`
	Active         bool      `json:"active"`
	CreatedAt      time.Time `json:"created_at"`
}

// ComplianceLicense tracks regulatory credentials (ODPC registration, facility licences,
// caregiver certifications) with expiry monitoring.
type ComplianceLicense struct {
	ID               string    `json:"id"`
	TenantID         string    `json:"tenant_id"`
	EntityType       string    `json:"entity_type"` // facility, caregiver, organization, odpc_registration
	EntityID         string    `json:"entity_id"`
	LicenseType      string    `json:"license_type"`
	LicenseNumber    string    `json:"license_number"`
	IssuingAuthority string    `json:"issuing_authority"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	DocumentID       string    `json:"document_id,omitempty"`
	Status           string    `json:"status"` // active, expiring_soon, expired, revoked
}

// AuditEntry is a hash-chained audit record with redacted details.
type AuditEntry struct {
	HashVersion     int            `json:"hash_version,omitempty"`
	Sequence        int64          `json:"sequence"`
	ID              string         `json:"id"`
	TenantID        string         `json:"tenant_id"`
	Timestamp       time.Time      `json:"timestamp"`
	ActorID         string         `json:"actor_id"`
	ActorRole       string         `json:"actor_role,omitempty"`
	Action          string         `json:"action"`
	ResourceType    string         `json:"resource_type"`
	ResourceID      string         `json:"resource_id"`
	Outcome         string         `json:"outcome"`
	IPAddress       string         `json:"ip_address,omitempty"`
	PrevHash        string         `json:"prev_hash"`
	EntryHash       string         `json:"entry_hash"`
	RedactedDetails map[string]any `json:"redacted_details,omitempty"`
}

// UnmarshalJSON preserves exact numeric details for audit verification.
func (e *AuditEntry) UnmarshalJSON(raw []byte) error {
	type entry AuditEntry
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode((*entry)(e))
}
