// Package compliancevault is the importable Go facade for Kenya Compliance Vault.
//
// Importing this package registers the PostgreSQL, MySQL and SQLite drivers, so
// the most common use needs no other packages:
//
//	import cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"
//
//	v, err := cv.NewMemoryVault()
//	doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
//		TenantID: "gck", FileName: "consent.pdf", Data: pdfBytes,
//	})
//	scrubbed := cv.RedactString("Call 0712345678")
//
// The underlying sub-packages (vault, odpc, esign, audit, storage, store, ...) are
// still available when finer-grained control is needed. This package contains
// only aliases and thin wrappers: there is no duplicate implementation.
package compliancevault

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"net/http"
	"strings"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/api"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/odpc"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/redaction"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers" // register postgres/mysql/sqlite drivers
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/verify"
)

// Core types. All are aliases of the concrete implementations, so values can
// be passed directly to the sub-package APIs without conversion.
type (
	Vault                 = vault.ComplianceVault
	Config                = vault.Config
	UploadDocumentRequest = vault.UploadDocumentRequest
	Document              = store.Document
	Envelope              = store.Envelope
	Filter                = store.Filter
	Store                 = store.Store
	BlobStore             = storage.BlobStore
	Server                = api.Server
	MountOptions          = api.MountOptions
	VerifyOptions         = verify.Options
	VerifyReport          = verify.VerificationReport
	AuditVerification     = audit.ChainVerification
	AuditEvent            = audit.Event
	SignRequest           = esign.SignRequest
	CreateEnvelopeRequest = esign.CreateEnvelopeRequest
	SignerChallenge       = esign.SignerChallenge
	SignerVerifier        = esign.SignerVerifier
	SignuDocConfig        = esign.SignuDocConfig
	Dialect               = sqlstore.Dialect
	SQLOptions            = sqlstore.Options

	// ODPC workflow request/record types.
	GrantConsentRequest     = odpc.GrantConsentRequest
	SubmitDSARRequest       = odpc.SubmitDSARRequest
	ReportBreachRequest     = odpc.ReportBreachRequest
	EvaluateTransferRequest = odpc.EvaluateTransferRequest
	ReadinessReport         = odpc.ReadinessReport
	ConsentRecord           = store.ConsentRecord
	DSARRequest             = store.DSARRequest
	BreachIncident          = store.BreachIncident
	CrossBorderTransfer     = store.CrossBorderTransfer
	RetentionPolicy         = store.RetentionPolicy
	ComplianceLicense       = store.ComplianceLicense
	AuditEntry              = store.AuditEntry

	// E-signature building blocks.
	Signer             = store.Signer
	SignatureField     = store.SignatureField
	CryptographicSeal  = store.CryptographicSeal
	DataClassification = store.DataClassification
	RoutingMode        = store.RoutingMode
	EnvelopeStatus     = store.EnvelopeStatus
	SignerStatus       = store.SignerStatus
	FieldType          = store.FieldType
)

// Supported SQL dialects. PostgreSQL, MySQL and SQLite drivers are registered
// by this package; SQLServer/Oracle work with a caller-supplied *sql.DB.
const (
	DialectPostgres  = sqlstore.DialectPostgres
	DialectMySQL     = sqlstore.DialectMySQL
	DialectSQLite    = sqlstore.DialectSQLite
	DialectSQLServer = sqlstore.DialectSQLServer
	DialectOracle    = sqlstore.DialectOracle

	// MaxRequestBodyBytes is the maximum accepted HTTP request body size.
	MaxRequestBodyBytes = api.MaxRequestBodyBytes
	// MaxDocumentBytes is the maximum accepted direct UploadDocument size.
	MaxDocumentBytes = vault.MaxDocumentBytes

	ClassPublic          = store.ClassPublic
	ClassInternal        = store.ClassInternal
	ClassPersonal        = store.ClassPersonal
	ClassSensitiveHealth = store.ClassSensitiveHealth
	RoutingSequential    = store.RoutingSequential
	RoutingParallel      = store.RoutingParallel
	EnvelopeDraft        = store.EnvelopeDraft
	EnvelopeSent         = store.EnvelopeSent
	EnvelopeInProgress   = store.EnvelopeInProgress
	EnvelopeCompleted    = store.EnvelopeCompleted
	EnvelopeDeclined     = store.EnvelopeDeclined
	EnvelopeExpired      = store.EnvelopeExpired
	SignerPending        = store.SignerPending
	SignerActive         = store.SignerActive
	SignerSigned         = store.SignerSigned
	FieldSignature       = store.FieldSignature
	FieldDate            = store.FieldDate
)

// Error sentinels exported for errors.Is checks.
var (
	ErrNotFound                      = store.ErrNotFound
	ErrConflict                      = store.ErrConflict
	ErrBlobNotFound                  = storage.ErrBlobNotFound
	ErrBlobTampered                  = storage.ErrBlobTampered
	ErrInvalidKeySize                = crypto.ErrInvalidKeySize
	ErrEncryptionKeyRequired         = vault.ErrEncryptionKeyRequired
	ErrInvalidSigningKey             = crypto.ErrInvalidSigningKey
	ErrTokenTooLarge                 = crypto.ErrTokenTooLarge
	ErrInvalidClassification         = vault.ErrInvalidClassification
	ErrDocumentTooLarge              = vault.ErrDocumentTooLarge
	ErrBlobTooLarge                  = storage.ErrBlobTooLarge
	ErrNotConfigured                 = store.ErrNotConfigured
	ErrInvalidSigningToken           = esign.ErrInvalidSigningToken
	ErrSignerVerificationFailed      = esign.ErrSignerVerificationFailed
	ErrSignerVerificationUnavailable = esign.ErrSignerVerificationUnavailable
	ErrOutOfOrderSigner              = esign.ErrOutOfOrderSigner
	ErrKICAExcludedDocument          = esign.ErrKICAExcludedDocument
	ErrInvalidWebhookSignature       = esign.ErrInvalidWebhookSignature
	ErrWebhookNotConfigured          = esign.ErrWebhookNotConfigured
	ErrGuardianConsentRequired       = odpc.ErrGuardianConsentRequired
	ErrCrossBorderTransferBlocked    = odpc.ErrCrossBorderTransferBlocked
	ErrLegalHoldActive               = odpc.ErrLegalHoldActive
)

// ---- Vault construction -------------------------------------------------

// New initializes a compliance vault (migrate tables by setting Config.AutoMigrate).
func New(cfg Config) (*Vault, error) { return vault.New(cfg) }

// NewContext initializes a vault using ctx for startup checks and migrations.
func NewContext(ctx context.Context, cfg Config) (*Vault, error) { return vault.NewContext(ctx, cfg) }

// NewVault is an alias for New.
func NewVault(cfg Config) (*Vault, error) { return vault.New(cfg) }

// NewMemoryVault returns a ready-to-use, zero-setup vault backed by in-memory
// stores. It is intended for tests and demos.
func NewMemoryVault() (*Vault, error) { return vault.New(Config{AutoMigrate: true}) }

// OpenVault opens (and migrates) a dedicated SQL compliance database. The
// driver for postgres, mysql and sqlite is already registered by this package.
// Use New with a persistent blob store and signing key for durable documents.
func OpenVault(dialect Dialect, dsn string) (*Vault, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("dsn is required for a dedicated SQL vault")
	}
	return vault.New(Config{Dialect: dialect, DSN: dsn, AutoMigrate: true, TablePrefix: "kcv_"})
}

// OpenSharedVault reuses the host application's *sql.DB, isolating compliance
// tables under prefix (use tablePrefix "kcv_" by default when empty).
// Use New to configure persistent blobs and signing keys.
func OpenSharedVault(db *sql.DB, dialect Dialect, tablePrefix string) (*Vault, error) {
	if db == nil {
		return nil, fmt.Errorf("shared SQL database is required")
	}
	return vault.New(Config{SharedSQLDB: db, Dialect: dialect, TablePrefix: tablePrefix, AutoMigrate: true})
}

// Mount attaches all vault HTTP endpoints to mux under opts.Prefix.
func Mount(mux *http.ServeMux, v *Vault, opts MountOptions) (*Server, error) {
	return api.Mount(mux, v, opts)
}

// WithIdentity binds an authenticated tenant and actor to an HTTP request context.
func WithIdentity(ctx context.Context, tenantID, actorID string) context.Context {
	return api.WithIdentity(ctx, tenantID, actorID)
}

// NewServer returns an independently routable HTTP server for v.
func NewServer(v *Vault) *Server { return api.NewServer(v) }

// NewVerifier creates an end-to-end compliance verification runner.
func NewVerifier(opts VerifyOptions) *verify.Runner { return verify.NewRunner(opts) }

// VerifyAuditChain recomputes and validates the hash chain for tenantID.
func VerifyAuditChain(ctx context.Context, v *Vault, tenantID string) (*AuditVerification, error) {
	if v == nil || v.Audit == nil {
		return nil, ErrNotConfigured
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return v.Audit.VerifyChain(ctx, tenantID)
}

// ---- Cryptographic helpers ----------------------------------------------

// NormalizeDialect resolves a database provider name (including common aliases
// and misspellings such as "postgresql", "sqllite" or "MariaDB") to a canonical
// Dialect. Unknown names return an error with the supported providers.
func NormalizeDialect(name string) (Dialect, error) { return sqlstore.NormalizeDialect(name) }

// SupportedDialects lists every SQL dialect this build recognizes.
func SupportedDialects() []Dialect { return sqlstore.SupportedDialects() }

// GenerateAESKey returns a cryptographically random 32-byte AES-256 key.
func GenerateAESKey() ([]byte, error) { return crypto.GenerateAESKey() }

// Encrypt encrypts plaintext with AES-256-GCM (random nonce prepended).
func Encrypt(key, plaintext []byte) ([]byte, error) { return crypto.EncryptAESGCM(key, plaintext) }

// Decrypt decrypts and authenticates a ciphertext produced by Encrypt.
func Decrypt(key, ciphertext []byte) ([]byte, error) { return crypto.DecryptAESGCM(key, ciphertext) }

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string { return crypto.SHA256Hex(data) }

// GenerateSigningKeyPair creates an Ed25519 key pair for KICA §83P sealing.
func GenerateSigningKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return crypto.GenerateSigningKeyPair()
}

// Sign returns a base64-encoded Ed25519 signature over payload. A malformed key
// yields an empty string instead of a panic; use SignChecked to get the error.
func Sign(priv ed25519.PrivateKey, payload []byte) string { return crypto.SignEd25519(priv, payload) }

// SignChecked signs payload and reports malformed signing keys as an error.
func SignChecked(priv ed25519.PrivateKey, payload []byte) (string, error) {
	return crypto.SignEd25519Checked(priv, payload)
}

// VerifySignature verifies a base64-encoded Ed25519 signature in constant time.
func VerifySignature(pub ed25519.PublicKey, payload []byte, sig string) bool {
	return crypto.VerifyEd25519(pub, payload, sig)
}

// SignWebhook signs a webhook body with HMAC-SHA256 (hex output).
func SignWebhook(secret string, body []byte) string { return crypto.SignWebhookHMAC(secret, body) }

// VerifyWebhook verifies a hex or "sha256=<hex>" webhook signature in constant time.
func VerifyWebhook(secret string, body []byte, sig string) bool {
	return crypto.VerifyWebhookHMAC(secret, body, sig)
}

// RandomToken returns a URL-safe hex token of nBytes random bytes (default 24).
func RandomToken(nBytes int) (string, error) { return crypto.RandomToken(nBytes) }

// RandomID returns a prefixed cryptographically random identifier.
func RandomID(prefix string) string { return crypto.RandomID(prefix) }

// ---- Kenya PII/PHI redaction ---------------------------------------------

// RedactString masks Kenyan phone numbers, emails, KRA PINs and national IDs.
func RedactString(s string) string { return redaction.RedactString(s) }

// RedactMap deep-clones a map, masking sensitive keys and embedded PII patterns.
func RedactMap(in map[string]any) map[string]any { return redaction.RedactMap(in) }

// RedactJSON redacts sensitive keys and PII patterns in a JSON document.
func RedactJSON(raw []byte) []byte { return redaction.RedactJSON(raw) }

// RedactValue recursively redacts values inside maps and slices.
func RedactValue(v any) any { return redaction.RedactValue(v) }
