// Package vault provides the unified ComplianceVault orchestrator tying together
// encrypted document storage, KICA §83P/§83B e-signatures (native SignuDoc-style
// + external SignuDoc adapter), Kenya DPA 2019 / ODPC workflows, PII/PHI redaction,
// and tamper-evident audit logging.
package vault

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/odpc"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/local"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/memory"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

// classificationAliases accepts common spellings of DPA sensitivity levels so
// that a typo cannot silently downgrade a sensitive health record to "personal".
var classificationAliases = map[string]string{
	"open":          string(store.ClassPublic),
	"confidential":  string(store.ClassInternal),
	"pii":           string(store.ClassPersonal),
	"sensitive":     string(store.ClassSensitiveHealth),
	"health":        string(store.ClassSensitiveHealth),
	"phi":           string(store.ClassSensitiveHealth),
	"sensitive_pii": string(store.ClassSensitiveHealth),
}

// ErrInvalidClassification is returned for an unknown document classification.
var ErrInvalidClassification = errors.New("invalid document classification")

// MaxDocumentBytes is the largest document accepted by UploadDocument, even
// when the library is called directly without the HTTP layer.
const MaxDocumentBytes = storage.MaxBlobBytes

// ErrEncryptionKeyRequired indicates that a filesystem store needs a stable key.
var ErrEncryptionKeyRequired = errors.New("encryption key is required for persistent blobs")

// ErrDocumentTooLarge is returned when an uploaded document exceeds MaxDocumentBytes.
var ErrDocumentTooLarge = storage.ErrBlobTooLarge

// Config configures how ComplianceVault connects to storage, databases, and cryptographic keys.
//
// Database modes supported:
//  1. Custom Store: provide Config.Store directly (e.g. store/nosql or store.SplitStore)
//  2. Shared Host DB: provide Config.SharedSQLDB + Config.Dialect (uses TablePrefix "kcv_")
//  3. Dedicated Compliance DB: provide Config.Dialect + Config.DSN
//  4. In-Memory (zero setup): leave Store, SharedSQLDB, and DSN empty
//
// Optional AuditDBDialect + AuditDBDSN isolates immutable AuditEntry logs into a separate database via SplitStore.
type Config struct {
	Store          store.Store
	SharedSQLDB    *sql.DB
	Dialect        sqlstore.Dialect
	DSN            string
	TablePrefix    string
	SchemaName     string
	AuditDBDialect sqlstore.Dialect
	AuditDBDSN     string
	AutoMigrate    bool

	BlobStore      storage.BlobStore
	BlobDir        string // When set, uses local filesystem encrypted BlobStore; otherwise memory
	EncryptionKey  []byte // 32-byte AES-256 key (optional only for in-memory blobs)
	SigningKeyID   string
	SigningPubKey  ed25519.PublicKey
	SigningPrivKey ed25519.PrivateKey
	VerifySigner   esign.SignerVerifier

	// SignuDoc configures the external adapter. When nil, native KICA e-signing
	// still works, but incoming SignuDoc webhooks are rejected because no HMAC
	// secret is configured (they must never be accepted unsigned).
	SignuDoc *esign.SignuDocConfig
}

// UploadDocumentRequest defines a document to encrypt, hash, and store in the vault.
type UploadDocumentRequest struct {
	TenantID          string                   `json:"tenant_id"`
	OwnerID           string                   `json:"owner_id"`
	Category          string                   `json:"category"`
	FileName          string                   `json:"file_name"`
	ContentType       string                   `json:"content_type,omitempty"`
	Data              []byte                   `json:"-"`
	Classification    store.DataClassification `json:"classification,omitempty"`
	RetentionPolicyID string                   `json:"retention_policy_id,omitempty"`
	RetentionDays     int                      `json:"retention_days,omitempty"`
	ActorID           string                   `json:"actor_id,omitempty"`
	Metadata          map[string]any           `json:"metadata,omitempty"`
}

// ComplianceVault is the main entry point for Kenya DPA 2019 / ODPC & KICA compliance.
type ComplianceVault struct {
	Store     store.Store
	Blobs     storage.BlobStore
	Audit     *audit.Logger
	Consent   *odpc.ConsentService
	DSAR      *odpc.DSARService
	Breach    *odpc.BreachService
	Transfer  *odpc.TransferService
	Retention *odpc.RetentionService
	Readiness *odpc.ReadinessService
	ESign     *esign.Engine
	SignuDoc  *esign.SignuDocClient

	ownsBlobs bool // true when New created the BlobStore (and should close it)
}

// safeCtx substitutes a background context for a nil one: passing a nil
// context is a common caller mistake and context.WithTimeout/WithoutCancel
// and ctx.Err() all panic on a nil parent instead of returning an error.
func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// configured reports whether the vault receiver and its essential backends
// are usable, so a zero-value or partially-built ComplianceVault fails with
// a readable error instead of a nil-interface panic.
func (v *ComplianceVault) configured() error {
	if v == nil || isNil(v.Store) || isNil(v.Blobs) {
		return store.ErrNotConfigured
	}
	return nil
}

// New initializes a ComplianceVault from cfg, migrating schemas if AutoMigrate is true.
func New(cfg Config) (*ComplianceVault, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return NewContext(ctx, cfg)
}

// NewContext initializes the vault, using ctx for database startup and migrations.
func NewContext(ctx context.Context, cfg Config) (*ComplianceVault, error) {
	ctx = safeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(cfg.EncryptionKey) != 0 {
		// Accept hex/base64-encoded 32-byte keys as well as raw bytes: pasting
		// a generated key string is the most common key-size mistake.
		normalized, err := crypto.NormalizeAESKey(cfg.EncryptionKey)
		if err != nil {
			return nil, err
		}
		cfg.EncryptionKey = normalized
	}
	if cfg.BlobDir != "" && isNil(cfg.BlobStore) && len(cfg.EncryptionKey) == 0 {
		return nil, ErrEncryptionKeyRequired
	}
	// Reject conflicting backend configuration instead of silently picking
	// one: a caller who sets both a custom Store and a DSN (or a SharedSQLDB
	// and a DSN) believes records land in both places; they would silently
	// land only in the winner while the loser is never even dialed.
	cfg.DSN = strings.TrimSpace(cfg.DSN)
	cfg.AuditDBDSN = strings.TrimSpace(cfg.AuditDBDSN)
	cfg.BlobDir = strings.TrimSpace(cfg.BlobDir)
	backends := 0
	if !isNil(cfg.Store) {
		backends++
	}
	if cfg.SharedSQLDB != nil {
		backends++
	}
	if cfg.DSN != "" {
		backends++
	}
	if backends > 1 {
		return nil, fmt.Errorf("configure only one database backend (Store, SharedSQLDB, or DSN), not several")
	}
	if !isNil(cfg.BlobStore) && cfg.BlobDir != "" {
		return nil, fmt.Errorf("configure only one blob backend (BlobStore or BlobDir), not both")
	}
	// Normalize database provider names up front. Without this a typo such as
	// "postgress" could be silently ignored by callers that fall back to an
	// in-memory store, losing all compliance records after a restart.
	if cfg.Dialect != "" {
		d, err := sqlstore.NormalizeDialect(string(cfg.Dialect))
		if err != nil {
			return nil, err
		}
		cfg.Dialect = d
	}
	if cfg.AuditDBDialect != "" {
		d, err := sqlstore.NormalizeDialect(string(cfg.AuditDBDialect))
		if err != nil {
			return nil, err
		}
		cfg.AuditDBDialect = d
	}
	st := cfg.Store
	if isNil(st) {
		st = nil
	}
	if st == nil {
		switch {
		case cfg.SharedSQLDB != nil:
			if cfg.Dialect == "" {
				cfg.Dialect = inferDialectFromDriver(cfg.SharedSQLDB)
				if cfg.Dialect == "" {
					return nil, fmt.Errorf("dialect is required with SharedSQLDB (supported: postgres, mysql, sqlite, sqlserver, oracle)")
				}
			}
			s, err := sqlstore.NewFromStdDB(cfg.SharedSQLDB, sqlstore.Options{
				Dialect:     cfg.Dialect,
				TablePrefix: cfg.TablePrefix,
				SchemaName:  cfg.SchemaName,
			})
			if err != nil {
				return nil, err
			}
			st = s
		case cfg.DSN != "":
			// Empty dialect is inferred from the DSN by the SQL store (a
			// postgres:// DSN must never silently become an SQLite file).
			dialect := cfg.Dialect
			s, err := sqlstore.OpenContext(ctx, dialect, cfg.DSN, sqlstore.Options{
				Dialect:     dialect,
				TablePrefix: cfg.TablePrefix,
				SchemaName:  cfg.SchemaName,
			})
			if err != nil {
				return nil, err
			}
			st = s
		default:
			st = nosql.NewMemoryStore()
		}
	}

	if cfg.AuditDBDSN != "" {
		audDialect := cfg.AuditDBDialect
		if audDialect == "" {
			audDialect = cfg.Dialect
		}
		audStore, err := sqlstore.OpenContext(ctx, audDialect, cfg.AuditDBDSN, sqlstore.Options{
			Dialect:     audDialect,
			TablePrefix: "audit_",
		})
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("opening separate audit database: %w", err)
		}
		st = store.NewSplitStore(st, audStore)
	}

	aesKey := cfg.EncryptionKey
	if len(aesKey) == 0 {
		var err error
		aesKey, err = crypto.GenerateAESKey()
		if err != nil {
			_ = st.Close()
			return nil, err
		}
	}

	blobs := cfg.BlobStore
	if isNil(blobs) {
		blobs = nil
	}
	ownsBlobs := false
	if blobs == nil {
		if cfg.BlobDir != "" {
			lb, err := local.NewBlobStore(cfg.BlobDir, aesKey)
			if err != nil {
				_ = st.Close()
				return nil, err
			}
			blobs = lb
		} else {
			mb, err := memory.NewBlobStore(aesKey)
			if err != nil {
				_ = st.Close()
				return nil, err
			}
			blobs = mb
		}
		ownsBlobs = true
	}

	aud := audit.NewLogger(st)
	consentSvc := odpc.NewConsentService(st, aud)
	dsarSvc := odpc.NewDSARService(st, aud)
	breachSvc := odpc.NewBreachService(st, aud)
	transferSvc := odpc.NewTransferService(st, consentSvc, aud)
	retSvc := odpc.NewRetentionService(st, blobs, aud)
	readySvc := odpc.NewReadinessService(st, aud, dsarSvc, retSvc)

	esignEng, err := esign.NewEngineWithVerifier(st, blobs, aud, cfg.SigningKeyID, cfg.SigningPubKey, cfg.SigningPrivKey, cfg.VerifySigner)
	if err == nil && cfg.AutoMigrate {
		err = st.Migrate(ctx)
	}
	if err != nil {
		_ = st.Close()
		if ownsBlobs {
			if c, ok := blobs.(interface{ Close() error }); ok {
				_ = c.Close()
			}
		}
		return nil, err
	}

	var sdClient *esign.SignuDocClient
	if cfg.SignuDoc != nil {
		sdClient = esign.NewSignuDocClient(*cfg.SignuDoc, st, aud)
	} else {
		sdClient = esign.NewSignuDocClient(esign.SignuDocConfig{}, st, aud)
	}

	return &ComplianceVault{
		Store:     st,
		Blobs:     blobs,
		Audit:     aud,
		Consent:   consentSvc,
		DSAR:      dsarSvc,
		Breach:    breachSvc,
		Transfer:  transferSvc,
		Retention: retSvc,
		Readiness: readySvc,
		ESign:     esignEng,
		SignuDoc:  sdClient,

		ownsBlobs: ownsBlobs,
	}, nil
}

// Close releases resources owned by the vault: the store connection and, when
// the vault created it, the blob store's directory handle. It is safe in shared
// DB mode (a caller-supplied *sql.DB or BlobStore is never closed here).
func (v *ComplianceVault) Close() error {
	if v == nil {
		return nil
	}
	var errs []error
	if v.ownsBlobs && !isNil(v.Blobs) {
		if c, ok := v.Blobs.(interface{ Close() error }); ok {
			if err := c.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if !isNil(v.Store) {
		if err := v.Store.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// UploadDocument encrypts req.Data at rest, computes SHA-256, applies retention
// schedule if configured, persists metadata, and appends an audit entry.
func (v *ComplianceVault) UploadDocument(ctx context.Context, req UploadDocumentRequest) (*store.Document, error) {
	ctx = safeCtx(ctx)
	if err := v.configured(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.FileName) == "" || len(req.Data) == 0 {
		return nil, fmt.Errorf("file_name and non-empty data are required")
	}
	if int64(len(req.Data)) > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: %d bytes (maximum %d)", ErrDocumentTooLarge, len(req.Data), MaxDocumentBytes)
	}
	// An empty tenant would collapse every caller's documents into one
	// shared namespace (and an unauditable empty-tenant audit chain).
	req.TenantID = strings.TrimSpace(req.TenantID)
	if req.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if req.Classification == "" {
		req.Classification = store.ClassPersonal
	} else {
		class, err := values.OneOfAliases("document classification", string(req.Classification), classificationAliases,
			string(store.ClassPublic), string(store.ClassInternal), string(store.ClassPersonal), string(store.ClassSensitiveHealth))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidClassification, err)
		}
		req.Classification = store.DataClassification(class)
	}
	req.FileName = strings.TrimSpace(req.FileName)
	if req.ContentType == "" {
		req.ContentType = "application/pdf"
	}
	// A whitespace-only category would orphan the document (matching neither
	// "general" nor any retention policy), so trim before defaulting.
	req.Category = strings.TrimSpace(req.Category)
	if req.Category == "" {
		req.Category = "general"
	}
	if req.RetentionDays < 0 || req.RetentionDays > odpc.MaxRetentionDays {
		return nil, fmt.Errorf("retention_days must be between 0 and %d", odpc.MaxRetentionDays)
	}

	now := time.Now().UTC()
	var retainUntil *time.Time
	days := req.RetentionDays
	if req.RetentionPolicyID != "" {
		pol, err := v.Store.GetRetentionPolicy(ctx, req.TenantID, req.RetentionPolicyID)
		if err != nil {
			return nil, fmt.Errorf("resolving retention policy: %w", err)
		}
		if pol.TenantID != req.TenantID || !pol.Active || pol.RetentionDays <= 0 || pol.RetentionDays > odpc.MaxRetentionDays {
			return nil, fmt.Errorf("retention policy is inactive or invalid")
		}
		days = pol.RetentionDays
	}
	if days > 0 {
		t := now.AddDate(0, 0, days)
		retainUntil = &t
	}

	id := crypto.RandomID("doc")
	blobKey := "documents/" + id
	sha, size, err := v.Blobs.Put(ctx, blobKey, req.Data)
	if err != nil {
		return nil, err
	}
	doc := &store.Document{
		ID:                id,
		TenantID:          req.TenantID,
		OwnerID:           req.OwnerID,
		Category:          req.Category,
		FileName:          req.FileName,
		ContentType:       req.ContentType,
		BlobKey:           blobKey,
		SHA256:            sha,
		SizeBytes:         size,
		Encrypted:         true,
		Classification:    req.Classification,
		RetentionPolicyID: req.RetentionPolicyID,
		RetainUntil:       retainUntil,
		CreatedAt:         now,
		Metadata:          req.Metadata,
	}
	if err := v.Store.SaveDocument(ctx, doc); err != nil {
		// A failed remote write can have committed. Only remove the blob
		// when the metadata store confirms the document does not exist.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, lookup := v.Store.GetDocument(cleanup, req.TenantID, id)
		if errors.Is(lookup, store.ErrNotFound) {
			if remove := v.Blobs.Delete(cleanup, blobKey); remove != nil {
				return nil, errors.Join(err, fmt.Errorf("removing unreferenced document blob: %w", remove))
			}
		}
		return nil, fmt.Errorf("saving document metadata: %w", err)
	}
	v.Audit.RecordBestEffort(ctx, audit.Event{
		TenantID: req.TenantID, ActorID: req.ActorID, Action: "vault.document.uploaded",
		ResourceType: "document", ResourceID: doc.ID,
		Details: map[string]any{"category": doc.Category, "classification": doc.Classification, "size_bytes": doc.SizeBytes},
	})
	return doc, nil
}

// DownloadDocument retrieves and verifies the decrypted bytes of a vaulted document.
func (v *ComplianceVault) DownloadDocument(ctx context.Context, tenantID, docID, actorID string) (*store.Document, []byte, error) {
	ctx = safeCtx(ctx)
	if err := v.configured(); err != nil {
		return nil, nil, err
	}
	doc, err := v.Store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, nil, err
	}
	if doc.TenantID != tenantID {
		return nil, nil, store.ErrNotFound
	}
	if doc.DisposedAt != nil || doc.DisposalPending {
		return nil, nil, fmt.Errorf("document %q has been disposed", docID)
	}
	data, err := v.Blobs.Get(ctx, doc.BlobKey)
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) != doc.SizeBytes || !crypto.HashEqual(crypto.SHA256Hex(data), doc.SHA256) {
		return nil, nil, storage.ErrBlobTampered
	}
	if _, err := v.Audit.Record(ctx, audit.Event{
		TenantID: doc.TenantID, ActorID: actorID, Action: "vault.document.downloaded",
		ResourceType: "document", ResourceID: docID,
	}); err != nil {
		return nil, nil, fmt.Errorf("auditing document download: %w", err)
	}
	return doc, data, nil
}

// inferDialectFromDriver guesses the SQL dialect from a *sql.DB's driver
// implementation type name. It is only a fallback for shared-DB callers who
// forgot Dialect; an unrecognized driver yields "" and a loud error.
func inferDialectFromDriver(db *sql.DB) sqlstore.Dialect {
	if db == nil || db.Driver() == nil {
		return ""
	}
	name := strings.ToLower(fmt.Sprintf("%T", db.Driver()))
	switch {
	case strings.Contains(name, "sqlite"):
		return sqlstore.DialectSQLite
	case strings.Contains(name, "pq.") || strings.Contains(name, "postgres"):
		return sqlstore.DialectPostgres
	case strings.Contains(name, "mysql"):
		return sqlstore.DialectMySQL
	default:
		return ""
	}
}

// isNil detects both a nil interface and an interface holding a typed nil
// pointer/map/slice, which otherwise slips past `if x == nil` and panics later.
func isNil(v any) bool {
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
