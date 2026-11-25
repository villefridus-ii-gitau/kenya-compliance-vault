// Package vault provides the unified ComplianceVault orchestrator tying together
// encrypted document storage, KICA §83P/§83B e-signatures (native SignuDoc-style
// + external SignuDoc adapter), Kenya DPA 2019 / ODPC workflows, PII/PHI redaction,
// and hash-chained immutable audit logging.
package vault

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/audit"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/esign"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/odpc"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage/local"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage/memory"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store/nosql"
	sqlstore "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql"
)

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
	EncryptionKey  []byte // 32-byte AES-256 key (auto-generated if omitted)
	SigningKeyID   string
	SigningPubKey  ed25519.PublicKey
	SigningPrivKey ed25519.PrivateKey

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

// New initializes a ComplianceVault from cfg, migrating schemas if AutoMigrate is true.
func New(cfg Config) (*ComplianceVault, error) {
	if len(cfg.EncryptionKey) != 0 && len(cfg.EncryptionKey) != 32 {
		return nil, fmt.Errorf("%w: got %d bytes", crypto.ErrInvalidKeySize, len(cfg.EncryptionKey))
	}

	st := cfg.Store
	if st == nil {
		switch {
		case cfg.SharedSQLDB != nil:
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
			dialect := cfg.Dialect
			if dialect == "" {
				dialect = sqlstore.DialectSQLite
			}
			s, err := sqlstore.Open(dialect, cfg.DSN, sqlstore.Options{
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
		if audDialect == "" {
			audDialect = sqlstore.DialectSQLite
		}
		audStore, err := sqlstore.Open(audDialect, cfg.AuditDBDSN, sqlstore.Options{
			Dialect:     audDialect,
			TablePrefix: "audit_",
		})
		if err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("opening separate audit database: %w", err)
		}
		st = store.NewSplitStore(st, audStore)
	}

	if cfg.AutoMigrate {
		if err := st.Migrate(context.Background()); err != nil {
			_ = st.Close()
			return nil, err
		}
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

	esignEng, err := esign.NewEngine(st, blobs, aud, cfg.SigningKeyID, cfg.SigningPubKey, cfg.SigningPrivKey)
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
	var errs []error
	if v.ownsBlobs && v.Blobs != nil {
		if c, ok := v.Blobs.(interface{ Close() error }); ok {
			if err := c.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if v.Store != nil {
		if err := v.Store.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// UploadDocument encrypts req.Data at rest, computes SHA-256, applies retention
// schedule if configured, persists metadata, and appends an audit entry.
func (v *ComplianceVault) UploadDocument(ctx context.Context, req UploadDocumentRequest) (*store.Document, error) {
	if strings.TrimSpace(req.FileName) == "" || len(req.Data) == 0 {
		return nil, fmt.Errorf("file_name and non-empty data are required")
	}
	if req.Classification == "" {
		req.Classification = store.ClassPersonal
	}
	if req.ContentType == "" {
		req.ContentType = "application/pdf"
	}
	if req.Category == "" {
		req.Category = "general"
	}

	id := crypto.RandomID("doc")
	tenantPrefix := req.TenantID
	if tenantPrefix == "" {
		tenantPrefix = "default"
	}
	blobKey := fmt.Sprintf("%s/%s_%s", tenantPrefix, id, sanitizeKeyPart(req.FileName))
	sha, size, err := v.Blobs.Put(ctx, blobKey, req.Data)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	var retainUntil *time.Time
	if req.RetentionPolicyID != "" {
		if pol, err := v.Store.GetRetentionPolicy(ctx, req.TenantID, req.RetentionPolicyID); err == nil {
			t := now.Add(time.Duration(pol.RetentionDays) * 24 * time.Hour)
			retainUntil = &t
		}
	} else if req.RetentionDays > 0 {
		t := now.Add(time.Duration(req.RetentionDays) * 24 * time.Hour)
		retainUntil = &t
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
		return nil, err
	}
	_, _ = v.Audit.Record(ctx, audit.Event{
		TenantID: req.TenantID, ActorID: req.ActorID, Action: "vault.document.uploaded",
		ResourceType: "document", ResourceID: doc.ID,
		Details: map[string]any{"category": doc.Category, "classification": doc.Classification, "size_bytes": doc.SizeBytes},
	})
	return doc, nil
}

// DownloadDocument retrieves and verifies the decrypted bytes of a vaulted document.
func (v *ComplianceVault) DownloadDocument(ctx context.Context, tenantID, docID, actorID string) (*store.Document, []byte, error) {
	doc, err := v.Store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, nil, err
	}
	if doc.DisposedAt != nil {
		return nil, nil, fmt.Errorf("document %q has been disposed", docID)
	}
	data, err := v.Blobs.Get(ctx, doc.BlobKey)
	if err != nil {
		return nil, nil, err
	}
	_, _ = v.Audit.Record(ctx, audit.Event{
		TenantID: tenantID, ActorID: actorID, Action: "vault.document.downloaded",
		ResourceType: "document", ResourceID: docID,
	})
	return doc, data, nil
}

func sanitizeKeyPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "blob"
	}
	return b.String()
}
