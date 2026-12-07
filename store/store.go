package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
)

// ErrNotFound is returned when a requested compliance record does not exist.
var ErrNotFound = errors.New("record not found")

// ErrConflict indicates that a conditional write lost a concurrent update.
var ErrConflict = errors.New("concurrent store update")

// isNil reports whether v is nil or an interface holding a typed nil, which
// would otherwise slip past == nil checks and panic on first use.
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

// EnvelopeUpdater is implemented by stores that can atomically reject stale envelope writes.
// The stored revision must match env.Revision-1. A conflict returns ErrConflict.
type EnvelopeUpdater interface {
	UpdateEnvelope(ctx context.Context, env *Envelope) error
}

// UpdateEnvelope advances an envelope revision and uses a conditional write where
// supported. Stores without EnvelopeUpdater require a single writer.
func UpdateEnvelope(ctx context.Context, st Store, env *Envelope) error {
	if isNil(st) {
		return ErrNotConfigured
	}
	if env == nil {
		return fmt.Errorf("envelope is required")
	}
	next := *env
	next.Revision++
	var err error
	if updater, ok := st.(EnvelopeUpdater); ok {
		err = updater.UpdateEnvelope(ctx, &next)
	} else {
		err = st.SaveEnvelope(ctx, &next)
	}
	if err == nil {
		env.Revision = next.Revision
	}
	return err
}

// DocumentUpdater atomically rejects stale document metadata writes.
// The stored revision must match doc.Revision-1. A conflict returns ErrConflict.
type DocumentUpdater interface {
	UpdateDocument(ctx context.Context, doc *Document) error
}

// UpdateDocument advances a document revision and uses a conditional write where
// supported. Stores without DocumentUpdater require a single writer.
func UpdateDocument(ctx context.Context, st Store, doc *Document) error {
	if isNil(st) {
		return ErrNotConfigured
	}
	if doc == nil {
		return fmt.Errorf("document is required")
	}
	next := *doc
	next.Revision++
	var err error
	if updater, ok := st.(DocumentUpdater); ok {
		err = updater.UpdateDocument(ctx, &next)
	} else {
		err = st.SaveDocument(ctx, &next)
	}
	if err == nil {
		doc.Revision = next.Revision
	}
	return err
}

// AuditWalker streams a single tenant's audit entries in sequence order.
type AuditWalker interface {
	WalkAudit(ctx context.Context, tenantID string, visit func(*AuditEntry) error) error
}

// WalkAudit uses a streaming store when available.
func WalkAudit(ctx context.Context, st Store, tenantID string, visit func(*AuditEntry) error) error {
	if isNil(st) {
		return ErrNotConfigured
	}
	if visit == nil {
		return fmt.Errorf("audit visit callback is required")
	}
	if walker, ok := st.(AuditWalker); ok {
		return walker.WalkAudit(ctx, tenantID, visit)
	}
	entries, err := st.ListAudit(ctx, Filter{TenantID: tenantID, ExactTenant: true})
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.TenantID == tenantID {
			if err := visit(entry); err != nil {
				return err
			}
		}
	}
	return nil
}

// ErrNotConfigured is returned by a Store that was built with a nil backend.
// Constructors keep working instead of panicking later on the first call, so a
// misconfigured application fails with a readable error.
var ErrNotConfigured = errors.New("store backend is not configured")

// Filter constrains list queries across Store implementations.
type Filter struct {
	TenantID string
	// ExactTenant scopes even an empty TenantID to legacy empty-tenant records.
	// An empty TenantID without ExactTenant lists records across tenants.
	ExactTenant bool
	SubjectID   string
	Status      string
	Category    string
	Purpose     string
	EntityID    string
	Limit       int
	Offset      int
}

// Store defines the database-agnostic persistence interface for Kenya Compliance Vault.
// Callers may use a shared host application database (store/sql.NewFromStdDB), a
// separate dedicated SQL database (store/sql.Open), a hybrid SplitStore, or a NoSQL store.
// Item lookups that take a tenant ID must match it exactly, including an empty ID.
type Store interface {
	Migrate(ctx context.Context) error
	DriverInfo() string
	Close() error

	SaveDocument(ctx context.Context, doc *Document) error
	GetDocument(ctx context.Context, tenantID, id string) (*Document, error)
	ListDocuments(ctx context.Context, f Filter) ([]*Document, error)

	SaveEnvelope(ctx context.Context, env *Envelope) error
	GetEnvelope(ctx context.Context, tenantID, id string) (*Envelope, error)
	// GetEnvelopeByExternalID returns ErrConflict if more than one envelope matches.
	GetEnvelopeByExternalID(ctx context.Context, externalID string) (*Envelope, error)
	ListEnvelopes(ctx context.Context, f Filter) ([]*Envelope, error)

	SaveConsent(ctx context.Context, rec *ConsentRecord) error
	GetConsent(ctx context.Context, tenantID, id string) (*ConsentRecord, error)
	ListConsents(ctx context.Context, f Filter) ([]*ConsentRecord, error)

	SaveDSAR(ctx context.Context, req *DSARRequest) error
	GetDSAR(ctx context.Context, tenantID, id string) (*DSARRequest, error)
	ListDSARs(ctx context.Context, f Filter) ([]*DSARRequest, error)

	SaveBreach(ctx context.Context, inc *BreachIncident) error
	GetBreach(ctx context.Context, tenantID, id string) (*BreachIncident, error)
	ListBreaches(ctx context.Context, f Filter) ([]*BreachIncident, error)

	SaveTransfer(ctx context.Context, tr *CrossBorderTransfer) error
	ListTransfers(ctx context.Context, f Filter) ([]*CrossBorderTransfer, error)

	SaveRetentionPolicy(ctx context.Context, pol *RetentionPolicy) error
	GetRetentionPolicy(ctx context.Context, tenantID, id string) (*RetentionPolicy, error)
	ListRetentionPolicies(ctx context.Context, f Filter) ([]*RetentionPolicy, error)

	SaveLicense(ctx context.Context, lic *ComplianceLicense) error
	ListLicenses(ctx context.Context, f Filter) ([]*ComplianceLicense, error)

	// AppendAudit should return ErrConflict for a duplicate tenant/sequence.
	AppendAudit(ctx context.Context, entry *AuditEntry) error
	// GetLatestAudit returns the head for the exact tenant, including the legacy empty tenant.
	GetLatestAudit(ctx context.Context, tenantID string) (*AuditEntry, error)
	ListAudit(ctx context.Context, f Filter) ([]*AuditEntry, error)
}

// SplitStore routes operational compliance records to Primary (for example, the host
// application's PostgreSQL database) while isolating immutable AuditEntry logs into
// AuditStore (for example, a dedicated compliance/WORM database).
type SplitStore struct {
	Primary    Store
	AuditStore Store
}

// NewSplitStore creates a hybrid Store that separates operational records from
// audit logs. Nil backends are replaced by a safe stub that returns
// ErrNotConfigured instead of causing a nil-pointer panic on first use.
func NewSplitStore(primary, auditStore Store) *SplitStore {
	if isNil(primary) {
		primary = unconfiguredStore{}
	}
	if isNil(auditStore) {
		auditStore = primary
	}
	return &SplitStore{Primary: primary, AuditStore: auditStore}
}

// primary returns the operational backend, substituting an unconfigured stub
// for a nil SplitStore or a zero-value SplitStore whose Primary was never set.
func (s *SplitStore) primary() Store {
	if s == nil || isNil(s.Primary) {
		return unconfiguredStore{}
	}
	return s.Primary
}

// audit returns the audit backend, falling back to the primary backend.
func (s *SplitStore) audit() Store {
	if s == nil || isNil(s.AuditStore) {
		return s.primary()
	}
	return s.AuditStore
}

// unconfiguredStore implements Store without any backend. It lets callers keep
// the ergonomic "constructor returns one value" API while failing safely.
type unconfiguredStore struct{}

func (unconfiguredStore) Migrate(context.Context) error { return ErrNotConfigured }
func (unconfiguredStore) DriverInfo() string            { return "unconfigured" }
func (unconfiguredStore) Close() error                  { return nil }
func (unconfiguredStore) SaveDocument(context.Context, *Document) error {
	return ErrNotConfigured
}
func (unconfiguredStore) GetDocument(context.Context, string, string) (*Document, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) ListDocuments(context.Context, Filter) ([]*Document, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) SaveEnvelope(context.Context, *Envelope) error { return ErrNotConfigured }
func (unconfiguredStore) GetEnvelope(context.Context, string, string) (*Envelope, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) GetEnvelopeByExternalID(context.Context, string) (*Envelope, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) ListEnvelopes(context.Context, Filter) ([]*Envelope, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) SaveConsent(context.Context, *ConsentRecord) error { return ErrNotConfigured }
func (unconfiguredStore) GetConsent(context.Context, string, string) (*ConsentRecord, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) ListConsents(context.Context, Filter) ([]*ConsentRecord, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) SaveDSAR(context.Context, *DSARRequest) error { return ErrNotConfigured }
func (unconfiguredStore) GetDSAR(context.Context, string, string) (*DSARRequest, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) ListDSARs(context.Context, Filter) ([]*DSARRequest, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) SaveBreach(context.Context, *BreachIncident) error { return ErrNotConfigured }
func (unconfiguredStore) GetBreach(context.Context, string, string) (*BreachIncident, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) ListBreaches(context.Context, Filter) ([]*BreachIncident, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) SaveTransfer(context.Context, *CrossBorderTransfer) error {
	return ErrNotConfigured
}
func (unconfiguredStore) ListTransfers(context.Context, Filter) ([]*CrossBorderTransfer, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) SaveRetentionPolicy(context.Context, *RetentionPolicy) error {
	return ErrNotConfigured
}
func (unconfiguredStore) GetRetentionPolicy(context.Context, string, string) (*RetentionPolicy, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) ListRetentionPolicies(context.Context, Filter) ([]*RetentionPolicy, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) SaveLicense(context.Context, *ComplianceLicense) error {
	return ErrNotConfigured
}
func (unconfiguredStore) ListLicenses(context.Context, Filter) ([]*ComplianceLicense, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) AppendAudit(context.Context, *AuditEntry) error { return ErrNotConfigured }
func (unconfiguredStore) GetLatestAudit(context.Context, string) (*AuditEntry, error) {
	return nil, ErrNotConfigured
}
func (unconfiguredStore) ListAudit(context.Context, Filter) ([]*AuditEntry, error) {
	return nil, ErrNotConfigured
}

func (s *SplitStore) Migrate(ctx context.Context) error {
	if err := s.primary().Migrate(ctx); err != nil {
		return err
	}
	if s.audit() != s.primary() {
		return s.audit().Migrate(ctx)
	}
	return nil
}

func (s *SplitStore) DriverInfo() string {
	if s.audit() == s.primary() {
		return s.primary().DriverInfo()
	}
	return "split(" + s.primary().DriverInfo() + "+audit:" + s.audit().DriverInfo() + ")"
}

func (s *SplitStore) Close() error {
	err1 := s.primary().Close()
	if s.audit() != s.primary() {
		if err2 := s.audit().Close(); err1 == nil {
			return err2
		}
	}
	return err1
}

func (s *SplitStore) SaveDocument(ctx context.Context, doc *Document) error {
	return s.primary().SaveDocument(ctx, doc)
}
func (s *SplitStore) UpdateDocument(ctx context.Context, doc *Document) error {
	if updater, ok := s.primary().(DocumentUpdater); ok {
		return updater.UpdateDocument(ctx, doc)
	}
	return s.primary().SaveDocument(ctx, doc)
}
func (s *SplitStore) GetDocument(ctx context.Context, tenantID, id string) (*Document, error) {
	return s.primary().GetDocument(ctx, tenantID, id)
}
func (s *SplitStore) ListDocuments(ctx context.Context, f Filter) ([]*Document, error) {
	return s.primary().ListDocuments(ctx, f)
}
func (s *SplitStore) SaveEnvelope(ctx context.Context, env *Envelope) error {
	return s.primary().SaveEnvelope(ctx, env)
}
func (s *SplitStore) UpdateEnvelope(ctx context.Context, env *Envelope) error {
	if updater, ok := s.primary().(EnvelopeUpdater); ok {
		return updater.UpdateEnvelope(ctx, env)
	}
	return s.primary().SaveEnvelope(ctx, env)
}
func (s *SplitStore) GetEnvelope(ctx context.Context, tenantID, id string) (*Envelope, error) {
	return s.primary().GetEnvelope(ctx, tenantID, id)
}
func (s *SplitStore) GetEnvelopeByExternalID(ctx context.Context, externalID string) (*Envelope, error) {
	return s.primary().GetEnvelopeByExternalID(ctx, externalID)
}
func (s *SplitStore) ListEnvelopes(ctx context.Context, f Filter) ([]*Envelope, error) {
	return s.primary().ListEnvelopes(ctx, f)
}
func (s *SplitStore) SaveConsent(ctx context.Context, rec *ConsentRecord) error {
	return s.primary().SaveConsent(ctx, rec)
}
func (s *SplitStore) GetConsent(ctx context.Context, tenantID, id string) (*ConsentRecord, error) {
	return s.primary().GetConsent(ctx, tenantID, id)
}
func (s *SplitStore) ListConsents(ctx context.Context, f Filter) ([]*ConsentRecord, error) {
	return s.primary().ListConsents(ctx, f)
}
func (s *SplitStore) SaveDSAR(ctx context.Context, req *DSARRequest) error {
	return s.primary().SaveDSAR(ctx, req)
}
func (s *SplitStore) GetDSAR(ctx context.Context, tenantID, id string) (*DSARRequest, error) {
	return s.primary().GetDSAR(ctx, tenantID, id)
}
func (s *SplitStore) ListDSARs(ctx context.Context, f Filter) ([]*DSARRequest, error) {
	return s.primary().ListDSARs(ctx, f)
}
func (s *SplitStore) SaveBreach(ctx context.Context, inc *BreachIncident) error {
	return s.primary().SaveBreach(ctx, inc)
}
func (s *SplitStore) GetBreach(ctx context.Context, tenantID, id string) (*BreachIncident, error) {
	return s.primary().GetBreach(ctx, tenantID, id)
}
func (s *SplitStore) ListBreaches(ctx context.Context, f Filter) ([]*BreachIncident, error) {
	return s.primary().ListBreaches(ctx, f)
}
func (s *SplitStore) SaveTransfer(ctx context.Context, tr *CrossBorderTransfer) error {
	return s.primary().SaveTransfer(ctx, tr)
}
func (s *SplitStore) ListTransfers(ctx context.Context, f Filter) ([]*CrossBorderTransfer, error) {
	return s.primary().ListTransfers(ctx, f)
}
func (s *SplitStore) SaveRetentionPolicy(ctx context.Context, pol *RetentionPolicy) error {
	return s.primary().SaveRetentionPolicy(ctx, pol)
}
func (s *SplitStore) GetRetentionPolicy(ctx context.Context, tenantID, id string) (*RetentionPolicy, error) {
	return s.primary().GetRetentionPolicy(ctx, tenantID, id)
}
func (s *SplitStore) ListRetentionPolicies(ctx context.Context, f Filter) ([]*RetentionPolicy, error) {
	return s.primary().ListRetentionPolicies(ctx, f)
}
func (s *SplitStore) SaveLicense(ctx context.Context, lic *ComplianceLicense) error {
	return s.primary().SaveLicense(ctx, lic)
}
func (s *SplitStore) ListLicenses(ctx context.Context, f Filter) ([]*ComplianceLicense, error) {
	return s.primary().ListLicenses(ctx, f)
}
func (s *SplitStore) AppendAudit(ctx context.Context, entry *AuditEntry) error {
	return s.audit().AppendAudit(ctx, entry)
}
func (s *SplitStore) GetLatestAudit(ctx context.Context, tenantID string) (*AuditEntry, error) {
	return s.audit().GetLatestAudit(ctx, tenantID)
}
func (s *SplitStore) ListAudit(ctx context.Context, f Filter) ([]*AuditEntry, error) {
	return s.audit().ListAudit(ctx, f)
}
func (s *SplitStore) WalkAudit(ctx context.Context, tenantID string, visit func(*AuditEntry) error) error {
	return WalkAudit(ctx, s.AuditStore, tenantID, visit)
}
