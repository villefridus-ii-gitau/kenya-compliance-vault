// Package nosql implements store.Store over a generic document CollectionStore
// abstraction (compatible with MongoDB, Redis JSON, CouchDB, DynamoDB, or in-memory).
package nosql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
)

// CollectionStore abstracts any document/key-value backend storing JSON documents.
type CollectionStore interface {
	Upsert(ctx context.Context, collection, id string, doc []byte) error
	Get(ctx context.Context, collection, id string) ([]byte, error)
	List(ctx context.Context, collection string) ([][]byte, error)
	Close() error
}

// AtomicCollectionStore supports conditional updates required by multiple writers.
type AtomicCollectionStore interface {
	CollectionStore
	// CompareAndSwap replaces the document only when its stored bytes equal old.
	CompareAndSwap(ctx context.Context, collection, id string, old, updated []byte) (bool, error)
}

// MemoryCollectionStore is a thread-safe in-memory CollectionStore for tests and lightweight embeds.
type MemoryCollectionStore struct {
	mu         sync.RWMutex
	cols       map[string]map[string][]byte
	auditHeads map[string]auditHead
}

func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

type auditHead struct {
	sequence int64
	data     []byte
}

// NewMemoryCollectionStore initializes an empty MemoryCollectionStore.
func NewMemoryCollectionStore() *MemoryCollectionStore {
	return &MemoryCollectionStore{
		cols:       make(map[string]map[string][]byte),
		auditHeads: make(map[string]auditHead),
	}
}

func (m *MemoryCollectionStore) Upsert(_ context.Context, collection, id string, doc []byte) error {
	if m == nil {
		return store.ErrNotConfigured
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.upsert(collection, id, append([]byte(nil), doc...))
	return nil
}

func (m *MemoryCollectionStore) upsert(collection, id string, doc []byte) {
	if m.cols == nil {
		m.cols = make(map[string]map[string][]byte)
	}
	if _, ok := m.cols[collection]; !ok {
		m.cols[collection] = make(map[string][]byte)
	}
	m.cols[collection][id] = doc
}

func (m *MemoryCollectionStore) CompareAndSwap(ctx context.Context, collection, id string, old, updated []byte) (bool, error) {
	if m == nil {
		return false, store.ErrNotConfigured
	}
	ctx = safeCtx(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	raw, ok := m.cols[collection][id]
	if !ok || !bytes.Equal(raw, old) {
		return false, nil
	}
	m.cols[collection][id] = bytes.Clone(updated)
	return true, nil
}

func (m *MemoryCollectionStore) appendAudit(ctx context.Context, id string, entry *store.AuditEntry, raw []byte) error {
	if m == nil {
		return store.ErrNotConfigured
	}
	ctx = safeCtx(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.auditHeads == nil {
		m.auditHeads = make(map[string]auditHead)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if head, ok := m.auditHeads[entry.TenantID]; ok && entry.Sequence <= head.sequence {
		return store.ErrConflict
	}
	m.upsert("audit_log", id, raw)
	m.auditHeads[entry.TenantID] = auditHead{sequence: entry.Sequence, data: raw}
	return nil
}

func (m *MemoryCollectionStore) latestAudit(ctx context.Context, tenantID string) (*store.AuditEntry, error) {
	if m == nil {
		return nil, store.ErrNotConfigured
	}
	ctx = safeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	head, ok := m.auditHeads[tenantID]
	m.mu.RUnlock()
	if !ok {
		return nil, store.ErrNotFound
	}
	var result store.AuditEntry
	if err := json.Unmarshal(head.data, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (m *MemoryCollectionStore) Get(_ context.Context, collection, id string) ([]byte, error) {
	if m == nil {
		return nil, store.ErrNotConfigured
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.cols[collection]
	if !ok {
		return nil, store.ErrNotFound
	}
	doc, ok := c[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	return append([]byte(nil), doc...), nil
}

func (m *MemoryCollectionStore) List(_ context.Context, collection string) ([][]byte, error) {
	if m == nil {
		return nil, store.ErrNotConfigured
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.cols[collection]
	if !ok {
		return nil, nil
	}
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][]byte, 0, len(keys))
	for _, k := range keys {
		out = append(out, append([]byte(nil), c[k]...))
	}
	return out, nil
}

func (m *MemoryCollectionStore) Close() error { return nil }

// Store implements store.Store backed by a CollectionStore.
type Store struct {
	driverName string
	colStore   CollectionStore
}

// unconfiguredCollection returns a clear error instead of panicking when a
// caller passes a nil CollectionStore (e.g. an uninitialized driver).
type unconfiguredCollection struct{}

func (unconfiguredCollection) Upsert(context.Context, string, string, []byte) error {
	return store.ErrNotConfigured
}
func (unconfiguredCollection) Get(context.Context, string, string) ([]byte, error) {
	return nil, store.ErrNotConfigured
}
func (unconfiguredCollection) List(context.Context, string) ([][]byte, error) {
	return nil, store.ErrNotConfigured
}
func (unconfiguredCollection) Close() error { return nil }

// NewStore wraps any CollectionStore as a full store.Store. A nil backend is
// replaced by a stub that returns store.ErrNotConfigured on use.
func NewStore(driverName string, cs CollectionStore) *Store {
	if driverName == "" {
		driverName = "nosql"
	}
	if cs == nil {
		cs = unconfiguredCollection{}
	}
	return &Store{driverName: driverName, colStore: cs}
}

// NewMemoryStore creates an in-memory NoSQL store.Store ready for immediate use.
func NewMemoryStore() *Store {
	return NewStore("memory", NewMemoryCollectionStore())
}

// cs returns the collection backend, substituting an unconfigured stub for
// a nil receiver or a zero-value Store whose backend was never set.
func (s *Store) cs() CollectionStore {
	if s == nil || s.colStore == nil {
		return unconfiguredCollection{}
	}
	return s.colStore
}

func (s *Store) Migrate(context.Context) error { return nil }
func (s *Store) DriverInfo() string {
	if s == nil {
		return "nosql:unconfigured"
	}
	return "nosql:" + s.driverName
}
func (s *Store) Close() error { return s.cs().Close() }

func putDoc[T any](ctx context.Context, cs CollectionStore, col, id string, v *T) error {
	ctx = safeCtx(ctx)
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return cs.Upsert(ctx, col, id, b)
}

func getDoc[T any](ctx context.Context, cs CollectionStore, col, id string) (*T, error) {
	ctx = safeCtx(ctx)
	raw, err := cs.Get(ctx, col, id)
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func listDocs[T any](ctx context.Context, cs CollectionStore, col string) ([]*T, error) {
	ctx = safeCtx(ctx)
	rows, err := cs.List(ctx, col)
	if err != nil {
		return nil, err
	}
	out := make([]*T, 0, len(rows))
	for _, raw := range rows {
		var item T
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, err
		}
		out = append(out, &item)
	}
	return out, nil
}

func applyWindow[T any](items []*T, f store.Filter) []*T {
	start := f.Offset
	if start < 0 {
		start = 0
	}
	if start >= len(items) {
		return []*T{}
	}
	end := len(items)
	if f.Limit > 0 && f.Limit < end-start {
		end = start + f.Limit
	}
	return items[start:end]
}

func (s *Store) SaveDocument(ctx context.Context, doc *store.Document) error {
	if doc == nil {
		return fmt.Errorf("document is required")
	}
	return putDoc(ctx, s.cs(), "documents", doc.ID, doc)
}
func (s *Store) UpdateDocument(ctx context.Context, doc *store.Document) error {
	if doc == nil {
		return fmt.Errorf("document is required")
	}
	return s.replaceVersioned(ctx, "documents", doc.ID, doc.TenantID, doc.Revision, doc)
}
func (s *Store) GetDocument(ctx context.Context, tenantID, id string) (*store.Document, error) {
	doc, err := getDoc[store.Document](ctx, s.cs(), "documents", id)
	if err != nil {
		return nil, err
	}
	if doc.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	return doc, nil
}
func (s *Store) ListDocuments(ctx context.Context, f store.Filter) ([]*store.Document, error) {
	all, err := listDocs[store.Document](ctx, s.cs(), "documents")
	if err != nil {
		return nil, err
	}
	var out []*store.Document
	for _, d := range all {
		if (f.ExactTenant || f.TenantID != "") && d.TenantID != f.TenantID {
			continue
		}
		if f.Category != "" && d.Category != f.Category {
			continue
		}
		if f.SubjectID != "" && d.OwnerID != f.SubjectID {
			continue
		}
		out = append(out, d)
	}
	return applyWindow(out, f), nil
}

func (s *Store) SaveEnvelope(ctx context.Context, env *store.Envelope) error {
	if env == nil {
		return fmt.Errorf("envelope is required")
	}
	return putDoc(ctx, s.cs(), "envelopes", env.ID, env)
}

func (s *Store) UpdateEnvelope(ctx context.Context, env *store.Envelope) error {
	if env == nil {
		return fmt.Errorf("envelope is required")
	}
	return s.replaceVersioned(ctx, "envelopes", env.ID, env.TenantID, env.Revision, env)
}

func (s *Store) replaceVersioned(ctx context.Context, collection, id, tenantID string, revision uint64, updated any) error {
	ctx = safeCtx(ctx)
	raw, err := s.cs().Get(ctx, collection, id)
	if err != nil {
		return err
	}
	var current struct {
		TenantID string `json:"tenant_id"`
		Revision uint64
	}
	if err := json.Unmarshal(raw, &current); err != nil {
		return err
	}
	if current.TenantID != tenantID {
		return store.ErrNotFound
	}
	if revision == 0 || current.Revision != revision-1 {
		return store.ErrConflict
	}
	payload, err := json.Marshal(updated)
	if err != nil {
		return err
	}
	cs, ok := s.cs().(AtomicCollectionStore)
	if !ok {
		return s.cs().Upsert(ctx, collection, id, payload)
	}
	swapped, err := cs.CompareAndSwap(ctx, collection, id, raw, payload)
	if err == nil && !swapped {
		return store.ErrConflict
	}
	return err
}
func (s *Store) GetEnvelope(ctx context.Context, tenantID, id string) (*store.Envelope, error) {
	env, err := getDoc[store.Envelope](ctx, s.cs(), "envelopes", id)
	if err != nil {
		return nil, err
	}
	if env.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	return env, nil
}
func (s *Store) GetEnvelopeByExternalID(ctx context.Context, externalID string) (*store.Envelope, error) {
	if externalID == "" {
		return nil, store.ErrNotFound
	}
	all, err := listDocs[store.Envelope](ctx, s.cs(), "envelopes")
	if err != nil {
		return nil, err
	}
	var result *store.Envelope
	for _, e := range all {
		if e.ExternalID == externalID {
			if result != nil {
				return nil, store.ErrConflict
			}
			result = e
		}
	}
	if result == nil {
		return nil, store.ErrNotFound
	}
	return result, nil
}
func (s *Store) ListEnvelopes(ctx context.Context, f store.Filter) ([]*store.Envelope, error) {
	all, err := listDocs[store.Envelope](ctx, s.cs(), "envelopes")
	if err != nil {
		return nil, err
	}
	var out []*store.Envelope
	for _, e := range all {
		if (f.ExactTenant || f.TenantID != "") && e.TenantID != f.TenantID {
			continue
		}
		if f.Status != "" && string(e.Status) != f.Status {
			continue
		}
		out = append(out, e)
	}
	return applyWindow(out, f), nil
}

func (s *Store) SaveConsent(ctx context.Context, rec *store.ConsentRecord) error {
	if rec == nil {
		return fmt.Errorf("consent record is required")
	}
	return putDoc(ctx, s.cs(), "consents", rec.ID, rec)
}
func (s *Store) GetConsent(ctx context.Context, tenantID, id string) (*store.ConsentRecord, error) {
	rec, err := getDoc[store.ConsentRecord](ctx, s.cs(), "consents", id)
	if err != nil {
		return nil, err
	}
	if rec.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	return rec, nil
}
func (s *Store) ListConsents(ctx context.Context, f store.Filter) ([]*store.ConsentRecord, error) {
	all, err := listDocs[store.ConsentRecord](ctx, s.cs(), "consents")
	if err != nil {
		return nil, err
	}
	var out []*store.ConsentRecord
	for _, c := range all {
		if (f.ExactTenant || f.TenantID != "") && c.TenantID != f.TenantID {
			continue
		}
		if f.SubjectID != "" && c.SubjectID != f.SubjectID {
			continue
		}
		if f.Purpose != "" && c.Purpose != f.Purpose {
			continue
		}
		if f.Status != "" && string(c.Status) != f.Status {
			continue
		}
		out = append(out, c)
	}
	return applyWindow(out, f), nil
}

func (s *Store) SaveDSAR(ctx context.Context, req *store.DSARRequest) error {
	if req == nil {
		return fmt.Errorf("dsar request is required")
	}
	return putDoc(ctx, s.cs(), "dsar_requests", req.ID, req)
}
func (s *Store) GetDSAR(ctx context.Context, tenantID, id string) (*store.DSARRequest, error) {
	req, err := getDoc[store.DSARRequest](ctx, s.cs(), "dsar_requests", id)
	if err != nil {
		return nil, err
	}
	if req.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	return req, nil
}
func (s *Store) ListDSARs(ctx context.Context, f store.Filter) ([]*store.DSARRequest, error) {
	all, err := listDocs[store.DSARRequest](ctx, s.cs(), "dsar_requests")
	if err != nil {
		return nil, err
	}
	var out []*store.DSARRequest
	for _, d := range all {
		if (f.ExactTenant || f.TenantID != "") && d.TenantID != f.TenantID {
			continue
		}
		if f.SubjectID != "" && d.SubjectID != f.SubjectID {
			continue
		}
		if f.Status != "" && string(d.Status) != f.Status {
			continue
		}
		out = append(out, d)
	}
	return applyWindow(out, f), nil
}

func (s *Store) SaveBreach(ctx context.Context, inc *store.BreachIncident) error {
	if inc == nil {
		return fmt.Errorf("breach incident is required")
	}
	return putDoc(ctx, s.cs(), "breaches", inc.ID, inc)
}
func (s *Store) GetBreach(ctx context.Context, tenantID, id string) (*store.BreachIncident, error) {
	inc, err := getDoc[store.BreachIncident](ctx, s.cs(), "breaches", id)
	if err != nil {
		return nil, err
	}
	if inc.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	return inc, nil
}
func (s *Store) ListBreaches(ctx context.Context, f store.Filter) ([]*store.BreachIncident, error) {
	all, err := listDocs[store.BreachIncident](ctx, s.cs(), "breaches")
	if err != nil {
		return nil, err
	}
	var out []*store.BreachIncident
	for _, b := range all {
		if (f.ExactTenant || f.TenantID != "") && b.TenantID != f.TenantID {
			continue
		}
		if f.Status != "" && b.Status != f.Status {
			continue
		}
		out = append(out, b)
	}
	return applyWindow(out, f), nil
}

func (s *Store) SaveTransfer(ctx context.Context, tr *store.CrossBorderTransfer) error {
	if tr == nil {
		return fmt.Errorf("transfer record is required")
	}
	return putDoc(ctx, s.cs(), "transfers", tr.ID, tr)
}
func (s *Store) ListTransfers(ctx context.Context, f store.Filter) ([]*store.CrossBorderTransfer, error) {
	all, err := listDocs[store.CrossBorderTransfer](ctx, s.cs(), "transfers")
	if err != nil {
		return nil, err
	}
	var out []*store.CrossBorderTransfer
	for _, t := range all {
		if (f.ExactTenant || f.TenantID != "") && t.TenantID != f.TenantID {
			continue
		}
		out = append(out, t)
	}
	return applyWindow(out, f), nil
}

func (s *Store) SaveRetentionPolicy(ctx context.Context, pol *store.RetentionPolicy) error {
	if pol == nil {
		return fmt.Errorf("retention policy is required")
	}
	if err := s.guardTenantOverwrite(ctx, "retention_policies", pol.ID, pol.TenantID); err != nil {
		return err
	}
	return putDoc(ctx, s.cs(), "retention_policies", pol.ID, pol)
}

// guardTenantOverwrite rejects replacing a record owned by another tenant
// when a caller reuses an ID from a different tenant's namespace.
func (s *Store) guardTenantOverwrite(ctx context.Context, collection, id, tenantID string) error {
	raw, err := s.cs().Get(ctx, collection, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	var existing struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(raw, &existing); err != nil {
		return err
	}
	if existing.TenantID != tenantID {
		return store.ErrConflict
	}
	return nil
}
func (s *Store) GetRetentionPolicy(ctx context.Context, tenantID, id string) (*store.RetentionPolicy, error) {
	pol, err := getDoc[store.RetentionPolicy](ctx, s.cs(), "retention_policies", id)
	if err != nil {
		return nil, err
	}
	if pol.TenantID != tenantID {
		return nil, store.ErrNotFound
	}
	return pol, nil
}
func (s *Store) ListRetentionPolicies(ctx context.Context, f store.Filter) ([]*store.RetentionPolicy, error) {
	all, err := listDocs[store.RetentionPolicy](ctx, s.cs(), "retention_policies")
	if err != nil {
		return nil, err
	}
	var out []*store.RetentionPolicy
	for _, p := range all {
		if (f.ExactTenant || f.TenantID != "") && p.TenantID != f.TenantID {
			continue
		}
		if f.Category != "" && p.Category != f.Category {
			continue
		}
		out = append(out, p)
	}
	return applyWindow(out, f), nil
}

func (s *Store) SaveLicense(ctx context.Context, lic *store.ComplianceLicense) error {
	if lic == nil {
		return fmt.Errorf("compliance license is required")
	}
	if err := s.guardTenantOverwrite(ctx, "licenses", lic.ID, lic.TenantID); err != nil {
		return err
	}
	return putDoc(ctx, s.cs(), "licenses", lic.ID, lic)
}
func (s *Store) ListLicenses(ctx context.Context, f store.Filter) ([]*store.ComplianceLicense, error) {
	all, err := listDocs[store.ComplianceLicense](ctx, s.cs(), "licenses")
	if err != nil {
		return nil, err
	}
	var out []*store.ComplianceLicense
	for _, l := range all {
		if (f.ExactTenant || f.TenantID != "") && l.TenantID != f.TenantID {
			continue
		}
		if f.EntityID != "" && l.EntityID != f.EntityID {
			continue
		}
		if f.Status != "" && l.Status != f.Status {
			continue
		}
		out = append(out, l)
	}
	return applyWindow(out, f), nil
}

func (s *Store) AppendAudit(ctx context.Context, entry *store.AuditEntry) error {
	if entry == nil {
		return fmt.Errorf("audit entry is required")
	}
	key := fmt.Sprintf("%020d_%s", entry.Sequence, entry.ID)
	if mem, ok := s.cs().(*MemoryCollectionStore); ok {
		raw, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		return mem.appendAudit(ctx, key, entry, raw)
	}
	return putDoc(ctx, s.cs(), "audit_log", key, entry)
}
func (s *Store) GetLatestAudit(ctx context.Context, tenantID string) (*store.AuditEntry, error) {
	if mem, ok := s.cs().(*MemoryCollectionStore); ok {
		return mem.latestAudit(ctx, tenantID)
	}
	list, err := s.ListAudit(ctx, store.Filter{TenantID: tenantID, ExactTenant: true})
	if err != nil {
		return nil, err
	}
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].TenantID == tenantID {
			return list[i], nil
		}
	}
	return nil, store.ErrNotFound
}
func (s *Store) ListAudit(ctx context.Context, f store.Filter) ([]*store.AuditEntry, error) {
	all, err := listDocs[store.AuditEntry](ctx, s.cs(), "audit_log")
	if err != nil {
		return nil, err
	}
	var out []*store.AuditEntry
	for _, a := range all {
		if (f.ExactTenant || f.TenantID != "") && a.TenantID != f.TenantID {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Sequence < out[j].Sequence })
	return applyWindow(out, f), nil
}
