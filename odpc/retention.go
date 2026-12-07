package odpc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

// disposalActionAliases keeps a misspelled disposal method from turning a
// legally-required anonymization into a plain delete (or vice versa).
var disposalActionAliases = map[string]string{
	"destroy": "delete", "erase": "delete", "anonymise": "anonymize", "anonymization": "anonymize", "retain": "archive",
}

// ErrLegalHoldActive prevents premature disposal of a document under legal hold.
var ErrLegalHoldActive = errors.New("document cannot be disposed while under active legal hold")

// ErrDisposalStarted prevents a hold change after disposal has begun.
var ErrDisposalStarted = errors.New("document disposal has already begun")

// ErrRetentionActive prevents deletion before the document's retention date.
var ErrRetentionActive = errors.New("document retention period has not ended")

// ErrDisposalRequiresApplication indicates the policy requires archival or anonymization.
var ErrDisposalRequiresApplication = errors.New("disposal action must be handled by the application")

// MaxRetentionDays bounds supported retention schedules and licence lookaheads.
const MaxRetentionDays = 36500

// RetentionService manages DPA §25 / Reg. 35 storage-limitation schedules, legal
// holds, secure disposal, and facility/caregiver/ODPC licence expiry alerts.
type RetentionService struct {
	store store.Store
	blobs storage.BlobStore
	audit *audit.Logger
}

// NewRetentionService creates a RetentionService backed by st, blobs, and aud.
func NewRetentionService(st store.Store, blobs storage.BlobStore, aud *audit.Logger) *RetentionService {
	return &RetentionService{store: st, blobs: blobs, audit: aud}
}

// RegisterPolicy creates or updates a data retention policy.
func (s *RetentionService) RegisterPolicy(ctx context.Context, pol *store.RetentionPolicy) (*store.RetentionPolicy, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	if pol == nil {
		return nil, fmt.Errorf("retention policy is required")
	}
	pol.TenantID = strings.TrimSpace(pol.TenantID)
	if pol.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if strings.TrimSpace(pol.Name) == "" || pol.RetentionDays <= 0 || pol.RetentionDays > MaxRetentionDays {
		return nil, fmt.Errorf("policy name and retention_days between 1 and %d are required", MaxRetentionDays)
	}
	if pol.ID == "" {
		pol.ID = crypto.RandomID("ret")
	}
	if pol.DisposalAction == "" {
		pol.DisposalAction = "delete"
	} else {
		resolved, err := values.OneOfAliases("disposal_action", pol.DisposalAction, disposalActionAliases, "delete", "anonymize", "archive")
		if err != nil {
			return nil, err
		}
		pol.DisposalAction = resolved
	}
	if pol.CreatedAt.IsZero() {
		pol.CreatedAt = time.Now().UTC()
	}
	pol.Active = true
	if err := s.store.SaveRetentionPolicy(ctx, pol); err != nil {
		return nil, err
	}
	return pol, nil
}

// PlaceLegalHold marks a document under legal hold so scheduled disposal is blocked.
func (s *RetentionService) PlaceLegalHold(ctx context.Context, tenantID, docID, reason, actorID string) (*store.Document, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	doc, err := s.store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, err
	}
	if doc.DisposalPending || doc.DisposedAt != nil {
		return nil, ErrDisposalStarted
	}
	doc.LegalHold = true
	doc.LegalHoldReason = reason
	if err := store.UpdateDocument(ctx, s.store, doc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: doc.TenantID, ActorID: actorID, Action: "odpc.retention.legal_hold_placed",
			ResourceType: "document", ResourceID: docID, Details: map[string]any{"reason": reason},
		})
	}
	return doc, nil
}

// ReleaseLegalHold lifts a legal hold on a document.
func (s *RetentionService) ReleaseLegalHold(ctx context.Context, tenantID, docID, actorID string) (*store.Document, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	doc, err := s.store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, err
	}
	if doc.DisposalPending || doc.DisposedAt != nil {
		return nil, ErrDisposalStarted
	}
	doc.LegalHold = false
	doc.LegalHoldReason = ""
	if err := store.UpdateDocument(ctx, s.store, doc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: doc.TenantID, ActorID: actorID, Action: "odpc.retention.legal_hold_released",
			ResourceType: "document", ResourceID: docID,
		})
	}
	return doc, nil
}

// ListDueForDisposal returns active, non-held documents whose RetainUntil has passed as of now.
func (s *RetentionService) ListDueForDisposal(ctx context.Context, tenantID string, now time.Time) ([]*store.Document, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	docs, err := s.store.ListDocuments(ctx, store.Filter{TenantID: tenantID, ExactTenant: true})
	if err != nil {
		return nil, err
	}
	due := []*store.Document{}
	for _, d := range docs {
		if d.DisposedAt != nil || d.LegalHold {
			continue
		}
		if d.DisposalPending || (d.RetainUntil != nil && !now.Before(*d.RetainUntil)) {
			due = append(due, d)
		}
	}
	return due, nil
}

// DisposeDocument deletes the document's encrypted blob (unless under legal hold) and records disposal.
func (s *RetentionService) DisposeDocument(ctx context.Context, tenantID, docID, actorID string) (*store.Document, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	doc, err := s.store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, err
	}
	if doc.DisposedAt != nil {
		return doc, nil
	}
	if doc.LegalHold {
		return nil, fmt.Errorf("%w (reason: %s)", ErrLegalHoldActive, doc.LegalHoldReason)
	}
	// Policy and blob-store checks run on EVERY call, including resumes of
	// an already-pending disposal: a pending flag must never become a
	// shortcut past the anonymize/archive policy gate, and a missing blob
	// store must be reported before (not after) pending is persisted.
	if doc.RetentionPolicyID != "" {
		policy, err := s.store.GetRetentionPolicy(ctx, doc.TenantID, doc.RetentionPolicyID)
		if err != nil {
			return nil, fmt.Errorf("resolving disposal policy: %w", err)
		}
		if policy.DisposalAction != "delete" && policy.DisposalAction != "" {
			return nil, ErrDisposalRequiresApplication
		}
	}
	if doc.BlobKey != "" && s.blobs == nil {
		return nil, fmt.Errorf("document disposal requires a blob store")
	}
	if !doc.DisposalPending {
		if doc.RetainUntil != nil && time.Now().Before(*doc.RetainUntil) {
			return nil, ErrRetentionActive
		}
		doc.DisposalPending = true
		if err := store.UpdateDocument(ctx, s.store, doc); err != nil {
			return nil, err
		}
	}
	if doc.BlobKey != "" {
		if err := s.blobs.Delete(ctx, doc.BlobKey); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	doc.DisposedAt = &now
	doc.DisposalPending = false
	if err := store.UpdateDocument(ctx, s.store, doc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: doc.TenantID, ActorID: actorID, Action: "odpc.retention.disposed",
			ResourceType: "document", ResourceID: docID,
		})
	}
	return doc, nil
}

// RegisterLicense saves a regulatory credential (ODPC registration, facility licence, caregiver cert).
func (s *RetentionService) RegisterLicense(ctx context.Context, lic *store.ComplianceLicense) (*store.ComplianceLicense, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	if lic == nil {
		return nil, fmt.Errorf("compliance license is required")
	}
	lic.TenantID = strings.TrimSpace(lic.TenantID)
	if lic.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if strings.TrimSpace(lic.EntityID) == "" || strings.TrimSpace(lic.LicenseNumber) == "" {
		return nil, fmt.Errorf("entity_id and license_number are required")
	}
	if lic.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("expires_at is required")
	}
	if lic.ID == "" {
		lic.ID = crypto.RandomID("lic")
	}
	// A revoked licence stays revoked when re-registered; silently marking
	// it active again would hide a regulatory revocation.
	if lic.Status != "revoked" {
		lic.Status = computeLicenseStatus(lic.ExpiresAt, time.Now().UTC(), 30)
	}
	if err := s.store.SaveLicense(ctx, lic); err != nil {
		return nil, err
	}
	return lic, nil
}

// ListExpiringLicenses returns licences that are expired or expiring within withinDays.
func (s *RetentionService) ListExpiringLicenses(ctx context.Context, tenantID string, withinDays int, now time.Time) ([]*store.ComplianceLicense, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	all, err := s.store.ListLicenses(ctx, store.Filter{TenantID: tenantID, ExactTenant: true})
	if err != nil {
		return nil, err
	}
	if withinDays <= 0 {
		withinDays = 30
	}
	if withinDays > MaxRetentionDays {
		return nil, fmt.Errorf("days must be no more than %d", MaxRetentionDays)
	}
	cutoff := now.AddDate(0, 0, withinDays)
	out := []*store.ComplianceLicense{}
	for _, l := range all {
		if l.Status == "revoked" {
			continue
		}
		l.Status = computeLicenseStatus(l.ExpiresAt, now, withinDays)
		if !l.ExpiresAt.After(cutoff) {
			out = append(out, l)
		}
	}
	return out, nil
}

func computeLicenseStatus(expiresAt, now time.Time, warnDays int) string {
	if !expiresAt.After(now) {
		return "expired"
	}
	if !expiresAt.After(now.AddDate(0, 0, warnDays)) {
		return "expiring_soon"
	}
	return "active"
}
