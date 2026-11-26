package odpc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/audit"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/values"
)

// disposalActionAliases keeps a misspelled disposal method from turning a
// legally-required anonymization into a plain delete (or vice versa).
var disposalActionAliases = map[string]string{
	"destroy": "delete", "erase": "delete", "anonymise": "anonymize", "anonymization": "anonymize", "retain": "archive",
}

// ErrLegalHoldActive prevents premature disposal of a document under legal hold.
var ErrLegalHoldActive = errors.New("document cannot be disposed while under active legal hold")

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
	if pol == nil {
		return nil, fmt.Errorf("retention policy is required")
	}
	if strings.TrimSpace(pol.Name) == "" || pol.RetentionDays <= 0 {
		return nil, fmt.Errorf("policy name and positive retention_days are required")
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
	doc, err := s.store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, err
	}
	doc.LegalHold = true
	doc.LegalHoldReason = reason
	if err := s.store.SaveDocument(ctx, doc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.retention.legal_hold_placed",
			ResourceType: "document", ResourceID: docID, Details: map[string]any{"reason": reason},
		})
	}
	return doc, nil
}

// ReleaseLegalHold lifts a legal hold on a document.
func (s *RetentionService) ReleaseLegalHold(ctx context.Context, tenantID, docID, actorID string) (*store.Document, error) {
	doc, err := s.store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, err
	}
	doc.LegalHold = false
	doc.LegalHoldReason = ""
	if err := s.store.SaveDocument(ctx, doc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.retention.legal_hold_released",
			ResourceType: "document", ResourceID: docID,
		})
	}
	return doc, nil
}

// ListDueForDisposal returns active, non-held documents whose RetainUntil has passed as of now.
func (s *RetentionService) ListDueForDisposal(ctx context.Context, tenantID string, now time.Time) ([]*store.Document, error) {
	docs, err := s.store.ListDocuments(ctx, store.Filter{TenantID: tenantID})
	if err != nil {
		return nil, err
	}
	var due []*store.Document
	for _, d := range docs {
		if d.DisposedAt != nil || d.LegalHold || d.RetainUntil == nil {
			continue
		}
		if !now.Before(*d.RetainUntil) {
			due = append(due, d)
		}
	}
	return due, nil
}

// DisposeDocument deletes the document's encrypted blob (unless under legal hold) and records disposal.
func (s *RetentionService) DisposeDocument(ctx context.Context, tenantID, docID, actorID string) (*store.Document, error) {
	doc, err := s.store.GetDocument(ctx, tenantID, docID)
	if err != nil {
		return nil, err
	}
	if doc.LegalHold {
		return nil, fmt.Errorf("%w (reason: %s)", ErrLegalHoldActive, doc.LegalHoldReason)
	}
	if s.blobs != nil && doc.BlobKey != "" {
		if err := s.blobs.Delete(ctx, doc.BlobKey); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	doc.DisposedAt = &now
	if err := s.store.SaveDocument(ctx, doc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.retention.disposed",
			ResourceType: "document", ResourceID: docID,
		})
	}
	return doc, nil
}

// RegisterLicense saves a regulatory credential (ODPC registration, facility licence, caregiver cert).
func (s *RetentionService) RegisterLicense(ctx context.Context, lic *store.ComplianceLicense) (*store.ComplianceLicense, error) {
	if lic == nil {
		return nil, fmt.Errorf("compliance license is required")
	}
	if strings.TrimSpace(lic.EntityID) == "" || strings.TrimSpace(lic.LicenseNumber) == "" {
		return nil, fmt.Errorf("entity_id and license_number are required")
	}
	if lic.ID == "" {
		lic.ID = crypto.RandomID("lic")
	}
	lic.Status = computeLicenseStatus(lic.ExpiresAt, time.Now().UTC(), 30)
	if err := s.store.SaveLicense(ctx, lic); err != nil {
		return nil, err
	}
	return lic, nil
}

// ListExpiringLicenses returns licences that are expired or expiring within withinDays.
func (s *RetentionService) ListExpiringLicenses(ctx context.Context, tenantID string, withinDays int, now time.Time) ([]*store.ComplianceLicense, error) {
	all, err := s.store.ListLicenses(ctx, store.Filter{TenantID: tenantID})
	if err != nil {
		return nil, err
	}
	if withinDays <= 0 {
		withinDays = 30
	}
	cutoff := now.Add(time.Duration(withinDays) * 24 * time.Hour)
	var out []*store.ComplianceLicense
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
	if !expiresAt.After(now.Add(time.Duration(warnDays) * 24 * time.Hour)) {
		return "expiring_soon"
	}
	return "active"
}
