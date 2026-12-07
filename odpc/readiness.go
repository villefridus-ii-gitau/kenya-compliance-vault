package odpc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
)

// Finding describes a single compliance gap or notice detected by RunReadinessCheck.
type Finding struct {
	Severity  string `json:"severity"` // error, warning, info
	Code      string `json:"code"`
	Reference string `json:"reference"` // Statutory DPA/KICA section
	Message   string `json:"message"`
}

// ReadinessReport summarizes an organization's current Kenya DPA 2019 / ODPC posture.
type ReadinessReport struct {
	TenantID             string    `json:"tenant_id"`
	GeneratedAt          time.Time `json:"generated_at"`
	Compliant            bool      `json:"compliant"`
	Score                int       `json:"score"`
	AuditChainValid      bool      `json:"audit_chain_valid"`
	AuditEntryCount      int       `json:"audit_entry_count"`
	OverdueDSARs         int       `json:"overdue_dsars"`
	UnnotifiedBreaches   int       `json:"unnotified_breaches"`
	OverdueBreaches72h   int       `json:"overdue_breaches_72h"`
	ExpiredLicenses      int       `json:"expired_licenses"`
	ExpiringLicenses     int       `json:"expiring_licenses"`
	DocumentsDueDisposal int       `json:"documents_due_disposal"`
	BlockedTransfers     int       `json:"blocked_transfers"`
	Findings             []Finding `json:"findings"`
}

// ReadinessService evaluates overall Kenya DPA / ODPC compliance posture for a tenant.
type ReadinessService struct {
	store     store.Store
	audit     *audit.Logger
	dsar      *DSARService
	retention *RetentionService
}

// NewReadinessService creates a ReadinessService.
func NewReadinessService(st store.Store, aud *audit.Logger, ds *DSARService, ret *RetentionService) *ReadinessService {
	return &ReadinessService{store: st, audit: aud, dsar: ds, retention: ret}
}

// Check computes a comprehensive ODPC readiness score and findings list for tenantID.
func (s *ReadinessService) Check(ctx context.Context, tenantID string) (*ReadinessReport, error) {
	ctx = safeCtx(ctx)
	// Fail closed: a partially-wired readiness service (or a forgotten
	// tenant) must never report a perfect score over unchecked territory.
	if s == nil || storeIsNil(s.store) || s.audit == nil || s.dsar == nil || s.retention == nil {
		return nil, store.ErrNotConfigured
	}
	// Trim before use: a padded tenant (" gck " from an env var) must check
	// the real tenant's records, not report a perfect score over an empty
	// namespace that happens to share the padded name.
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" || len(tenantID) > 128 {
		return nil, errors.New("tenant_id must contain between 1 and 128 bytes")
	}
	now := time.Now().UTC()
	rep := &ReadinessReport{
		TenantID:    tenantID,
		GeneratedAt: now,
		Compliant:   true,
		Score:       100,
	}

	// 1. Verify immutable audit chain
	if s.audit != nil {
		chain, err := s.audit.VerifyChain(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		rep.AuditChainValid = chain.Valid
		rep.AuditEntryCount = chain.EntryCount
		if !chain.Valid {
			rep.Compliant = false
			rep.Score -= 40
			rep.Findings = append(rep.Findings, Finding{
				Severity:  "error",
				Code:      "AUDIT_CHAIN_BROKEN",
				Reference: "DPA §41 Security Safeguards",
				Message:   chain.Reason,
			})
		}
	}

	// 2. Check overdue DSARs
	if s.dsar != nil {
		overdue, err := s.dsar.ListOverdue(ctx, tenantID, now)
		if err != nil {
			return nil, err
		}
		rep.OverdueDSARs = len(overdue)
		if len(overdue) > 0 {
			rep.Compliant = false
			rep.Score -= min(25, len(overdue)*10)
			rep.Findings = append(rep.Findings, Finding{
				Severity:  "error",
				Code:      "DSAR_SLA_OVERDUE",
				Reference: "DPA §§26–36 & Regs 2021",
				Message:   fmt.Sprintf("%d Data Subject Access Request(s) past statutory deadline", len(overdue)),
			})
		}
	}

	// 3. Check Section 43 72h breach SLAs
	filter := store.Filter{TenantID: tenantID, ExactTenant: true}
	breaches, err := s.store.ListBreaches(ctx, filter)
	if err != nil {
		return nil, err
	}
	for _, b := range breaches {
		if b.ODPCNotifiedAt == nil && b.Status != "resolved" {
			rep.UnnotifiedBreaches++
			if now.After(b.ODPCNotifyBy) {
				rep.OverdueBreaches72h++
			}
		}
	}
	if rep.OverdueBreaches72h > 0 {
		rep.Compliant = false
		rep.Score -= 30
		rep.Findings = append(rep.Findings, Finding{
			Severity:  "error",
			Code:      "BREACH_72H_OVERDUE",
			Reference: "DPA §43 Breach Notification",
			Message:   fmt.Sprintf("%d breach incident(s) exceeded the 72-hour ODPC notification deadline", rep.OverdueBreaches72h),
		})
	} else if rep.UnnotifiedBreaches > 0 {
		rep.Score -= 5
		rep.Findings = append(rep.Findings, Finding{
			Severity:  "warning",
			Code:      "BREACH_PENDING_ODPC_NOTICE",
			Reference: "DPA §43 Breach Notification",
			Message:   fmt.Sprintf("%d open breach incident(s) pending ODPC notification", rep.UnnotifiedBreaches),
		})
	}

	// 4. Check expiring/expired licences
	if s.retention != nil {
		lics, err := s.retention.ListExpiringLicenses(ctx, tenantID, 30, now)
		if err != nil {
			return nil, err
		}
		for _, l := range lics {
			if l.Status == "expired" {
				rep.ExpiredLicenses++
			} else {
				rep.ExpiringLicenses++
			}
		}
		if rep.ExpiredLicenses > 0 {
			rep.Compliant = false
			rep.Score -= min(20, rep.ExpiredLicenses*10)
			rep.Findings = append(rep.Findings, Finding{
				Severity:  "error",
				Code:      "REGULATORY_LICENSE_EXPIRED",
				Reference: "ODPC / Facility / Caregiver Licensing",
				Message:   fmt.Sprintf("%d regulatory licence(s) or credential(s) have expired", rep.ExpiredLicenses),
			})
		}
		if rep.ExpiringLicenses > 0 {
			rep.Score -= 5
			rep.Findings = append(rep.Findings, Finding{
				Severity:  "warning",
				Code:      "REGULATORY_LICENSE_EXPIRING",
				Reference: "ODPC / Facility / Caregiver Licensing",
				Message:   fmt.Sprintf("%d licence(s) expiring within 30 days", rep.ExpiringLicenses),
			})
		}

		// 5. Check documents due for disposal
		due, err := s.retention.ListDueForDisposal(ctx, tenantID, now)
		if err != nil {
			return nil, err
		}
		rep.DocumentsDueDisposal = len(due)
		if len(due) > 0 {
			rep.Score -= 5
			rep.Findings = append(rep.Findings, Finding{
				Severity:  "warning",
				Code:      "RETENTION_DISPOSAL_DUE",
				Reference: "DPA §25 & Reg. 35 Storage Limitation",
				Message:   fmt.Sprintf("%d document(s) passed retention schedule and are due for disposal", len(due)),
			})
		}
	}

	// 6. Track blocked cross-border transfers
	transfers, err := s.store.ListTransfers(ctx, filter)
	if err != nil {
		return nil, err
	}
	for _, tr := range transfers {
		if !tr.Approved {
			rep.BlockedTransfers++
		}
	}
	if rep.BlockedTransfers > 0 {
		rep.Findings = append(rep.Findings, Finding{
			Severity:  "info",
			Code:      "BLOCKED_TRANSFERS_RECORDED",
			Reference: "DPA §§48–49 Cross-Border Transfers",
			Message:   fmt.Sprintf("%d non-compliant cross-border transfer attempt(s) were blocked", rep.BlockedTransfers),
		})
	}

	if rep.Score < 0 {
		rep.Score = 0
	}
	return rep, nil
}
