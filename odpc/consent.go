// Package odpc implements workflows and statutory guardrails aligned with the
// Kenya Data Protection Act, 2019 (DPA 2019) and the Data Protection (General)
// Regulations, 2021 enforced by the Office of the Data Protection Commissioner (ODPC).
package odpc

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

// Accepted spellings for consent metadata. A typo in lawful_basis or
// proof_method would otherwise weaken the §32/§33 consent evidence chain.
var (
	subjectTypeAliases = map[string]string{
		"data_subject": "data_subject", "minor": "child", "customer": "customer",
	}
	lawfulBasisAliases = map[string]string{
		"legal obligation": "legal_obligation", "legitimate interests": "legitimate_interest",
		"legitimate_interest": "legitimate_interest", "vital interests": "vital_interest",
		"public interest": "public_task",
	}
	proofMethodAliases = map[string]string{
		"e_signature": "esign", "digital_signature": "esign", "paper": "paper_scan",
		"web_form": "web_form", "explicit affirmative": "explicit_affirmative",
	}
)

// ErrGuardianConsentRequired enforces DPA 2019 Section 33: processing personal
// data of a child requires verifiable consent from a parent or legal guardian.
var ErrGuardianConsentRequired = errors.New("minor consent requires guardian_id, guardian_name, and guardian_relation (Kenya DPA §33)")

// storeIsNil detects typed-nil stores (a nil *Store passed through the
// interface), which slip past == nil and panic on first use.
func storeIsNil(st store.Store) bool {
	if st == nil {
		return true
	}
	rv := reflect.ValueOf(st)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

// safeCtx substitutes a background context for a nil one so a nil-context
// caller mistake yields normal operation (or a backend error) rather than a
// panic from ctx.Err()/context.WithTimeout on a nil parent.
func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// GrantConsentRequest describes a free, specific, informed consent capture event.
type GrantConsentRequest struct {
	TenantID         string         `json:"tenant_id"`
	SubjectID        string         `json:"subject_id"`
	SubjectType      string         `json:"subject_type"`
	IsMinor          bool           `json:"is_minor"`
	GuardianID       string         `json:"guardian_id,omitempty"`
	GuardianName     string         `json:"guardian_name,omitempty"`
	GuardianRelation string         `json:"guardian_relation,omitempty"`
	Purpose          string         `json:"purpose"`
	LawfulBasis      string         `json:"lawful_basis,omitempty"`
	PolicyVersion    string         `json:"policy_version"`
	Scope            []string       `json:"scope,omitempty"`
	ExpiresInDays    int            `json:"expires_in_days,omitempty"`
	ProofIP          string         `json:"proof_ip,omitempty"`
	ProofUserAgent   string         `json:"proof_user_agent,omitempty"`
	ProofMethod      string         `json:"proof_method,omitempty"`
	ProofSignature   string         `json:"proof_signature,omitempty"`
	ActorID          string         `json:"actor_id,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

// ConsentService manages DPA §§32–33 consent capture, withdrawal, and verification.
type ConsentService struct {
	store store.Store
	audit *audit.Logger
}

// NewConsentService creates a ConsentService backed by st and aud.
func NewConsentService(st store.Store, aud *audit.Logger) *ConsentService {
	return &ConsentService{store: st, audit: aud}
}

// Grant records an explicit affirmative consent under Kenya DPA Sections 32 & 33.
func (s *ConsentService) Grant(ctx context.Context, req GrantConsentRequest) (*store.ConsentRecord, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	// Trim identifiers at ingress: a padded subject/tenant ID would store
	// records in a namespace no trimmed lookup can ever find.
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.SubjectID = strings.TrimSpace(req.SubjectID)
	req.Purpose = strings.TrimSpace(req.Purpose)
	req.GuardianID = strings.TrimSpace(req.GuardianID)
	if req.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if strings.TrimSpace(req.SubjectID) == "" {
		return nil, fmt.Errorf("subject_id is required")
	}
	if strings.TrimSpace(req.Purpose) == "" {
		return nil, fmt.Errorf("purpose is required (DPA §32 specific consent)")
	}
	if strings.TrimSpace(req.PolicyVersion) == "" {
		return nil, fmt.Errorf("policy_version is required (DPA §32 informed consent)")
	}
	if req.SubjectType == "" {
		req.SubjectType = "patient"
	} else {
		resolved, err := values.OneOfAliases("subject_type", req.SubjectType, subjectTypeAliases,
			"patient", "child", "caregiver", "guardian", "franchisee", "customer", "data_subject", "organization", "staff")
		if err != nil {
			return nil, err
		}
		req.SubjectType = resolved
	}
	req.IsMinor = req.IsMinor || req.SubjectType == "child"
	if req.IsMinor && (strings.TrimSpace(req.GuardianID) == "" || strings.TrimSpace(req.GuardianName) == "" || strings.TrimSpace(req.GuardianRelation) == "") {
		return nil, ErrGuardianConsentRequired
	}
	if req.LawfulBasis == "" {
		req.LawfulBasis = "consent"
	} else {
		resolved, err := values.OneOfAliases("lawful_basis", req.LawfulBasis, lawfulBasisAliases,
			"consent", "contract", "legal_obligation", "vital_interest", "public_task", "legitimate_interest")
		if err != nil {
			return nil, err
		}
		req.LawfulBasis = resolved
	}
	if req.ProofMethod == "" {
		// Never fabricate proof: an omitted proof_method is recorded as
		// unspecified, not as the strongest §32 affirmative evidence.
		req.ProofMethod = "unspecified"
	} else {
		resolved, err := values.OneOfAliases("proof_method", req.ProofMethod, proofMethodAliases,
			"checkbox", "esign", "paper_scan", "otp", "explicit_affirmative", "web_form", "verbal", "unspecified")
		if err != nil {
			return nil, err
		}
		req.ProofMethod = resolved
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > MaxRetentionDays {
		return nil, fmt.Errorf("expires_in_days must be between 0 and %d", MaxRetentionDays)
	}

	now := time.Now().UTC()
	var exp *time.Time
	if req.ExpiresInDays > 0 {
		t := now.AddDate(0, 0, req.ExpiresInDays)
		exp = &t
	}

	rec := &store.ConsentRecord{
		ID:               crypto.RandomID("con"),
		TenantID:         req.TenantID,
		SubjectID:        req.SubjectID,
		SubjectType:      req.SubjectType,
		IsMinor:          req.IsMinor,
		GuardianID:       req.GuardianID,
		GuardianName:     req.GuardianName,
		GuardianRelation: req.GuardianRelation,
		Purpose:          req.Purpose,
		LawfulBasis:      req.LawfulBasis,
		PolicyVersion:    req.PolicyVersion,
		Scope:            req.Scope,
		Status:           store.ConsentGranted,
		GrantedAt:        now,
		ExpiresAt:        exp,
		ProofIP:          req.ProofIP,
		ProofUserAgent:   req.ProofUserAgent,
		ProofMethod:      req.ProofMethod,
		ProofSignature:   req.ProofSignature,
		Metadata:         req.Metadata,
	}
	if err := s.store.SaveConsent(ctx, rec); err != nil {
		return nil, err
	}
	if s.audit != nil {
		actor := req.ActorID
		if actor == "" {
			actor = req.SubjectID
		}
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: req.TenantID, ActorID: actor, Action: "odpc.consent.granted",
			ResourceType: "consent", ResourceID: rec.ID, IPAddress: req.ProofIP,
			Details: map[string]any{"subject_id": req.SubjectID, "purpose": req.Purpose, "is_minor": req.IsMinor, "policy_version": req.PolicyVersion},
		})
	}
	return rec, nil
}

// Withdraw revokes a previously granted consent (DPA §32 right to withdraw at any time).
func (s *ConsentService) Withdraw(ctx context.Context, tenantID, consentID, actorID string) (*store.ConsentRecord, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	rec, err := s.store.GetConsent(ctx, tenantID, consentID)
	if err != nil {
		return nil, err
	}
	if rec.Status == store.ConsentWithdrawn {
		return rec, nil
	}
	now := time.Now().UTC()
	rec.Status = store.ConsentWithdrawn
	rec.WithdrawnAt = &now
	if err := s.store.SaveConsent(ctx, rec); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.consent.withdrawn",
			ResourceType: "consent", ResourceID: rec.ID,
			Details: map[string]any{"subject_id": rec.SubjectID, "purpose": rec.Purpose},
		})
	}
	return rec, nil
}

// HasValidConsent reports whether subjectID currently has active, unexpired consent for purpose.
func (s *ConsentService) HasValidConsent(ctx context.Context, tenantID, subjectID, purpose string) (bool, *store.ConsentRecord, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return false, nil, store.ErrNotConfigured
	}
	tenantID = strings.TrimSpace(tenantID)
	subjectID = strings.TrimSpace(subjectID)
	purpose = strings.TrimSpace(purpose)
	if strings.TrimSpace(subjectID) == "" || strings.TrimSpace(purpose) == "" {
		return false, nil, fmt.Errorf("subject_id and purpose are required")
	}
	list, err := s.store.ListConsents(ctx, store.Filter{
		TenantID:    tenantID,
		ExactTenant: true,
		SubjectID:   subjectID,
		Purpose:     purpose,
		Status:      string(store.ConsentGranted),
	})
	if err != nil {
		return false, nil, err
	}
	now := time.Now().UTC()
	for _, rec := range list {
		if rec.TenantID == tenantID && rec.SubjectID == subjectID && rec.Purpose == purpose && consentActiveAt(rec, now) {
			return true, rec, nil
		}
	}
	return false, nil, nil
}

func consentActiveAt(rec *store.ConsentRecord, now time.Time) bool {
	return rec.Status == store.ConsentGranted && rec.WithdrawnAt == nil && !now.Before(rec.GrantedAt) &&
		(rec.ExpiresAt == nil || now.Before(*rec.ExpiresAt))
}

// List returns consent records matching f.
func (s *ConsentService) List(ctx context.Context, f store.Filter) ([]*store.ConsentRecord, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	return s.store.ListConsents(ctx, f)
}
