// Package odpc implements workflows and statutory guardrails aligned with the
// Kenya Data Protection Act, 2019 (DPA 2019) and the Data Protection (General)
// Regulations, 2021 enforced by the Office of the Data Protection Commissioner (ODPC).
package odpc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/audit"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/values"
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
var ErrGuardianConsentRequired = errors.New("Kenya DPA Section 33: minor consent requires guardian_id, guardian_name, and guardian_relation")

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
	if strings.TrimSpace(req.SubjectID) == "" {
		return nil, fmt.Errorf("subject_id is required")
	}
	if strings.TrimSpace(req.Purpose) == "" {
		return nil, fmt.Errorf("purpose is required (DPA §32 specific consent)")
	}
	if strings.TrimSpace(req.PolicyVersion) == "" {
		return nil, fmt.Errorf("policy_version is required (DPA §32 informed consent)")
	}
	if req.IsMinor {
		if strings.TrimSpace(req.GuardianID) == "" || strings.TrimSpace(req.GuardianName) == "" || strings.TrimSpace(req.GuardianRelation) == "" {
			return nil, ErrGuardianConsentRequired
		}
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
		req.ProofMethod = "explicit_affirmative"
	} else {
		resolved, err := values.OneOfAliases("proof_method", req.ProofMethod, proofMethodAliases,
			"checkbox", "esign", "paper_scan", "otp", "explicit_affirmative", "web_form", "verbal")
		if err != nil {
			return nil, err
		}
		req.ProofMethod = resolved
	}
	if req.ExpiresInDays < 0 {
		return nil, fmt.Errorf("expires_in_days must not be negative (got %d)", req.ExpiresInDays)
	}

	now := time.Now().UTC()
	var exp *time.Time
	if req.ExpiresInDays > 0 {
		t := now.Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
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
		_, _ = s.audit.Record(ctx, audit.Event{
			TenantID: req.TenantID, ActorID: actor, Action: "odpc.consent.granted",
			ResourceType: "consent", ResourceID: rec.ID, IPAddress: req.ProofIP,
			Details: map[string]any{"subject_id": req.SubjectID, "purpose": req.Purpose, "is_minor": req.IsMinor, "policy_version": req.PolicyVersion},
		})
	}
	return rec, nil
}

// Withdraw revokes a previously granted consent (DPA §32 right to withdraw at any time).
func (s *ConsentService) Withdraw(ctx context.Context, tenantID, consentID, actorID string) (*store.ConsentRecord, error) {
	rec, err := s.store.GetConsent(ctx, tenantID, consentID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	rec.Status = store.ConsentWithdrawn
	rec.WithdrawnAt = &now
	if err := s.store.SaveConsent(ctx, rec); err != nil {
		return nil, err
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.consent.withdrawn",
			ResourceType: "consent", ResourceID: rec.ID,
			Details: map[string]any{"subject_id": rec.SubjectID, "purpose": rec.Purpose},
		})
	}
	return rec, nil
}

// HasValidConsent reports whether subjectID currently has active, unexpired consent for purpose.
func (s *ConsentService) HasValidConsent(ctx context.Context, tenantID, subjectID, purpose string) (bool, *store.ConsentRecord, error) {
	list, err := s.store.ListConsents(ctx, store.Filter{
		TenantID:  tenantID,
		SubjectID: subjectID,
		Purpose:   purpose,
		Status:    string(store.ConsentGranted),
	})
	if err != nil {
		return false, nil, err
	}
	now := time.Now().UTC()
	for _, rec := range list {
		if rec.ExpiresAt != nil && now.After(*rec.ExpiresAt) {
			rec.Status = store.ConsentExpired
			_ = s.store.SaveConsent(ctx, rec)
			continue
		}
		return true, rec, nil
	}
	return false, nil, nil
}

// List returns consent records matching f.
func (s *ConsentService) List(ctx context.Context, f store.Filter) ([]*store.ConsentRecord, error) {
	return s.store.ListConsents(ctx, f)
}
