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

// transferMechanismAliases covers the short forms integrators commonly send
// ("scc", "bcr", ...) and frequent spellings. Unknown mechanisms are still
// recorded as blocked by EvaluateAndRecord, so they remain auditable.
var transferMechanismAliases = map[string]string{
	"scc": "standard_contractual_clauses", "standard contractual clauses": "standard_contractual_clauses",
	"bcr": "binding_corporate_rules", "binding corporate rules": "binding_corporate_rules",
	"adequacy": "adequate_safeguards", "safeguards": "adequate_safeguards", "adequate": "adequate_safeguards",
	"explicit": "explicit_consent", "explicit consent": "explicit_consent",
	"contract": "contract_necessity", "public": "public_interest", "legal": "legal_claims",
}

// ErrCrossBorderTransferBlocked is returned when a cross-border personal data
// transfer violates Kenya DPA 2019 Sections 48–49.
var ErrCrossBorderTransferBlocked = errors.New("cross-border transfer blocked under Kenya DPA Sections 48–49")

// EvaluateTransferRequest describes a proposed outbound personal data transfer.
type EvaluateTransferRequest struct {
	TenantID           string                  `json:"tenant_id"`
	SourceCountry      string                  `json:"source_country,omitempty"`
	DestinationCountry string                  `json:"destination_country"`
	RecipientName      string                  `json:"recipient_name"`
	SubjectID          string                  `json:"subject_id,omitempty"`
	DataCategories     []string                `json:"data_categories,omitempty"`
	SensitiveData      bool                    `json:"sensitive_data"`
	Mechanism          store.TransferMechanism `json:"mechanism"`
	ConsentID          string                  `json:"consent_id,omitempty"`
	DPIAID             string                  `json:"dpia_id,omitempty"`
	ActorID            string                  `json:"actor_id,omitempty"`
}

// TransferService enforces Kenya DPA §§48–49 cross-border transfer rules.
type TransferService struct {
	store   store.Store
	consent *ConsentService
	audit   *audit.Logger
}

// NewTransferService creates a TransferService backed by st, cs, and aud.
func NewTransferService(st store.Store, cs *ConsentService, aud *audit.Logger) *TransferService {
	return &TransferService{store: st, consent: cs, audit: aud}
}

// EvaluateAndRecord assesses whether a cross-border transfer satisfies Kenya DPA §§48–49,
// persists the decision, and returns ErrCrossBorderTransferBlocked when disallowed.
func (s *TransferService) EvaluateAndRecord(ctx context.Context, req EvaluateTransferRequest) (*store.CrossBorderTransfer, error) {
	if req.SourceCountry == "" {
		req.SourceCountry = "KE"
	}
	dest := strings.ToUpper(strings.TrimSpace(req.DestinationCountry))
	if dest == "" {
		return nil, fmt.Errorf("destination_country is required")
	}
	// Normalize known aliases; leave truly unknown values untouched so the
	// existing §48 rejection path records and audits the blocked attempt.
	if resolved, err := values.OneOfAliases("transfer mechanism", string(req.Mechanism), transferMechanismAliases,
		string(store.MechanismDomestic), string(store.MechanismAdequateSafeguards), string(store.MechanismSCC),
		string(store.MechanismBCR), string(store.MechanismExplicitConsent), string(store.MechanismContractNecessity),
		string(store.MechanismPublicInterest), string(store.MechanismLegalClaims)); err == nil {
		req.Mechanism = store.TransferMechanism(resolved)
	}

	tr := &store.CrossBorderTransfer{
		ID:                 crypto.RandomID("xfr"),
		TenantID:           req.TenantID,
		SourceCountry:      strings.ToUpper(req.SourceCountry),
		DestinationCountry: dest,
		RecipientName:      req.RecipientName,
		DataCategories:     req.DataCategories,
		SensitiveData:      req.SensitiveData,
		Mechanism:          req.Mechanism,
		ConsentID:          req.ConsentID,
		DPIAID:             req.DPIAID,
		Approved:           true,
		CreatedAt:          time.Now().UTC(),
	}

	if dest == "KE" {
		tr.Mechanism = store.MechanismDomestic
	} else {
		switch req.Mechanism {
		case store.MechanismAdequateSafeguards, store.MechanismSCC, store.MechanismBCR,
			store.MechanismContractNecessity, store.MechanismPublicInterest, store.MechanismLegalClaims:
			if req.SensitiveData && strings.TrimSpace(req.DPIAID) == "" && req.Mechanism != store.MechanismAdequateSafeguards {
				tr.Approved = false
				tr.RejectionReason = "DPA §49: transferring sensitive personal data outside Kenya requires a DPIA (dpia_id) or ODPC adequacy decision"
			}
		case store.MechanismExplicitConsent:
			if strings.TrimSpace(req.ConsentID) == "" {
				tr.Approved = false
				tr.RejectionReason = "DPA §49: explicit_consent mechanism requires a valid consent_id"
			} else if c, err := s.store.GetConsent(ctx, req.TenantID, req.ConsentID); err != nil || c.Status != store.ConsentGranted {
				tr.Approved = false
				tr.RejectionReason = "DPA §49: referenced consent_id is not active/granted"
			}
		default:
			tr.Approved = false
			tr.RejectionReason = fmt.Sprintf("DPA §48: unsupported or missing cross-border transfer mechanism %q", req.Mechanism)
		}
	}

	if err := s.store.SaveTransfer(ctx, tr); err != nil {
		return nil, err
	}
	if s.audit != nil {
		outcome := "approved"
		if !tr.Approved {
			outcome = "blocked"
		}
		_, _ = s.audit.Record(ctx, audit.Event{
			TenantID: req.TenantID, ActorID: req.ActorID, Action: "odpc.transfer.evaluated",
			ResourceType: "transfer", ResourceID: tr.ID, Outcome: outcome,
			Details: map[string]any{"destination": tr.DestinationCountry, "mechanism": tr.Mechanism, "sensitive": tr.SensitiveData, "reason": tr.RejectionReason},
		})
	}
	if !tr.Approved {
		return tr, fmt.Errorf("%w: %s", ErrCrossBorderTransferBlocked, tr.RejectionReason)
	}
	return tr, nil
}

// List returns transfer evaluation records matching f.
func (s *TransferService) List(ctx context.Context, f store.Filter) ([]*store.CrossBorderTransfer, error) {
	return s.store.ListTransfers(ctx, f)
}
