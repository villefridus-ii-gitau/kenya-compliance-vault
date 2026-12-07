package odpc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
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
	TenantID            string                  `json:"tenant_id"`
	SourceCountry       string                  `json:"source_country,omitempty"`
	DestinationCountry  string                  `json:"destination_country"`
	RecipientName       string                  `json:"recipient_name"`
	SubjectID           string                  `json:"subject_id,omitempty"`
	DataCategories      []string                `json:"data_categories,omitempty"`
	SensitiveData       bool                    `json:"sensitive_data"`
	Mechanism           store.TransferMechanism `json:"mechanism"`
	ConsentID           string                  `json:"consent_id,omitempty"`
	DPIAID              string                  `json:"dpia_id,omitempty"`
	SafeguardsReference string                  `json:"safeguards_reference,omitempty"` // Reference to confirmed safeguards for sensitive transfers.
	ActorID             string                  `json:"actor_id,omitempty"`
}

// TransferService enforces Kenya DPA §§48–49 cross-border transfer rules.
type TransferService struct {
	store store.Store
	audit *audit.Logger
}

// NewTransferService creates a TransferService backed by st and aud.
// The consent service argument is retained for source compatibility.
func NewTransferService(st store.Store, _ *ConsentService, aud *audit.Logger) *TransferService {
	return &TransferService{store: st, audit: aud}
}

// EvaluateAndRecord checks the supplied transfer evidence and persists the decision.
// The caller verifies that the consent covers the proposed transfer and the
// safeguards reference corresponds to actual confirmation.
func (s *TransferService) EvaluateAndRecord(ctx context.Context, req EvaluateTransferRequest) (*store.CrossBorderTransfer, error) {
	ctx = safeCtx(ctx)
	if s == nil || s.store == nil {
		return nil, store.ErrNotConfigured
	}
	req.SourceCountry = strings.ToUpper(strings.TrimSpace(req.SourceCountry))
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
		ID:                  crypto.RandomID("xfr"),
		TenantID:            req.TenantID,
		SourceCountry:       req.SourceCountry,
		DestinationCountry:  dest,
		RecipientName:       req.RecipientName,
		SubjectID:           req.SubjectID,
		DataCategories:      req.DataCategories,
		SensitiveData:       req.SensitiveData,
		Mechanism:           req.Mechanism,
		ConsentID:           req.ConsentID,
		DPIAID:              req.DPIAID,
		SafeguardsReference: strings.TrimSpace(req.SafeguardsReference),
		CreatedAt:           time.Now().UTC(),
	}

	if dest == "KE" {
		tr.Mechanism = store.MechanismDomestic
	} else {
		switch tr.Mechanism {
		case store.MechanismAdequateSafeguards, store.MechanismSCC, store.MechanismBCR, store.MechanismContractNecessity,
			store.MechanismPublicInterest, store.MechanismLegalClaims, store.MechanismExplicitConsent:
		default:
			tr.RejectionReason = fmt.Sprintf("DPA §48: unsupported or missing cross-border transfer mechanism %q", req.Mechanism)
		}
		if tr.RejectionReason == "" && req.SensitiveData && tr.SafeguardsReference == "" {
			tr.RejectionReason = "DPA §49: sensitive transfers require a safeguards_reference confirming appropriate safeguards"
		}
		if tr.RejectionReason == "" && (req.SensitiveData || req.Mechanism == store.MechanismExplicitConsent) {
			reason, err := s.checkTransferConsent(ctx, req, tr.CreatedAt)
			if err != nil {
				return nil, err
			}
			tr.RejectionReason = reason
		}
	}
	tr.Approved = tr.RejectionReason == ""

	if err := s.store.SaveTransfer(ctx, tr); err != nil {
		return nil, err
	}
	if s.audit != nil {
		outcome := "approved"
		if !tr.Approved {
			outcome = "blocked"
		}
		s.audit.RecordBestEffort(ctx, audit.Event{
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

func (s *TransferService) checkTransferConsent(ctx context.Context, req EvaluateTransferRequest, at time.Time) (string, error) {
	if strings.TrimSpace(req.SubjectID) == "" || strings.TrimSpace(req.ConsentID) == "" {
		return "transfer requires subject_id and consent_id", nil
	}
	c, err := s.store.GetConsent(ctx, req.TenantID, req.ConsentID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("checking transfer consent: %w", err)
	}
	if c == nil || c.TenantID != req.TenantID || c.SubjectID != req.SubjectID || c.LawfulBasis != "consent" || !consentActiveAt(c, at) {
		return "consent_id must refer to active consent for the transfer subject", nil
	}
	return "", nil
}

// List returns transfer evaluation records matching f.
func (s *TransferService) List(ctx context.Context, f store.Filter) ([]*store.CrossBorderTransfer, error) {
	ctx = safeCtx(ctx)
	if s == nil || s.store == nil {
		return nil, store.ErrNotConfigured
	}
	return s.store.ListTransfers(ctx, f)
}
