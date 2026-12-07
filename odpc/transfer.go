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
	Purpose             string                  `json:"purpose,omitempty"`              // Optional stated purpose; when set, the referenced consent must cover it.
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
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	req.TenantID = strings.TrimSpace(req.TenantID)
	if req.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	req.SourceCountry = normalizeCountry(req.SourceCountry)
	if req.SourceCountry == "" {
		req.SourceCountry = "KE"
	}
	if !isISOAlpha2(req.SourceCountry) {
		return nil, fmt.Errorf("source_country must be an ISO 3166-1 alpha-2 code (got %q)", req.SourceCountry)
	}
	dest := normalizeCountry(req.DestinationCountry)
	if dest == "" {
		return nil, fmt.Errorf("destination_country is required")
	}
	if !isISOAlpha2(dest) {
		return nil, fmt.Errorf("destination_country must be an ISO 3166-1 alpha-2 code (got %q)", req.DestinationCountry)
	}
	if dest != "KE" && strings.TrimSpace(req.RecipientName) == "" {
		return nil, fmt.Errorf("recipient_name is required for cross-border transfers")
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
		if req.Mechanism != "" && req.Mechanism != store.MechanismDomestic {
			tr.RejectionReason = fmt.Sprintf("DPA §48: domestic transfer mechanism must be \"domestic\", not %q", req.Mechanism)
		} else {
			tr.Mechanism = store.MechanismDomestic
		}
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
	// The consent must actually cover this transfer: when the caller states
	// a purpose it must match the consent's purpose (or its scope), and the
	// data categories sent must fall inside a scoped consent.
	if purpose := strings.TrimSpace(req.Purpose); purpose != "" {
		covered := strings.EqualFold(strings.TrimSpace(c.Purpose), purpose)
		for _, s := range c.Scope {
			if strings.EqualFold(strings.TrimSpace(s), purpose) {
				covered = true
			}
		}
		if !covered {
			return "consent does not cover the stated transfer purpose", nil
		}
	}
	if len(c.Scope) > 0 && len(req.DataCategories) > 0 {
		scope := make(map[string]bool, len(c.Scope))
		for _, s := range c.Scope {
			scope[strings.ToLower(strings.TrimSpace(s))] = true
		}
		for _, cat := range req.DataCategories {
			if !scope[strings.ToLower(strings.TrimSpace(cat))] {
				return "consent scope does not cover data category " + strings.TrimSpace(cat), nil
			}
		}
	}
	return "", nil
}

// List returns transfer evaluation records matching f.
func (s *TransferService) List(ctx context.Context, f store.Filter) ([]*store.CrossBorderTransfer, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	return s.store.ListTransfers(ctx, f)
}

// countryAliases folds full country names and common code variants (waht a
// caller in a config file plausibly types) onto ISO 3166-1 alpha-2 codes.
// Keys are in values.Canonical form (lower-case, punctuation -> "_").
var countryAliases = map[string]string{
	"kenya": "KE", "uganda": "UG", "tanzania": "TZ", "rwanda": "RW",
	"burundi": "BI", "south_sudan": "SS", "ethiopia": "ET", "somalia": "SO",
	"usa": "US", "u_s_a": "US", "united_states": "US", "america": "US",
	"uk": "UK", "united_kingdom": "UK", "britain": "UK", "england": "UK",
	"germany": "DE", "france": "FR", "netherlands": "NL", "ireland": "IE",
	"india": "IN", "china": "CN", "japan": "JP", "canada": "CA", "australia": "AU",
	"uae": "AE", "united_arab_emirates": "AE", "south_africa": "ZA", "nigeria": "NG",
	"ghana": "GH", "egypt": "EG", "morocco": "MA",
}

// normalizeCountry maps a caller-supplied country (code, full name, or common
// variant, in any case/padding) to an upper-case code.
func normalizeCountry(s string) string {
	if alias, ok := countryAliases[values.Canonical(s)]; ok {
		return alias
	}
	return strings.ToUpper(strings.TrimSpace(s))
}

// isISOAlpha2 reports whether s is exactly two ASCII letters.
func isISOAlpha2(s string) bool {
	if len(s) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}
