package odpc

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

// breachRoleAliases and riskLevelAliases normalize risk/role labels. In
// particular, a capitalised "HIGH" must still be treated as high risk so the
// DPA §43 subject-notification flag in readiness checks remains correct.
var (
	breachRoleAliases = map[string]string{
		"data_controller": "controller", "data_processor": "processor", "controller": "controller", "processor": "processor",
	}
	riskLevelAliases = map[string]string{
		"moderate": "medium", "severe": "high", "low_risk": "low", "high_risk": "high", "critical_risk": "critical",
	}
)

// ReportBreachRequest captures a personal data breach discovery under DPA §43.
type ReportBreachRequest struct {
	TenantID           string     `json:"tenant_id"`
	ReportedByRole     string     `json:"reported_by_role,omitempty"` // controller or processor
	Title              string     `json:"title"`
	Description        string     `json:"description"`
	DataCategories     []string   `json:"data_categories,omitempty"`
	SensitiveData      bool       `json:"sensitive_data"`
	AffectedCount      int        `json:"affected_count"`
	RiskLevel          string     `json:"risk_level,omitempty"` // low, medium, high, critical
	DiscoveredAt       *time.Time `json:"discovered_at,omitempty"`
	MitigationMeasures string     `json:"mitigation_measures,omitempty"`
	ActorID            string     `json:"actor_id,omitempty"`
}

// BreachService implements Kenya DPA 2019 Section 43 breach tracking, 48-hour
// processor notification and 72-hour ODPC notification SLAs, and notice generation.
type BreachService struct {
	store store.Store
	audit *audit.Logger
}

// NewBreachService creates a BreachService backed by st and aud.
func NewBreachService(st store.Store, aud *audit.Logger) *BreachService {
	return &BreachService{store: st, audit: aud}
}

// Report records a newly discovered breach and computes statutory 48h & 72h deadlines.
func (s *BreachService) Report(ctx context.Context, req ReportBreachRequest) (*store.BreachIncident, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	req.TenantID = strings.TrimSpace(req.TenantID)
	if req.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if strings.TrimSpace(req.Title) == "" {
		return nil, fmt.Errorf("breach title is required")
	}
	if strings.TrimSpace(req.Description) == "" {
		return nil, fmt.Errorf("breach description is required")
	}
	if req.AffectedCount < 0 {
		return nil, fmt.Errorf("affected_count must not be negative (got %d)", req.AffectedCount)
	}
	if req.ReportedByRole == "" {
		req.ReportedByRole = "controller"
	} else {
		resolved, err := values.OneOfAliases("reported_by_role", req.ReportedByRole, breachRoleAliases, "controller", "processor")
		if err != nil {
			return nil, err
		}
		req.ReportedByRole = resolved
	}
	if req.RiskLevel == "" {
		if req.SensitiveData {
			req.RiskLevel = "high"
		} else {
			req.RiskLevel = "medium"
		}
	} else {
		resolved, err := values.OneOfAliases("risk_level", req.RiskLevel, riskLevelAliases, "low", "medium", "high", "critical")
		if err != nil {
			return nil, err
		}
		req.RiskLevel = resolved
	}
	disc := time.Now().UTC()
	if req.DiscoveredAt != nil && !req.DiscoveredAt.IsZero() {
		disc = req.DiscoveredAt.UTC()
		// A future discovery time (clock typo, wrong year) would push the
		// statutory 48h/72h deadlines years into the future and hide the
		// breach from every overdue check. Allow only small clock skew.
		if disc.After(time.Now().UTC().Add(5 * time.Minute)) {
			return nil, fmt.Errorf("discovered_at must not be in the future (got %s)", disc.Format(time.RFC3339))
		}
	}

	inc := &store.BreachIncident{
		ID:                 crypto.RandomID("brch"),
		TenantID:           req.TenantID,
		ReportedByRole:     req.ReportedByRole,
		Title:              req.Title,
		Description:        req.Description,
		DataCategories:     req.DataCategories,
		SensitiveData:      req.SensitiveData,
		AffectedCount:      req.AffectedCount,
		RiskLevel:          req.RiskLevel,
		DiscoveredAt:       disc,
		ProcessorNotifyBy:  disc.Add(48 * time.Hour),
		ODPCNotifyBy:       disc.Add(72 * time.Hour),
		MitigationMeasures: req.MitigationMeasures,
		Status:             "open",
	}
	if err := s.store.SaveBreach(ctx, inc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: req.TenantID, ActorID: req.ActorID, Action: "odpc.breach.reported",
			ResourceType: "breach", ResourceID: inc.ID,
			Details: map[string]any{"risk_level": inc.RiskLevel, "affected_count": inc.AffectedCount, "odpc_notify_by": inc.ODPCNotifyBy},
		})
	}
	return inc, nil
}

// NotifyODPC records that the statutory breach notification was submitted to the ODPC.
func (s *BreachService) NotifyODPC(ctx context.Context, tenantID, id, actorID string) (*store.BreachIncident, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	inc, err := s.store.GetBreach(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if inc.ODPCNotifiedAt != nil {
		// Idempotent: never overwrite the original statutory notification
		// timestamp with a later duplicate call.
		return inc, nil
	}
	now := time.Now().UTC()
	inc.ODPCNotifiedAt = &now
	inc.Status = "odpc_notified"
	if err := s.store.SaveBreach(ctx, inc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		within72h := !now.After(inc.ODPCNotifyBy)
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.breach.odpc_notified",
			ResourceType: "breach", ResourceID: inc.ID,
			Details: map[string]any{"within_72h_sla": within72h},
		})
	}
	return inc, nil
}

// NotifySubjects records that affected data subjects were notified without undue delay (DPA §43(1)(b)).
func (s *BreachService) NotifySubjects(ctx context.Context, tenantID, id, actorID string) (*store.BreachIncident, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	inc, err := s.store.GetBreach(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if inc.SubjectsNotifiedAt != nil {
		return inc, nil
	}
	now := time.Now().UTC()
	inc.SubjectsNotifiedAt = &now
	if err := s.store.SaveBreach(ctx, inc); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.breach.subjects_notified",
			ResourceType: "breach", ResourceID: inc.ID,
		})
	}
	return inc, nil
}

// GenerateODPCNotice builds a structured statutory breach notification report per Kenya DPA §43.
func (s *BreachService) GenerateODPCNotice(ctx context.Context, tenantID, id string) (map[string]any, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	inc, err := s.store.GetBreach(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	refTime := now
	if inc.ODPCNotifiedAt != nil {
		refTime = *inc.ODPCNotifiedAt
	}
	return map[string]any{
		"authority":                     "Office of the Data Protection Commissioner (ODPC) — Kenya",
		"statutory_basis":               "Data Protection Act, 2019 — Section 43",
		"incident_id":                   inc.ID,
		"tenant_id":                     inc.TenantID,
		"title":                         inc.Title,
		"nature_of_breach":              inc.Description,
		"categories_of_data":            inc.DataCategories,
		"sensitive_personal_data":       inc.SensitiveData,
		"approximate_affected_subjects": inc.AffectedCount,
		"risk_level":                    inc.RiskLevel,
		"discovered_at":                 inc.DiscoveredAt,
		"odpc_72h_deadline":             inc.ODPCNotifyBy,
		"odpc_notified_at":              inc.ODPCNotifiedAt,
		"within_72h_sla":                !refTime.After(inc.ODPCNotifyBy),
		"high_risk_subject_notice_req":  inc.RiskLevel == "high" || inc.RiskLevel == "critical",
		"subjects_notified_at":          inc.SubjectsNotifiedAt,
		"mitigation_measures":           inc.MitigationMeasures,
	}, nil
}

// List returns breach incidents matching f.
func (s *BreachService) List(ctx context.Context, f store.Filter) ([]*store.BreachIncident, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	return s.store.ListBreaches(ctx, f)
}
