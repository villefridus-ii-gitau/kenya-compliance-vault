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

// dsarRightAliases accepts common spellings of statutory DPA rights so a
// misspelled right_type gets either normalized or a clear error, never a
// silently wrong statutory deadline.
var dsarRightAliases = map[string]string{
	"access_request": "access", "subject_access": "access", "delete": "erasure",
	"erasure_request": "erasure", "rectify": "rectification", "correction": "rectification",
	"object": "objection", "restrict": "restriction", "portability_request": "portability",
}

// SubmitDSARRequest captures a data subject request under Kenya DPA §§26–36.
type SubmitDSARRequest struct {
	TenantID  string          `json:"tenant_id"`
	SubjectID string          `json:"subject_id"`
	RightType store.DSARRight `json:"right_type"`
	Details   string          `json:"details,omitempty"`
	ActorID   string          `json:"actor_id,omitempty"`
}

// DSARService manages Data Subject Access, Rectification, Erasure, Objection,
// Restriction, and Portability workflows with statutory ODPC deadlines.
type DSARService struct {
	store store.Store
	audit *audit.Logger
}

// NewDSARService creates a DSARService backed by st and aud.
func NewDSARService(st store.Store, aud *audit.Logger) *DSARService {
	return &DSARService{store: st, audit: aud}
}

// Submit registers a DSAR and sets its fulfillment deadline under regulations 7–12
// of the Data Protection (General) Regulations, 2021.
func (s *DSARService) Submit(ctx context.Context, req SubmitDSARRequest) (*store.DSARRequest, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.SubjectID = strings.TrimSpace(req.SubjectID)
	if req.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if strings.TrimSpace(req.SubjectID) == "" {
		return nil, fmt.Errorf("subject_id is required")
	}
	resolved, err := values.OneOfAliases("DSAR right_type", string(req.RightType), dsarRightAliases,
		string(store.RightAccess), string(store.RightRectification), string(store.RightErasure),
		string(store.RightObjection), string(store.RightRestriction), string(store.RightPortability))
	if err != nil {
		return nil, err
	}
	req.RightType = store.DSARRight(resolved)

	slaDays := 14
	switch req.RightType {
	case store.RightAccess:
		slaDays = 7
	case store.RightObjection, store.RightRectification, store.RightErasure, store.RightRestriction:
		slaDays = 14
	case store.RightPortability:
		slaDays = 30
	default:
		return nil, fmt.Errorf("unsupported DSAR right_type %q", req.RightType)
	}

	now := time.Now().UTC()
	rec := &store.DSARRequest{
		ID:          crypto.RandomID("dsar"),
		TenantID:    req.TenantID,
		SubjectID:   req.SubjectID,
		RightType:   req.RightType,
		Status:      store.DSARReceived,
		Details:     req.Details,
		SubmittedAt: now,
		DueAt:       now.AddDate(0, 0, slaDays),
	}
	if err := s.store.SaveDSAR(ctx, rec); err != nil {
		return nil, err
	}
	if s.audit != nil {
		actor := req.ActorID
		if actor == "" {
			actor = req.SubjectID
		}
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: req.TenantID, ActorID: actor, Action: "odpc.dsar.submitted",
			ResourceType: "dsar", ResourceID: rec.ID,
			Details: map[string]any{"right_type": req.RightType, "due_at": rec.DueAt},
		})
	}
	return rec, nil
}

// Complete marks a DSAR as fulfilled with a response summary and optional export payload.
func (s *DSARService) Complete(ctx context.Context, tenantID, id, summary string, exportPayload map[string]any, actorID string) (*store.DSARRequest, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	if strings.TrimSpace(summary) == "" {
		return nil, fmt.Errorf("completion summary is required")
	}
	rec, err := s.store.GetDSAR(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if rec.Status == store.DSARCompleted || rec.Status == store.DSARRejected {
		return nil, fmt.Errorf("%w: DSAR %q is already %s", store.ErrConflict, id, rec.Status)
	}
	now := time.Now().UTC()
	rec.Status = store.DSARCompleted
	rec.CompletedAt = &now
	rec.ResponseSummary = summary
	rec.ExportPayload = exportPayload
	if err := s.store.SaveDSAR(ctx, rec); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.dsar.completed",
			ResourceType: "dsar", ResourceID: rec.ID,
			Details: map[string]any{"right_type": rec.RightType},
		})
	}
	return rec, nil
}

// Reject marks a DSAR as rejected with a statutory justification (DPA §26 / Reg. 12).
func (s *DSARService) Reject(ctx context.Context, tenantID, id, reason, actorID string) (*store.DSARRequest, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	if strings.TrimSpace(reason) == "" {
		return nil, fmt.Errorf("rejection reason is required under ODPC regulations")
	}
	rec, err := s.store.GetDSAR(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if rec.Status == store.DSARCompleted || rec.Status == store.DSARRejected {
		return nil, fmt.Errorf("%w: DSAR %q is already %s", store.ErrConflict, id, rec.Status)
	}
	now := time.Now().UTC()
	rec.Status = store.DSARRejected
	rec.CompletedAt = &now
	rec.RejectionReason = reason
	if err := s.store.SaveDSAR(ctx, rec); err != nil {
		return nil, err
	}
	if s.audit != nil {
		s.audit.RecordBestEffort(ctx, audit.Event{
			TenantID: tenantID, ActorID: actorID, Action: "odpc.dsar.rejected",
			ResourceType: "dsar", ResourceID: rec.ID,
			Details: map[string]any{"reason": reason},
		})
	}
	return rec, nil
}

// BuildPortabilityExport generates a structured, machine-readable JSON data
// portability package for subjectID (Kenya DPA §38 / General Regulations).
func (s *DSARService) BuildPortabilityExport(ctx context.Context, tenantID, subjectID string) (map[string]any, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	subjectID = strings.TrimSpace(subjectID)
	if subjectID == "" {
		return nil, fmt.Errorf("subject_id is required")
	}
	filter := store.Filter{TenantID: tenantID, ExactTenant: true, SubjectID: subjectID}
	consents, err := s.store.ListConsents(ctx, filter)
	if err != nil {
		return nil, err
	}
	docs, err := s.store.ListDocuments(ctx, filter)
	if err != nil {
		return nil, err
	}
	dsars, err := s.store.ListDSARs(ctx, filter)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"schema":       "ke.odpc.data-portability.v1",
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"tenant_id":    tenantID,
		"subject_id":   subjectID,
		"consents":     consents,
		"documents":    docs,
		"dsar_history": dsars,
	}, nil
}

// ListOverdue returns open DSARs whose statutory DueAt deadline has passed as of now.
func (s *DSARService) ListOverdue(ctx context.Context, tenantID string, now time.Time) ([]*store.DSARRequest, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	all, err := s.store.ListDSARs(ctx, store.Filter{TenantID: tenantID, ExactTenant: true})
	if err != nil {
		return nil, err
	}
	overdue := []*store.DSARRequest{}
	for _, r := range all {
		if (r.Status == store.DSARReceived || r.Status == store.DSARInReview) && now.After(r.DueAt) {
			overdue = append(overdue, r)
		}
	}
	return overdue, nil
}

// List returns DSAR records matching f.
func (s *DSARService) List(ctx context.Context, f store.Filter) ([]*store.DSARRequest, error) {
	ctx = safeCtx(ctx)
	if s == nil || storeIsNil(s.store) {
		return nil, store.ErrNotConfigured
	}
	return s.store.ListDSARs(ctx, f)
}
