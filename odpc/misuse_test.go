package odpc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

func misuseServices() (*ConsentService, *DSARService, *BreachService, *TransferService, *RetentionService, store.Store) {
	st := nosql.NewMemoryStore()
	aud := audit.NewLogger(st)
	consent := NewConsentService(st, aud)
	return consent, NewDSARService(st, aud), NewBreachService(st, aud), NewTransferService(st, consent, aud), NewRetentionService(st, nil, aud), st
}

func TestDSARRightTypoIsNormalizedOrRejected(t *testing.T) {
	_, dsar, _, _, _, _ := misuseServices()
	ctx := context.Background()
	for _, right := range []string{"ACCESS", " access_request ", "delete", "Rectify"} {
		rec, err := dsar.Submit(ctx, SubmitDSARRequest{TenantID: "gck", SubjectID: "P1", RightType: store.DSARRight(right)})
		if err != nil {
			t.Errorf("right %q rejected: %v", right, err)
			continue
		}
		want := map[string]store.DSARRight{"ACCESS": store.RightAccess, " access_request ": store.RightAccess,
			"delete": store.RightErasure, "Rectify": store.RightRectification}[right]
		if rec.RightType != want {
			t.Errorf("right %q normalized to %q, want %q", right, rec.RightType, want)
		}
	}
	if _, err := dsar.Submit(ctx, SubmitDSARRequest{TenantID: "gck", SubjectID: "P1", RightType: "acces"}); err == nil {
		t.Fatal("typo right_type must not be silently accepted")
	} else if !errors.Is(err, values.ErrInvalid) || !strings.Contains(err.Error(), "access") {
		t.Fatalf("expected helpful error, got %v", err)
	}
}

func TestBreachAndTransferEnumsAreNormalized(t *testing.T) {
	consent, _, breach, transfer, _, _ := misuseServices()
	ctx := context.Background()

	con, err := consent.Grant(ctx, GrantConsentRequest{
		TenantID: "gck", SubjectID: "P1", Purpose: "transfer", PolicyVersion: "v1",
		ProofMethod: "e_signature", LawfulBasis: "LEGAL OBLIGATION",
	})
	if err != nil {
		t.Fatal(err)
	}
	if con.ProofMethod != "esign" || con.LawfulBasis != "legal_obligation" {
		t.Fatalf("consent metadata not normalized: %+v", con)
	}
	if _, err := consent.Grant(ctx, GrantConsentRequest{
		TenantID: "gck", SubjectID: "P2", Purpose: "x", PolicyVersion: "v1", LawfulBasis: "made_up_basis",
	}); err == nil {
		t.Fatal("invalid lawful_basis silently accepted")
	}
	if _, err := consent.Grant(ctx, GrantConsentRequest{
		TenantID: "gck", SubjectID: "P2", Purpose: "x", PolicyVersion: "v1", ExpiresInDays: -1,
	}); err == nil {
		t.Fatal("negative expiry silently accepted")
	}

	inc, err := breach.Report(ctx, ReportBreachRequest{
		TenantID: "gck", Title: "Leak", ReportedByRole: "data processor", RiskLevel: "HIGH",
	})
	if err != nil {
		t.Fatal(err)
	}
	if inc.ReportedByRole != "processor" || inc.RiskLevel != "high" {
		t.Fatalf("breach metadata not normalized: %+v", inc)
	}
	if _, err := breach.Report(ctx, ReportBreachRequest{TenantID: "gck", Title: "Leak", RiskLevel: "catastrophic"}); err == nil {
		t.Fatal("invalid risk level silently accepted")
	}
	if _, err := breach.Report(ctx, ReportBreachRequest{TenantID: "gck", Title: "Leak", AffectedCount: -2}); err == nil {
		t.Fatal("negative affected_count silently accepted")
	}

	tr, err := transfer.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "us", RecipientName: "vendor", Mechanism: "scc",
	})
	if err != nil || tr.Mechanism != store.MechanismSCC {
		t.Fatalf("scc alias not normalized: %+v %v", tr, err)
	}
	blocked, err := transfer.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "US", RecipientName: "vendor", Mechanism: "telepathy",
	})
	if !errors.Is(err, ErrCrossBorderTransferBlocked) || blocked.Approved {
		t.Fatalf("unknown mechanism must be recorded as blocked: %+v %v", blocked, err)
	}
	if !strings.Contains(blocked.RejectionReason, "telepathy") {
		t.Fatalf("rejection reason should name the bad mechanism: %q", blocked.RejectionReason)
	}
}

func TestTransferConsentMustBeCurrentAndSpecificToSubject(t *testing.T) {
	consent, dsar, _, transfers, _, st := misuseServices()
	ctx := context.Background()
	grant := GrantConsentRequest{TenantID: "tenant", SubjectID: "subject", Purpose: "transfer", PolicyVersion: "v1"}
	child := grant
	child.SubjectType = "minor"
	if _, err := consent.Grant(ctx, child); !errors.Is(err, ErrGuardianConsentRequired) {
		t.Fatalf("guardian proof missing: %v", err)
	}
	rec, err := consent.Grant(ctx, grant)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := consent.HasValidConsent(ctx, "", grant.SubjectID, grant.Purpose); ok || err != nil {
		t.Fatalf("consent matched another tenant: active=%v err=%v", ok, err)
	}
	if _, err := dsar.BuildPortabilityExport(ctx, grant.TenantID, " "); err == nil {
		t.Fatal("portability export must require a subject")
	}
	req := EvaluateTransferRequest{
		TenantID: grant.TenantID, SubjectID: "another-subject", DestinationCountry: "US",
		Mechanism: store.MechanismSCC, SensitiveData: true, ConsentID: rec.ID, SafeguardsReference: "confirmed-1",
	}
	if result, err := transfers.EvaluateAndRecord(ctx, req); !errors.Is(err, ErrCrossBorderTransferBlocked) || result.Approved {
		t.Fatalf("transfer accepted consent for another subject: %+v, %v", result, err)
	}
	req.SubjectID = grant.SubjectID
	expired := time.Now().Add(-time.Hour)
	rec.ExpiresAt = &expired
	if err := st.SaveConsent(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if result, err := transfers.EvaluateAndRecord(ctx, req); !errors.Is(err, ErrCrossBorderTransferBlocked) || result.Approved {
		t.Fatalf("transfer accepted expired consent: %+v, %v", result, err)
	}
	if ok, _, err := consent.HasValidConsent(ctx, grant.TenantID, grant.SubjectID, grant.Purpose); ok || err != nil {
		t.Fatalf("expired consent matched: active=%v err=%v", ok, err)
	}
	if saved, err := st.GetConsent(ctx, grant.TenantID, rec.ID); err != nil || saved.Status != store.ConsentGranted {
		t.Fatalf("consent check changed stored record: %+v, %v", saved, err)
	}
}

func TestDSARFulfillmentDeadlines(t *testing.T) {
	_, dsar, _, _, _, _ := misuseServices()
	for right, days := range map[store.DSARRight]int{
		store.RightAccess: 7, store.RightObjection: 14, store.RightRectification: 14,
		store.RightErasure: 14, store.RightRestriction: 14, store.RightPortability: 30,
	} {
		rec, err := dsar.Submit(context.Background(), SubmitDSARRequest{TenantID: "test", SubjectID: "test", RightType: right})
		if err != nil {
			t.Fatal(err)
		}
		if want := rec.SubmittedAt.AddDate(0, 0, days); !rec.DueAt.Equal(want) {
			t.Errorf("%s due at %v, want %v", right, rec.DueAt, want)
		}
	}
}

func TestRetentionInputsAreValidated(t *testing.T) {
	_, _, _, _, retention, _ := misuseServices()
	ctx := context.Background()
	pol, err := retention.RegisterPolicy(ctx, &store.RetentionPolicy{
		Name: "care", RetentionDays: 30, DisposalAction: "anonymise",
	})
	if err != nil || pol.DisposalAction != "anonymize" {
		t.Fatalf("disposal alias not normalized: %+v %v", pol, err)
	}
	if _, err := retention.RegisterPolicy(ctx, &store.RetentionPolicy{Name: "x", RetentionDays: 1, DisposalAction: "wipe"}); err == nil {
		t.Fatal("invalid disposal action silently accepted")
	}
	if _, err := retention.RegisterPolicy(ctx, nil); err == nil {
		t.Fatal("nil policy must not panic")
	}
	if _, err := retention.RegisterLicense(ctx, nil); err == nil {
		t.Fatal("nil license must not panic")
	}
}
