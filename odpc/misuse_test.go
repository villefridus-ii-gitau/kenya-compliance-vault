package odpc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/memory"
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
		TenantID: "gck", Title: "Leak", Description: "records exposed", ReportedByRole: "data processor", RiskLevel: "HIGH",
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
		TenantID: grant.TenantID, SubjectID: "another-subject", DestinationCountry: "US", RecipientName: "US Vendor",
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
		TenantID: "gck", Name: "care", RetentionDays: 30, DisposalAction: "anonymise",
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

func TestBatch3StateAndDateGuards(t *testing.T) {
	consent, dsarSvc, breachSvc, transferSvc, _, st := misuseServices()
	ctx := context.Background()

	// Future breach discovery must not push statutory deadlines out years.
	future := time.Now().UTC().AddDate(10, 0, 0)
	if _, err := breachSvc.Report(ctx, ReportBreachRequest{
		TenantID: "gck", Title: "x", Description: "d", DiscoveredAt: &future,
	}); err == nil {
		t.Fatal("future discovered_at must be rejected")
	}
	// Duplicate ODPC notification keeps the original timestamp.
	inc, err := breachSvc.Report(ctx, ReportBreachRequest{
		TenantID: "gck", Title: "x", Description: "d", AffectedCount: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := breachSvc.NotifyODPC(ctx, "gck", inc.ID, "dpo")
	if err != nil {
		t.Fatal(err)
	}
	second, err := breachSvc.NotifyODPC(ctx, "gck", inc.ID, "dpo")
	if err != nil || !second.ODPCNotifiedAt.Equal(*first.ODPCNotifiedAt) {
		t.Fatalf("duplicate notify must be idempotent: %+v err=%v", second, err)
	}

	// DSAR terminal states cannot flip-flop; completion needs a summary.
	rec, err := dsarSvc.Submit(ctx, SubmitDSARRequest{TenantID: "gck", SubjectID: "P1", RightType: store.RightAccess})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dsarSvc.Complete(ctx, "gck", rec.ID, "  ", nil, "dpo"); err == nil {
		t.Fatal("empty completion summary must be rejected")
	}
	if _, err := dsarSvc.Complete(ctx, "gck", rec.ID, "done", nil, "dpo"); err != nil {
		t.Fatal(err)
	}
	if _, err := dsarSvc.Reject(ctx, "gck", rec.ID, "reason", "dpo"); err == nil {
		t.Fatal("completed DSAR must not be rejectable")
	}

	// Omitted proof_method is honestly "unspecified", never fabricated proof.
	con, err := consent.Grant(ctx, GrantConsentRequest{
		TenantID: "gck", SubjectID: " P9 ", Purpose: "care", PolicyVersion: "v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if con.ProofMethod != "unspecified" || con.SubjectID != "P9" {
		t.Fatalf("proof/subject not normalized honestly: %+v", con)
	}
	if ok, _, err := consent.HasValidConsent(ctx, "gck", "P9", "care"); err != nil || !ok {
		t.Fatalf("trimmed subject must find trimmed consent: ok=%v err=%v", ok, err)
	}
	_ = st

	// Country names normalize; garbage codes and missing recipients are
	// rejected; a Kenyan transfer cannot smuggle a bogus mechanism.
	if _, err := transferSvc.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "Kenya", Mechanism: "telepathy",
	}); err == nil || !errors.Is(err, ErrCrossBorderTransferBlocked) {
		t.Fatalf("KE + bogus mechanism must be blocked, got %v", err)
	}
	if _, err := transferSvc.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "XX-not-a-country", RecipientName: "r", Mechanism: store.MechanismSCC,
	}); err == nil {
		t.Fatal("garbage destination_country must be rejected")
	}
	if _, err := transferSvc.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "US", Mechanism: store.MechanismSCC,
	}); err == nil {
		t.Fatal("missing recipient_name must be rejected")
	}
	// Consent scope must cover the categories actually sent.
	scoped, err := consent.Grant(ctx, GrantConsentRequest{
		TenantID: "gck", SubjectID: "P10", Purpose: "care", PolicyVersion: "v1",
		Scope: []string{"billing"}, ProofMethod: "checkbox",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transferSvc.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "US", RecipientName: "Vendor", SubjectID: "P10",
		Mechanism: store.MechanismExplicitConsent, ConsentID: scoped.ID, SafeguardsReference: "s1",
		DataCategories: []string{"health_records"},
	}); err == nil || !errors.Is(err, ErrCrossBorderTransferBlocked) {
		t.Fatalf("out-of-scope category must block transfer, got %v", err)
	}
}

func TestRetentionPolicyCrossTenantOverwriteAndPendingDisposalPolicy(t *testing.T) {
	_, _, _, _, retention, st := misuseServices()
	ctx := context.Background()

	if _, err := retention.RegisterPolicy(ctx, &store.RetentionPolicy{
		ID: "pol1", TenantID: "tenantA", Name: "care", RetentionDays: 30, DisposalAction: "delete",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := retention.RegisterPolicy(ctx, &store.RetentionPolicy{
		ID: "pol1", TenantID: "tenantB", Name: "care", RetentionDays: 9999, DisposalAction: "archive",
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("cross-tenant policy overwrite must conflict, got %v", err)
	}
	got, err := st.GetRetentionPolicy(ctx, "tenantA", "pol1")
	if err != nil || got.RetentionDays != 30 {
		t.Fatalf("tenantA policy must be untouched: %+v err=%v", got, err)
	}

	// A DisposalPending document must not bypass an anonymize policy.
	blobs, err := memory.NewBlobStore(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = blobs.Put(ctx, "documents/doc1", []byte("pdf"))
	if err := st.SaveDocument(ctx, &store.Document{
		ID: "doc1", TenantID: "tenantA", BlobKey: "documents/doc1",
		RetentionPolicyID: "pol1", DisposalPending: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := retention.RegisterPolicy(ctx, &store.RetentionPolicy{
		ID: "pol2", TenantID: "tenantA", Name: "med", RetentionDays: 30, DisposalAction: "anonymize",
	}); err != nil {
		t.Fatal(err)
	}
	doc, _ := st.GetDocument(ctx, "tenantA", "doc1")
	doc.RetentionPolicyID = "pol2"
	if err := st.SaveDocument(ctx, doc); err != nil {
		t.Fatal(err)
	}
	svc := NewRetentionService(st, blobs, audit.NewLogger(st))
	if _, err := svc.DisposeDocument(ctx, "tenantA", "doc1", "sys"); !errors.Is(err, ErrDisposalRequiresApplication) {
		t.Fatalf("pending disposal must still honor anonymize policy, got %v", err)
	}
	if _, err := blobs.Get(ctx, "documents/doc1"); err != nil {
		t.Fatalf("blob must survive policy-blocked disposal: %v", err)
	}
	// Missing blob store is reported without persisting pending state.
	doc2 := &store.Document{ID: "doc2", TenantID: "tenantA", BlobKey: "documents/doc2"}
	if err := st.SaveDocument(ctx, doc2); err != nil {
		t.Fatal(err)
	}
	noBlobs := NewRetentionService(st, nil, audit.NewLogger(st))
	if _, err := noBlobs.DisposeDocument(ctx, "tenantA", "doc2", "sys"); err == nil {
		t.Fatal("nil blob store must error")
	}
	stored, _ := st.GetDocument(ctx, "tenantA", "doc2")
	if stored.DisposalPending {
		t.Fatal("pending must not be persisted when disposal cannot proceed")
	}
}

func TestReadinessTrimsPaddedTenant(t *testing.T) {
	st := nosql.NewMemoryStore()
	aud := audit.NewLogger(st)
	dsarSvc := NewDSARService(st, aud)
	retSvc := NewRetentionService(st, nil, aud)
	ready := NewReadinessService(st, aud, dsarSvc, retSvc)
	rep, err := ready.Check(context.Background(), " gck ")
	if err != nil {
		t.Fatal(err)
	}
	if rep.TenantID != "gck" {
		t.Fatalf("padded tenant must be trimmed before checks, got %q", rep.TenantID)
	}
}
