package odpc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/audit"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/memory"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
)

func TestODPCDPA2019Workflows(t *testing.T) {
	ctx := context.Background()
	st := nosql.NewMemoryStore()
	aud := audit.NewLogger(st)
	blobs, _ := memory.NewBlobStore(nil)

	consentSvc := NewConsentService(st, aud)
	dsarSvc := NewDSARService(st, aud)
	breachSvc := NewBreachService(st, aud)
	transferSvc := NewTransferService(st, consentSvc, aud)
	retSvc := NewRetentionService(st, blobs, aud)
	readySvc := NewReadinessService(st, aud, dsarSvc, retSvc)

	// 1. Section 33: Minor consent without guardian must fail
	if _, err := consentSvc.Grant(ctx, GrantConsentRequest{
		TenantID: "gck", SubjectID: "CHILD-1", IsMinor: true, Purpose: "care", PolicyVersion: "v1",
	}); !errors.Is(err, ErrGuardianConsentRequired) {
		t.Fatalf("expected ErrGuardianConsentRequired, got %v", err)
	}

	// Valid adult consent + withdrawal
	c, err := consentSvc.Grant(ctx, GrantConsentRequest{
		TenantID: "gck", SubjectID: "P10023", Purpose: "home_care", PolicyVersion: "2026-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ok, _, _ := consentSvc.HasValidConsent(ctx, "gck", "P10023", "home_care")
	if !ok {
		t.Fatalf("expected active consent")
	}

	// 2. Section 48-49: Cross-border transfer rules
	if _, err := transferSvc.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "US", RecipientName: "Cloud Analytics",
		SensitiveData: true, Mechanism: store.MechanismSCC,
	}); !errors.Is(err, ErrCrossBorderTransferBlocked) {
		t.Fatalf("expected ErrCrossBorderTransferBlocked without consent and safeguards, got %v", err)
	}
	if _, err := transferSvc.EvaluateAndRecord(ctx, EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "DE", RecipientName: "EU Lab",
		SensitiveData: true, Mechanism: store.MechanismExplicitConsent, ConsentID: c.ID,
		SubjectID: c.SubjectID, SafeguardsReference: "confirmed-safeguards-1",
	}); err != nil {
		t.Fatalf("expected consent-backed transfer to succeed, got %v", err)
	}

	// Withdraw consent -> HasValidConsent becomes false
	if _, err := consentSvc.Withdraw(ctx, "gck", c.ID, "P10023"); err != nil {
		t.Fatal(err)
	}
	ok, _, _ = consentSvc.HasValidConsent(ctx, "gck", "P10023", "home_care")
	if ok {
		t.Fatalf("expected withdrawn consent to be inactive")
	}

	// 3. Section 43: Breach 48h / 72h calculation & ODPC notice
	disc := time.Now().UTC().Add(-2 * time.Hour)
	br, err := breachSvc.Report(ctx, ReportBreachRequest{
		TenantID: "gck", Title: "Lost tablet", Description: "Unencrypted shift device",
		SensitiveData: true, AffectedCount: 12, DiscoveredAt: &disc,
	})
	if err != nil {
		t.Fatal(err)
	}
	if br.ODPCNotifyBy.Sub(br.DiscoveredAt) != 72*time.Hour || br.ProcessorNotifyBy.Sub(br.DiscoveredAt) != 48*time.Hour {
		t.Fatalf("unexpected statutory breach deadlines: %+v", br)
	}
	if _, err := breachSvc.NotifyODPC(ctx, "gck", br.ID, "dpo"); err != nil {
		t.Fatal(err)
	}
	notice, err := breachSvc.GenerateODPCNotice(ctx, "gck", br.ID)
	if err != nil || notice["within_72h_sla"] != true {
		t.Fatalf("expected within_72h_sla=true, got %+v err=%v", notice, err)
	}

	// 4. Section 26 DSAR + Portability
	dsar, err := dsarSvc.Submit(ctx, SubmitDSARRequest{TenantID: "gck", SubjectID: "P10023", RightType: store.RightPortability})
	if err != nil {
		t.Fatal(err)
	}
	exportPkg, err := dsarSvc.BuildPortabilityExport(ctx, "gck", "P10023")
	if err != nil || exportPkg["subject_id"] != "P10023" {
		t.Fatalf("BuildPortabilityExport failed: %v", err)
	}
	if _, err := dsarSvc.Complete(ctx, "gck", dsar.ID, "Export delivered", exportPkg, "dpo"); err != nil {
		t.Fatal(err)
	}

	// 5. Retention Legal Hold + Disposal + Readiness
	_, _, _ = blobs.Put(ctx, "gck/doc_hold.pdf", []byte("pdf"))
	past := time.Now().UTC().Add(-24 * time.Hour)
	_ = st.SaveDocument(ctx, &store.Document{
		ID: "doc_hold", TenantID: "gck", OwnerID: "P10023", Category: "consent",
		FileName: "doc_hold.pdf", BlobKey: "gck/doc_hold.pdf", RetainUntil: &past, CreatedAt: past,
	})
	if _, err := retSvc.PlaceLegalHold(ctx, "gck", "doc_hold", "Pending claim dispute", "legal"); err != nil {
		t.Fatal(err)
	}
	if _, err := retSvc.DisposeDocument(ctx, "gck", "doc_hold", "sys"); !errors.Is(err, ErrLegalHoldActive) {
		t.Fatalf("expected ErrLegalHoldActive, got %v", err)
	}
	if _, err := retSvc.ReleaseLegalHold(ctx, "gck", "doc_hold", "legal"); err != nil {
		t.Fatal(err)
	}
	if _, err := retSvc.DisposeDocument(ctx, "gck", "doc_hold", "sys"); err != nil {
		t.Fatalf("DisposeDocument failed after releasing hold: %v", err)
	}

	rep, err := readySvc.Check(ctx, "gck")
	if err != nil || !rep.Compliant || !rep.AuditChainValid {
		t.Fatalf("expected compliant readiness report, got %+v err=%v", rep, err)
	}
}
