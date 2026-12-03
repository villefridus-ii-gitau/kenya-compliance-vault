// Command odpc_full_lifecycle demonstrates every Kenya DPA 2019 / ODPC workflow:
// Consent (§§32-33), DSAR & Portability (§§26-36), Breach 48h/72h (§43),
// Cross-Border Transfer Guard (§§48-49), Retention & Licence Expiry Alerts (§25),
// and the consolidated ODPC Readiness Report.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/odpc"
	sdk "github.com/villefridus-ii-gitau/kenya-compliance-vault/sdk/go"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
)

func main() {
	ctx := context.Background()
	v, err := sdk.NewVault(sdk.Config{})
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	// 1. Minor consent requires guardian (§33)
	if _, err := v.Consent.Grant(ctx, odpc.GrantConsentRequest{
		TenantID: "gck", SubjectID: "CHILD-1", IsMinor: true, Purpose: "pediatric_care", PolicyVersion: "v1",
	}); errors.Is(err, sdk.ErrGuardianConsentRequired) {
		fmt.Printf("1. Minor consent blocked without guardian: %v\n", err)
	}

	con, err := v.Consent.Grant(ctx, odpc.GrantConsentRequest{
		TenantID: "gck", SubjectID: "P10023", Purpose: "telehealth_backup", PolicyVersion: "v1",
	})
	if err != nil {
		log.Fatal(err)
	}

	// 2. Cross-border transfer guard (§§48-49)
	if _, err := v.Transfer.EvaluateAndRecord(ctx, odpc.EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "US", RecipientName: "External AI",
		SensitiveData: true, Mechanism: store.MechanismSCC,
	}); errors.Is(err, sdk.ErrCrossBorderTransferBlocked) {
		fmt.Printf("2. Cross-border sensitive transfer blocked without consent and safeguards: %v\n", err)
	}
	if _, err := v.Transfer.EvaluateAndRecord(ctx, odpc.EvaluateTransferRequest{
		TenantID: "gck", DestinationCountry: "DE", RecipientName: "EU Backup",
		SensitiveData: true, Mechanism: store.MechanismExplicitConsent, ConsentID: con.ID,
		SubjectID: con.SubjectID, SafeguardsReference: "confirmed-safeguards-001",
	}); err != nil {
		log.Fatal(err)
	}

	// 3. Breach §43 48h/72h tracking & ODPC notice
	br, _ := v.Breach.Report(ctx, odpc.ReportBreachRequest{
		TenantID: "gck", Title: "Phishing Incident", Description: "Caregiver email phished",
		DataCategories: []string{"name", "phone"}, SensitiveData: false, AffectedCount: 3,
	})
	_, _ = v.Breach.NotifyODPC(ctx, "gck", br.ID, "dpo")
	notice, _ := v.Breach.GenerateODPCNotice(ctx, "gck", br.ID)
	fmt.Printf("3. ODPC §43 Breach Notice generated: within_72h_sla=%v\n", notice["within_72h_sla"])

	// 4. DSAR + Portability
	ds, _ := v.DSAR.Submit(ctx, odpc.SubmitDSARRequest{TenantID: "gck", SubjectID: "P10023", RightType: store.RightPortability})
	pkg, _ := v.DSAR.BuildPortabilityExport(ctx, "gck", "P10023")
	_, _ = v.DSAR.Complete(ctx, "gck", ds.ID, "Exported JSON package", pkg, "dpo")

	// 5. Facility & Caregiver Licence Expiry tracking
	_, _ = v.Retention.RegisterLicense(ctx, &store.ComplianceLicense{
		TenantID: "gck", EntityType: "facility", EntityID: "FAC-NAIROBI-01",
		LicenseType: "MOH_CARE_FACILITY", LicenseNumber: "MOH-2026-88",
		IssuingAuthority: "Ministry of Health Kenya",
		IssuedAt:         time.Now().UTC().AddDate(0, -11, 0),
		ExpiresAt:        time.Now().UTC().Add(15 * 24 * time.Hour),
	})
	expiring, _ := v.Retention.ListExpiringLicenses(ctx, "gck", 30, time.Now().UTC())
	fmt.Printf("4. Expiring licences within 30d: %d (%s)\n", len(expiring), expiring[0].Status)

	// 6. Consolidated ODPC Readiness Check
	rep, _ := v.Readiness.Check(ctx, "gck")
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Printf("5. Readiness Report:\n%s\n", string(b))
}
