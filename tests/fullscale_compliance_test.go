package tests

import (
	"bytes"
	"context"
	stdsql "database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/api"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/odpc"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/verify"
)

func TestFullScaleMultiDatabaseKenyaComplianceVault(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// =========================================================================
	// Scenario A: Shared Host Application SQLite DB + Split Dedicated Audit DB
	//             + AES-256-GCM Encrypted Local Disk BlobStore
	// =========================================================================
	appDBPath := filepath.Join(tmpDir, "host_healthcare_app.db")
	auditDBPath := filepath.Join(tmpDir, "dedicated_immutable_audit.db")
	blobDir := filepath.Join(tmpDir, "encrypted_blobs")

	hostDB, err := stdsql.Open("sqlite", appDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer hostDB.Close()

	// Create ordinary host application tables that must coexist untouched with kcv_* tables.
	if _, err := hostDB.ExecContext(ctx, `
		CREATE TABLE patients (
			id TEXT PRIMARY KEY,
			full_name TEXT NOT NULL,
			national_id TEXT NOT NULL,
			phone TEXT NOT NULL
		);
		CREATE TABLE caregivers (
			id TEXT PRIMARY KEY,
			full_name TEXT NOT NULL,
			nck_license TEXT NOT NULL
		);
		INSERT INTO patients VALUES ('P-100', 'Jane Wanjiku', '28374651', '+254712345678');
		INSERT INTO caregivers VALUES ('CG-1', 'Nurse Grace Akinyi', 'NCK-77102');
	`); err != nil {
		t.Fatal(err)
	}

	sharedVault, err := vault.New(vault.Config{
		SharedSQLDB:    hostDB,
		Dialect:        sqlstore.DialectSQLite,
		TablePrefix:    "kcv_",
		AuditDBDialect: sqlstore.DialectSQLite,
		AuditDBDSN:     auditDBPath,
		AutoMigrate:    true,
		BlobDir:        blobDir,
		EncryptionKey:  bytes.Repeat([]byte{0x11}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sharedVault.Close()

	tenant := "nairobi-care"

	// 1. Seed 50 Kenya DPA consents (including §33 minor guardian consent)
	for i := 0; i < 50; i++ {
		req := odpc.GrantConsentRequest{
			TenantID:      tenant,
			SubjectID:     fmt.Sprintf("P-%03d", i),
			Purpose:       "home_care",
			PolicyVersion: "2026.1",
		}
		if i%5 == 0 {
			req.IsMinor = true
			req.GuardianID = fmt.Sprintf("G-%03d", i)
			req.GuardianName = fmt.Sprintf("Guardian %03d", i)
			req.GuardianRelation = "parent"
		}
		if _, err := sharedVault.Consent.Grant(ctx, req); err != nil {
			t.Fatalf("Grant consent %d failed: %v", i, err)
		}
	}

	// 2. Seed 30 sequential & parallel encrypted e-signature envelopes under KICA §83P
	var firstEnvelopeID string
	var firstDocBlobKey string
	for i := 0; i < 30; i++ {
		pdf := []byte(fmt.Sprintf("%%PDF-1.4\nKenya Home Care Agreement #%d for Jane Wanjiku\n%%%%EOF", i))
		doc, err := sharedVault.UploadDocument(ctx, vault.UploadDocumentRequest{
			TenantID:       tenant,
			OwnerID:        fmt.Sprintf("P-%03d", i),
			Category:       "agreement",
			FileName:       fmt.Sprintf("care_agreement_%02d.pdf", i),
			Classification: store.ClassSensitiveHealth,
			Data:           pdf,
			ActorID:        "coordinator-1",
		})
		if err != nil {
			t.Fatalf("UploadDocument %d failed: %v", i, err)
		}
		if i == 0 {
			firstDocBlobKey = doc.BlobKey
		}

		mode := store.RoutingSequential
		if i%2 == 1 {
			mode = store.RoutingParallel
		}
		env, err := sharedVault.ESign.CreateEnvelope(ctx, esign.CreateEnvelopeRequest{
			TenantID:     tenant,
			DocumentID:   doc.ID,
			Title:        fmt.Sprintf("Home Care Agreement #%d", i),
			DocumentType: "care_agreement",
			RoutingMode:  mode,
			Signers: []store.Signer{
				{ID: "patient", Name: "Patient", Email: fmt.Sprintf("p%d@example.ke", i), Role: "patient", Order: 1},
				{ID: "caregiver", Name: "Nurse Grace", Email: "grace@gck.co.ke", Role: "caregiver", Order: 2},
			},
			Fields: []store.SignatureField{
				{ID: "sig_p", SignerID: "patient", Type: store.FieldSignature, Page: 1, Required: true},
				{ID: "chk_dpa", SignerID: "patient", Type: store.FieldCheckbox, Page: 1, Required: true},
				{ID: "sig_c", SignerID: "caregiver", Type: store.FieldSignature, Page: 1, Required: true},
			},
			CreatedBy: "coordinator-1",
		})
		if err != nil {
			t.Fatalf("CreateEnvelope %d failed: %v", i, err)
		}
		if i == 0 {
			firstEnvelopeID = env.ID
		}
		sent, err := sharedVault.ESign.SendEnvelope(ctx, tenant, env.ID, "coordinator-1")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sharedVault.ESign.Sign(ctx, esign.SignRequest{
			TenantID: tenant, EnvelopeID: env.ID, SignerID: "patient", Token: sent.SignerTokens["patient"],
			FieldValues: map[string]any{"chk_dpa": true}, SignatureText: "Patient Signed",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := sharedVault.ESign.Sign(ctx, esign.SignRequest{
			TenantID: tenant, EnvelopeID: env.ID, SignerID: "caregiver", Token: sent.SignerTokens["caregiver"],
			SignatureText: "Grace Akinyi",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 3. Seed 20 DSARs, 10 Breaches, 15 Cross-border transfers, 25 Licences
	for i := 0; i < 20; i++ {
		dsar, err := sharedVault.DSAR.Submit(ctx, odpc.SubmitDSARRequest{
			TenantID:  tenant,
			SubjectID: fmt.Sprintf("P-%03d", i),
			RightType: store.RightPortability,
		})
		if err != nil {
			t.Fatal(err)
		}
		if i < 15 {
			pkg, _ := sharedVault.DSAR.BuildPortabilityExport(ctx, tenant, fmt.Sprintf("P-%03d", i))
			if _, err := sharedVault.DSAR.Complete(ctx, tenant, dsar.ID, "Delivered JSON", pkg, "dpo"); err != nil {
				t.Fatal(err)
			}
		}
	}

	for i := 0; i < 10; i++ {
		disc := time.Now().UTC().Add(-1 * time.Hour)
		br, err := sharedVault.Breach.Report(ctx, odpc.ReportBreachRequest{
			TenantID: tenant, Title: fmt.Sprintf("Incident #%d", i), Description: "Drill breach",
			SensitiveData: i%2 == 0, AffectedCount: i + 1, DiscoveredAt: &disc,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sharedVault.Breach.NotifyODPC(ctx, tenant, br.ID, "dpo"); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 15; i++ {
		if _, err := sharedVault.Transfer.EvaluateAndRecord(ctx, odpc.EvaluateTransferRequest{
			TenantID: tenant, DestinationCountry: "DE", RecipientName: fmt.Sprintf("Processor-%d", i),
			SensitiveData: false, Mechanism: store.MechanismAdequateSafeguards, DPIAID: fmt.Sprintf("dpia-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 25; i++ {
		if _, err := sharedVault.Retention.RegisterLicense(ctx, &store.ComplianceLicense{
			TenantID: tenant, EntityType: "caregiver", EntityID: fmt.Sprintf("CG-%02d", i),
			LicenseType: "NCK", LicenseNumber: fmt.Sprintf("NCK-%05d", i),
			IssuingAuthority: "Nursing Council of Kenya",
			IssuedAt:         time.Now().UTC().AddDate(-1, 0, 0),
			ExpiresAt:        time.Now().UTC().Add(time.Duration(10+i*15) * 24 * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Verify KICA §83P seal and full-scale HTTP + DB verification runner via mounted server
	sealVer, err := sharedVault.ESign.VerifySeal(ctx, tenant, firstEnvelopeID)
	if err != nil || !sealVer.Valid {
		t.Fatalf("expected valid KICA §83P seal, got err=%v ver=%+v", err, sealVer)
	}

	audVer, err := sharedVault.Audit.VerifyChain(ctx, tenant)
	if err != nil || !audVer.Valid || audVer.EntryCount < 100 {
		t.Fatalf("expected valid hash chain with >=100 entries, got %+v err=%v", audVer, err)
	}

	hostMux := http.NewServeMux()
	hostMux.HandleFunc("/patients", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"host_app":"ok"}`))
	})
	if _, err := api.Mount(hostMux, sharedVault, api.MountOptions{Prefix: "/api/compliance"}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(hostMux)
	defer ts.Close()

	rep, err := verify.NewRunner(verify.Options{
		BaseURL: ts.URL + "/api/compliance", Vault: sharedVault, TenantID: tenant,
	}).RunAll(ctx)
	if err != nil || !rep.Passed {
		t.Fatalf("full-scale verify failed: err=%v\n%s", err, rep.FormatText())
	}

	// Verify host table `patients` & `caregivers` remain intact in shared DB alongside `kcv_*`
	var patientCount int
	if err := hostDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM patients`).Scan(&patientCount); err != nil || patientCount != 1 {
		t.Fatalf("expected untouched host patients table count=1, got %d err=%v", patientCount, err)
	}

	// Verify AES-256-GCM disk blob tamper detection
	rawDiskPath := filepath.Join(blobDir, filepath.FromSlash(firstDocBlobKey))
	encBytes, err := os.ReadFile(rawDiskPath)
	if err != nil || len(encBytes) < 10 {
		t.Fatalf("expected encrypted .enc file on disk at %s: err=%v", rawDiskPath, err)
	}
	encBytes[len(encBytes)-1] ^= 0xFF
	if err := os.WriteFile(rawDiskPath, encBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sharedVault.Blobs.Get(ctx, firstDocBlobKey); err == nil || err == storage.ErrBlobNotFound {
		t.Fatalf("expected tamper error reading corrupted encrypted blob, got %v", err)
	}

	// Verify SQL audit_audit_log tamper detection on isolated Audit DB
	auditDB, err := stdsql.Open("sqlite", auditDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer auditDB.Close()
	if _, err := auditDB.ExecContext(ctx, `UPDATE audit_audit_log SET payload = replace(payload, 'home_care', 'tampered_purpose') WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	tamperedAud, err := sharedVault.Audit.VerifyChain(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if tamperedAud.Valid {
		t.Fatalf("expected audit VerifyChain to detect SQL tampering in audit_audit_log")
	}

	// =========================================================================
	// Scenario B: Dedicated Compliance SQLite DB
	// =========================================================================
	dedDBPath := filepath.Join(tmpDir, "dedicated_compliance.db")
	dedVault, err := vault.New(vault.Config{
		Dialect:     sqlstore.DialectSQLite,
		DSN:         dedDBPath,
		TablePrefix: "comp_",
		AutoMigrate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dedVault.Close()

	dedRep, err := verify.NewRunner(verify.Options{
		Handler:  api.NewServer(dedVault),
		Vault:    dedVault,
		TenantID: "ded-tenant",
	}).RunAll(ctx)
	if err != nil || !dedRep.Passed {
		t.Fatalf("dedicated compliance DB verify failed: err=%v\n%s", err, dedRep.FormatText())
	}
}
