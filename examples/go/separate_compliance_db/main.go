// Command separate_compliance_db demonstrates running Kenya Compliance Vault in a
// dedicated compliance database with an isolated secondary audit database (SplitStore),
// and proves that direct SQL tampering with audit_log is detected by VerifyChain.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/odpc"
	sdk "github.com/kenya-compliance-vault/kenya-compliance-vault/sdk/go"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	sqlstore "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql"
	_ "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql/drivers"
)

func main() {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "kcv-separate-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	primaryDB := filepath.Join(tmpDir, "compliance_vault.db")
	auditDB := filepath.Join(tmpDir, "audit_worm.db")

	v, err := sdk.NewVault(sdk.Config{
		Dialect:        sdk.DialectSQLite,
		DSN:            primaryDB,
		AuditDBDialect: sdk.DialectSQLite,
		AuditDBDSN:     auditDB,
		BlobDir:        filepath.Join(tmpDir, "blobs"),
		AutoMigrate:    true,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	fmt.Printf("1. Store driver: %s\n", v.Store.DriverInfo())
	_, err = v.Consent.Grant(ctx, odpc.GrantConsentRequest{
		TenantID: "gck-sep", SubjectID: "P10023", Purpose: "home_care", PolicyVersion: "v1",
	})
	if err != nil {
		log.Fatal(err)
	}
	_, err = v.Breach.Report(ctx, odpc.ReportBreachRequest{
		TenantID: "gck-sep", Title: "Test Drill", Description: "Simulated incident", SensitiveData: false, AffectedCount: 1,
	})
	if err != nil {
		log.Fatal(err)
	}

	verBefore, _ := v.Audit.VerifyChain(ctx, "gck-sep")
	fmt.Printf("2. Audit chain before tamper: valid=%v entries=%d head=%s\n", verBefore.Valid, verBefore.EntryCount, verBefore.HeadHash[:12])

	// Simulate an attacker executing raw SQL UPDATE on the separate audit DB.
	split := v.Store.(*store.SplitStore)
	audSQL := split.AuditStore.(*sqlstore.Store)
	_, err = audSQL.DB().Exec(`UPDATE audit_audit_log SET payload = replace(payload, 'odpc.consent.granted', 'forged.action') WHERE seq = 1`)
	if err != nil {
		log.Fatal(err)
	}

	verAfter, _ := v.Audit.VerifyChain(ctx, "gck-sep")
	fmt.Printf("3. Audit chain after SQL tamper: valid=%v brokenAtSeq=%d reason=%s\n",
		verAfter.Valid, verAfter.BrokenAtSequence, verAfter.Reason)
}
