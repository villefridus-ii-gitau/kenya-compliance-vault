// Command shared_db_app demonstrates sharing one application SQL database
// (*sql.DB with a host "patients" table) with Kenya Compliance Vault (kcv_* tables),
// mounting /api/compliance onto the host HTTP mux, capturing DPA §32 consent,
// signing a patient admission agreement under KICA §83P, and verifying the seal.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/esign"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/odpc"
	sdk "github.com/kenya-compliance-vault/kenya-compliance-vault/sdk/go"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	sqlstore "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql"
	_ "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql/drivers"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/vault"
)

func main() {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "kcv-shared-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	// 1. Host application opens its own SQLite (or PostgreSQL) database with app tables.
	hostDB, err := sql.Open("sqlite", filepath.Join(tmpDir, "hospital_app.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer hostDB.Close()

	_, err = hostDB.Exec(`
		CREATE TABLE patients (patient_id TEXT PRIMARY KEY, full_name TEXT, phone TEXT);
		INSERT INTO patients VALUES ('P10023', 'Jane Wanjiku', '0712345678');
	`)
	if err != nil {
		log.Fatal(err)
	}

	// 2. Attach Kenya Compliance Vault to the SAME *sql.DB using prefix "kcv_".
	v, err := sdk.NewVault(sdk.Config{
		SharedSQLDB: hostDB,
		Dialect:     sdk.DialectSQLite,
		TablePrefix: "kcv_",
		BlobDir:     filepath.Join(tmpDir, "blobs"),
		AutoMigrate: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	// Confirm host table and compliance tables coexist in the same DB.
	tables, _ := v.Store.(*sqlstore.Store).DiscoverTables(ctx)
	fmt.Printf("1. Shared DB tables (%d): %v\n", len(tables), tables)

	// 3. Mount compliance routes onto host app mux under /api/compliance.
	mux := http.NewServeMux()
	if _, err := sdk.Mount(mux, v, sdk.MountOptions{Prefix: "/api/compliance"}); err != nil {
		log.Fatal(err)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 4. Record DPA §32 consent + upload & KICA §83P e-sign admission agreement.
	con, err := v.Consent.Grant(ctx, odpc.GrantConsentRequest{
		TenantID: "gck", SubjectID: "P10023", Purpose: "residential_care", PolicyVersion: "2026-v1",
	})
	if err != nil {
		log.Fatal(err)
	}
	doc, err := v.UploadDocument(ctx, vault.UploadDocumentRequest{
		TenantID: "gck", OwnerID: "P10023", Category: "admission_agreement",
		FileName: "admission_P10023.pdf", Data: []byte("%PDF-1.4\nGoval Care Admission Consent\n%%EOF"),
		Classification: store.ClassSensitiveHealth, ActorID: "coord1",
	})
	if err != nil {
		log.Fatal(err)
	}
	env, err := v.ESign.CreateEnvelope(ctx, esign.CreateEnvelopeRequest{
		TenantID: "gck", DocumentID: doc.ID, Title: "Admission Consent", DocumentType: "consent_form",
		Signers:   []store.Signer{{ID: "p1", Name: "Jane Wanjiku", Email: "jane@example.ke", Role: "patient", Order: 1}},
		CreatedBy: "coord1",
	})
	if err != nil {
		log.Fatal(err)
	}
	sent, err := v.ESign.SendEnvelope(ctx, "gck", env.ID, "coord1")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := v.ESign.Sign(ctx, esign.SignRequest{
		TenantID: "gck", EnvelopeID: env.ID, SignerID: "p1", Token: sent.SignerTokens["p1"], SignatureText: "Jane Wanjiku",
	}); err != nil {
		log.Fatal(err)
	}
	sealVer, _ := v.ESign.VerifySeal(ctx, "gck", env.ID)
	ready, _ := v.Readiness.Check(ctx, "gck")

	fmt.Printf("2. Consent=%s | Doc=%s (encrypted=%v) | SealValid=%v | ODPCScore=%d\n",
		con.ID, doc.ID, doc.Encrypted, sealVer.Valid, ready.Score)
}
