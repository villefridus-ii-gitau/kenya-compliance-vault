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

	cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/esign"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/odpc"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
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
	// The example deletes its temporary data. A deployed application loads its
	// encryption and signing keys from persistent secret storage.
	key, err := cv.GenerateAESKey()
	if err != nil {
		log.Fatal(err)
	}
	v, err := cv.NewContext(ctx, cv.Config{
		SharedSQLDB:   hostDB,
		Dialect:       cv.DialectSQLite,
		TablePrefix:   "kcv_",
		BlobDir:       filepath.Join(tmpDir, "blobs"),
		EncryptionKey: key,
		AutoMigrate:   true,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	// Confirm host table and compliance tables coexist in the same DB.
	tables, err := v.Store.(*sqlstore.Store).DiscoverTables(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("1. Shared DB tables (%d): %v\n", len(tables), tables)

	// 3. Mount compliance routes onto host app mux under /api/compliance.
	mux := http.NewServeMux()
	if _, err := cv.Mount(mux, v, cv.MountOptions{Prefix: "/api/compliance", RequireIdentity: true}); err != nil {
		log.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/compliance/v1/documents", nil)
	resp := httptest.NewRecorder()
	// The host middleware supplies the authenticated identity in production.
	mux.ServeHTTP(resp, req.WithContext(cv.WithIdentity(req.Context(), "gck", "coord1")))
	if resp.Code != http.StatusOK {
		log.Fatalf("vault mount returned HTTP %d: %s", resp.Code, resp.Body)
	}

	// 4. Record DPA §32 consent + upload & KICA §83P e-sign admission agreement.
	con, err := v.Consent.Grant(ctx, odpc.GrantConsentRequest{
		TenantID: "gck", SubjectID: "P10023", Purpose: "residential_care", PolicyVersion: "2026-v1",
	})
	if err != nil {
		log.Fatal(err)
	}
	doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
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
	sealVer, err := v.ESign.VerifySeal(ctx, "gck", env.ID)
	if err != nil {
		log.Fatal(err)
	}
	if !sealVer.Valid {
		log.Fatal(sealVer.Reason)
	}
	ready, err := v.Readiness.Check(ctx, "gck")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("2. Consent=%s | Doc=%s (encrypted=%v) | SealValid=%v | ODPCScore=%d\n",
		con.ID, doc.ID, doc.Encrypted, sealVer.Valid, ready.Score)
}
