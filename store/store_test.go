package store_test

import (
	"context"
	stdsql "database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store/nosql"
	sqlstore "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql"
	_ "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql/drivers"
)

func TestSplitStoreWithNilBackendsFailsSafely(t *testing.T) {
	s := store.NewSplitStore(nil, nil)
	ctx := context.Background()
	if err := s.Migrate(ctx); err == nil {
		t.Fatal("expected ErrNotConfigured on Migrate")
	}
	if _, err := s.GetDocument(ctx, "", "d"); err == nil {
		t.Fatal("expected ErrNotConfigured on GetDocument")
	}
	if _, err := s.ListAudit(ctx, store.Filter{}); err == nil {
		t.Fatal("expected ErrNotConfigured on ListAudit")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func runStoreConformance(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate (%s): %v", st.DriverInfo(), err)
	}

	now := time.Now().UTC()
	doc := &store.Document{
		ID: "doc_1", TenantID: "gck", OwnerID: "P1", Category: "consent",
		FileName: "consent.pdf", ContentType: "application/pdf", BlobKey: "gck/doc_1.pdf",
		SHA256: "abc", SizeBytes: 12, Encrypted: true, Classification: store.ClassSensitiveHealth, CreatedAt: now,
	}
	if err := st.SaveDocument(ctx, doc); err != nil {
		t.Fatal(err)
	}
	gotDoc, err := st.GetDocument(ctx, "gck", "doc_1")
	if err != nil || gotDoc.FileName != "consent.pdf" {
		t.Fatalf("GetDocument: got=%+v err=%v", gotDoc, err)
	}

	env := &store.Envelope{
		ID: "env_1", TenantID: "gck", DocumentID: "doc_1", DocumentSHA256: "abc",
		Title: "Care Consent", DocumentType: "consent_form", RoutingMode: store.RoutingSequential,
		Status: store.EnvelopeSent, ExternalID: "ext_sd_1", CreatedBy: "admin", CreatedAt: now,
	}
	if err := st.SaveEnvelope(ctx, env); err != nil {
		t.Fatal(err)
	}
	if gotExt, err := st.GetEnvelopeByExternalID(ctx, "ext_sd_1"); err != nil || gotExt.ID != "env_1" {
		t.Fatalf("GetEnvelopeByExternalID: got=%+v err=%v", gotExt, err)
	}

	if err := st.SaveConsent(ctx, &store.ConsentRecord{
		ID: "con_1", TenantID: "gck", SubjectID: "P1", SubjectType: "patient",
		Purpose: "home_care", LawfulBasis: "consent", PolicyVersion: "v1", Status: store.ConsentGranted, GrantedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	consents, err := st.ListConsents(ctx, store.Filter{TenantID: "gck", SubjectID: "P1"})
	if err != nil || len(consents) != 1 {
		t.Fatalf("ListConsents: len=%d err=%v", len(consents), err)
	}

	if err := st.AppendAudit(ctx, &store.AuditEntry{
		Sequence: 1, ID: "aud_1", TenantID: "gck", Timestamp: now, ActorID: "u1",
		Action: "consent.grant", ResourceType: "consent", ResourceID: "con_1", Outcome: "success",
		PrevHash: "GENESIS", EntryHash: "h1",
	}); err != nil {
		t.Fatal(err)
	}
	latest, err := st.GetLatestAudit(ctx, "gck")
	if err != nil || latest.Sequence != 1 {
		t.Fatalf("GetLatestAudit: latest=%+v err=%v", latest, err)
	}
}

func TestStoreAcrossSharedDedicatedSplitAndNoSQL(t *testing.T) {
	ctx := context.Background()

	// 1. NoSQL in-memory
	mem := nosql.NewMemoryStore()
	runStoreConformance(t, mem)
	_ = mem.Close()

	// 2. Dedicated SQLite DB
	dedDB, err := sqlstore.Open(sqlstore.DialectSQLite, filepath.Join(t.TempDir(), "compliance.db"), sqlstore.Options{TablePrefix: "kcv_"})
	if err != nil {
		t.Fatal(err)
	}
	runStoreConformance(t, dedDB)
	_ = dedDB.Close()

	// 3. Shared Host Application DB (hosts app "patients" table alongside "kcv_*" tables)
	sharedPath := filepath.Join(t.TempDir(), "host_app.db")
	hostDB, err := stdsql.Open("sqlite", sharedPath)
	if err != nil {
		t.Fatal(err)
	}
	defer hostDB.Close()
	if _, err := hostDB.Exec(`CREATE TABLE patients (id TEXT PRIMARY KEY, full_name TEXT)`); err != nil {
		t.Fatal(err)
	}
	sharedStore, err := sqlstore.NewFromStdDB(hostDB, sqlstore.Options{Dialect: sqlstore.DialectSQLite, TablePrefix: "kcv_"})
	if err != nil {
		t.Fatal(err)
	}
	runStoreConformance(t, sharedStore)
	_ = sharedStore.Close() // must NOT close hostDB
	if err := hostDB.Ping(); err != nil {
		t.Fatalf("sharedStore.Close() should not close hostDB: %v", err)
	}
	tables, err := sharedStore.DiscoverTables(ctx)
	if err != nil || len(tables) < 10 {
		t.Fatalf("expected host 'patients' + 9 kcv_* tables, got %v err=%v", tables, err)
	}

	// 4. SplitStore (Primary in shared host DB, Audit isolated in dedicated audit DB)
	auditDB, err := sqlstore.Open(sqlstore.DialectSQLite, filepath.Join(t.TempDir(), "audit_worm.db"), sqlstore.Options{TablePrefix: "audit_"})
	if err != nil {
		t.Fatal(err)
	}
	defer auditDB.Close()
	split := store.NewSplitStore(sharedStore, auditDB)
	if err := split.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := split.AppendAudit(ctx, &store.AuditEntry{
		Sequence: 1, ID: "aud_split_1", TenantID: "split", Timestamp: time.Now().UTC(),
		ActorID: "sys", Action: "split.test", ResourceType: "audit", ResourceID: "1", Outcome: "success",
		PrevHash: "GENESIS", EntryHash: "hsplit",
	}); err != nil {
		t.Fatal(err)
	}
	if latest, err := auditDB.GetLatestAudit(ctx, "split"); err != nil || latest.ID != "aud_split_1" {
		t.Fatalf("expected audit stored in separate auditDB, got %+v err=%v", latest, err)
	}
}
