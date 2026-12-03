package store_test

import (
	"context"
	stdsql "database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers"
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
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("repeating migration (%s): %v", st.DriverInfo(), err)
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
	for _, tenantID := range []string{"", "GCK", "gck "} {
		if _, err := st.GetDocument(ctx, tenantID, doc.ID); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetDocument allowed tenant %q to read %q: %v", tenantID, doc.TenantID, err)
		}
	}
	legacy := &store.Document{ID: "legacy", FileName: "legacy.pdf"}
	if err := st.SaveDocument(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetDocument(ctx, "", legacy.ID); err != nil {
		t.Fatalf("GetDocument could not read legacy empty tenant: %v", err)
	}
	if list, err := st.ListDocuments(ctx, store.Filter{ExactTenant: true}); err != nil || len(list) != 1 || list[0].ID != legacy.ID {
		t.Fatalf("exact empty-tenant list = %+v, %v", list, err)
	}
	stale := *gotDoc
	gotDoc.LegalHold = true
	if err := store.UpdateDocument(ctx, st, gotDoc); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateDocument(ctx, st, &stale); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale document update = %v", err)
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
	duplicate := *env
	duplicate.ID, duplicate.TenantID = "env_2", "another"
	if err := st.SaveEnvelope(ctx, &duplicate); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetEnvelopeByExternalID(ctx, env.ExternalID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("ambiguous external reference = %v", err)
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
	other := *latest
	other.ID, other.TenantID = "aud_2", "GCK"
	if err := st.AppendAudit(ctx, &other); err != nil {
		t.Fatalf("separate audit tenant with a different case: %v", err)
	}
	other.ID = "aud_3"
	if err := st.AppendAudit(ctx, &other); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate audit sequence = %v", err)
	}
}

func runOutboxConformance(t *testing.T, st *sqlstore.Store) {
	t.Helper()
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	job := &store.OutboxJob{ID: "job_1", TenantID: "gck", Kind: "test", IdempotencyKey: "reference", NextAttemptAt: now.Add(time.Nanosecond)}
	if err := st.EnqueueOutbox(ctx, job); err != nil {
		t.Fatal(err)
	}
	other := *job
	other.TenantID, other.ID = "GCK", "job_2"
	if err := st.EnqueueOutbox(ctx, &other); err != nil {
		t.Fatalf("other tenant's idempotency key: %v", err)
	}
	duplicate := *job
	duplicate.ID = "job_3"
	if err := st.EnqueueOutbox(ctx, &duplicate); !errors.Is(err, store.ErrOutboxConflict) {
		t.Fatalf("duplicate job: %v", err)
	}
	saved, err := st.GetOutboxByKey(ctx, job.TenantID, job.IdempotencyKey)
	if err != nil || saved.ID != job.ID {
		t.Fatalf("find by tenant and key: %+v, %v", saved, err)
	}
	if jobs, err := st.ClaimOutbox(ctx, job.TenantID, now, time.Second, 10); err != nil || len(jobs) != 0 {
		t.Fatalf("claim before due: %v, %v", jobs, err)
	}
	due := job.NextAttemptAt
	claimed, err := st.ClaimOutbox(ctx, job.TenantID, due, time.Second, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != job.ID {
		t.Fatalf("scoped claim when due: %v, %v", claimed, err)
	}
	if err := st.FailOutboxLease(ctx, job.ID, claimed[0].Attempts, due, store.OutboxPending, due.Add(time.Minute), "retry"); err != nil {
		t.Fatal(err)
	}
	retried, err := st.ClaimOutbox(ctx, job.TenantID, due.Add(time.Minute), time.Second, 1)
	if err != nil || len(retried) != 1 {
		t.Fatalf("retry: %v, %v", retried, err)
	}
	if err := st.CompleteOutboxLease(ctx, job.ID, claimed[0].Attempts, due.Add(time.Minute)); !errors.Is(err, store.ErrOutboxLeaseLost) {
		t.Fatalf("stale completion: %v", err)
	}
	if err := st.CompleteOutboxLease(ctx, job.ID, retried[0].Attempts, due.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestExternalSQLStoreConformance(t *testing.T) {
	for _, target := range []struct {
		dialect sqlstore.Dialect
		dsnEnv  string
	}{
		{sqlstore.DialectPostgres, "KCV_TEST_POSTGRES_DSN"},
		{sqlstore.DialectMySQL, "KCV_TEST_MYSQL_DSN"},
	} {
		t.Run(string(target.dialect), func(t *testing.T) {
			dsn := os.Getenv(target.dsnEnv)
			if dsn == "" {
				t.Skipf("set %s to a disposable database", target.dsnEnv)
			}
			prefix := fmt.Sprintf("kcvtest_%x_", time.Now().UnixNano())
			st, err := sqlstore.Open(target.dialect, dsn, sqlstore.Options{TablePrefix: prefix})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				defer st.Close()
				for _, table := range []string{"documents", "envelopes", "consents", "dsar_requests", "breaches", "transfers", "retention_policies", "licenses", "audit_log", "outbox"} {
					if _, err := st.DB().Exec("DROP TABLE IF EXISTS " + prefix + table); err != nil {
						t.Errorf("cleaning up %s%s: %v", prefix, table, err)
					}
				}
			})
			if target.dialect == sqlstore.DialectMySQL {
				// Exercise upgrades from the case-insensitive VARCHAR tenant column.
				ddl := "CREATE TABLE " + prefix + "audit_log (id VARCHAR(128) PRIMARY KEY, seq BIGINT NOT NULL, tenant_id VARCHAR(128), payload LONGTEXT NOT NULL, UNIQUE KEY " + prefix + "audit_tenant_seq (tenant_id, seq)) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci"
				if _, err := st.DB().Exec(ddl); err != nil {
					t.Fatal(err)
				}
			}
			runStoreConformance(t, st)
			runOutboxConformance(t, st)
		})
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
	runOutboxConformance(t, dedDB)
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
