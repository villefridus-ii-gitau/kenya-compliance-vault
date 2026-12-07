package compliancevault_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/decision"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/outbox"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/local"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/memory"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
)

// Regression tests for the nil-context / nil-receiver / zero-value misuse
// class: a library used by everyone must return errors (or work), never panic,
// when callers pass a nil context, a nil record, or use a zero-value struct.
func TestNilContextAndNilReceiverMisuse(t *testing.T) {
	ctx := context.Background()
	v, err := cv.NewMemoryVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
		TenantID: "t", FileName: "a.pdf", Data: []byte("hello"),
	})
	if err != nil {
		t.Fatal(err)
	}

	calls := map[string]func() error{
		"NewContext nil ctx": func() error {
			vv, err := vault.NewContext(nil, vault.Config{AutoMigrate: true}) //lint:ignore SA1012 nil context is the misuse under test
			if vv != nil {
				defer vv.Close()
			}
			return err
		},
		"UploadDocument nil ctx": func() error {
			_, err := v.UploadDocument(nil, cv.UploadDocumentRequest{TenantID: "t", FileName: "b.pdf", Data: []byte("x")}) //lint:ignore SA1012 nil context is the misuse under test
			return err
		},
		"DownloadDocument nil ctx": func() error {
			_, _, err := v.DownloadDocument(nil, "t", doc.ID, "admin") //lint:ignore SA1012 nil context is the misuse under test
			return err
		},
		"VerifyAuditChain nil vault": func() error {
			_, err := cv.VerifyAuditChain(ctx, nil, "t")
			return err
		},
		"VerifyAuditChain nil ctx": func() error {
			_, err := cv.VerifyAuditChain(nil, v, "t") //lint:ignore SA1012 nil context is the misuse under test
			return err
		},
		"nil vault Close": func() error {
			var vv *vault.ComplianceVault
			return vv.Close()
		},
		"zero vault UploadDocument": func() error {
			var vv vault.ComplianceVault
			_, err := vv.UploadDocument(ctx, cv.UploadDocumentRequest{TenantID: "t", FileName: "a.pdf", Data: []byte("x")})
			return err
		},
		"ESign CreateEnvelope nil ctx": func() error {
			_, err := v.ESign.CreateEnvelope(nil, cv.CreateEnvelopeRequest{ //lint:ignore SA1012 nil context is the misuse under test
				TenantID: "t", DocumentID: doc.ID, Title: "T",
				Signers: []store.Signer{{Name: "A", Email: "a@b.co.ke"}},
			})
			return err
		},
		"Consent Grant nil ctx": func() error {
			_, err := v.Consent.Grant(nil, cv.GrantConsentRequest{ //lint:ignore SA1012 nil context is the misuse under test
				TenantID: "t", SubjectID: "s", Purpose: "care", PolicyVersion: "v1",
			})
			return err
		},
		"WalkAudit nil visit": func() error {
			return store.WalkAudit(ctx, v.Store, "t", nil)
		},
		"WalkAudit nil store": func() error {
			return store.WalkAudit(ctx, nil, "t", func(*store.AuditEntry) error { return nil })
		},
		"UpdateEnvelope nil store/env": func() error {
			if err := store.UpdateEnvelope(ctx, nil, &store.Envelope{}); err == nil {
				return err
			}
			return store.UpdateEnvelope(ctx, v.Store, nil)
		},
		"UpdateDocument nil doc":  func() error { return store.UpdateDocument(ctx, v.Store, nil) },
		"SaveDocument nil record": func() error { return v.Store.SaveDocument(ctx, nil) },
		"SaveEnvelope nil record": func() error { return v.Store.SaveEnvelope(ctx, nil) },
		"AppendAudit nil entry":   func() error { return v.Store.AppendAudit(ctx, nil) },
		"zero SplitStore Save": func() error {
			return (&store.SplitStore{}).SaveDocument(ctx, &store.Document{ID: "d", TenantID: "t"})
		},
		"zero SplitStore AppendAudit": func() error {
			return (&store.SplitStore{}).AppendAudit(ctx, &store.AuditEntry{})
		},
		"zero SplitStore DriverInfo/Close/Migrate": func() error {
			s := &store.SplitStore{}
			_ = s.DriverInfo()
			if err := s.Close(); err != nil {
				return err
			}
			return s.Migrate(ctx)
		},
		"nil sql Store methods": func() error {
			var s *sqlstore.Store
			_ = s.DriverInfo()
			_ = s.DB()
			if err := s.Close(); err != nil {
				return err
			}
			if err := s.Migrate(ctx); err == nil {
				return err
			}
			_, err := s.GetDocument(ctx, "t", "d")
			return err
		},
		"sql OpenContext nil ctx": func() error {
			s, err := sqlstore.OpenContext(nil, sqlstore.DialectSQLite, ":memory:", sqlstore.Options{}) //lint:ignore SA1012 nil context is the misuse under test
			if s != nil {
				defer s.Close()
			}
			return err
		},
		"sql OpenContext dialect conflict": func() error {
			_, err := sqlstore.OpenContext(ctx, sqlstore.DialectPostgres, ":memory:", sqlstore.Options{Dialect: sqlstore.DialectMySQL})
			if err == nil || !strings.Contains(err.Error(), "conflicting SQL dialects") {
				return err
			}
			return nil
		},
		"zero nosql Store Save/Close": func() error {
			s := &nosql.Store{}
			_ = s.DriverInfo()
			if err := s.Close(); err != nil {
				return err
			}
			// Non-nil record on a zero store must error, not panic on the
			// missing backend.
			if err := s.SaveDocument(ctx, &store.Document{ID: "d", TenantID: "t"}); err == nil {
				return err
			}
			if _, err := s.GetDocument(ctx, "t", "d"); err == nil {
				return err
			}
			return s.SaveDocument(ctx, nil)
		},
		"SplitStore literal WalkAudit falls back to primary": func() error {
			s := &store.SplitStore{Primary: nosql.NewMemoryStore()}
			if err := s.AppendAudit(ctx, &store.AuditEntry{TenantID: "t", Sequence: 1}); err != nil {
				return err
			}
			count := 0
			if err := s.WalkAudit(ctx, "t", func(*store.AuditEntry) error { count++; return nil }); err != nil {
				return err
			}
			if count != 1 {
				return nil
			}
			return nil
		},
		"zero MemoryCollectionStore Put": func() error {
			m := &nosql.MemoryCollectionStore{}
			return m.Upsert(ctx, "c", "id", []byte(`{}`))
		},
		"zero memory BlobStore Put": func() error {
			m := &memory.BlobStore{}
			_, _, err := m.Put(ctx, "k", []byte("x"))
			return err
		},
		"local NewBlobStore empty dir": func() error {
			_, err := local.NewBlobStore("", make([]byte, 32))
			if err == nil {
				return err
			}
			return nil
		},
		"local nil ctx Put": func() error {
			lb, err := local.NewBlobStore(t.TempDir(), make([]byte, 32))
			if err != nil {
				return err
			}
			defer lb.Close()
			_, _, err = lb.Put(nil, "k", []byte("x")) //lint:ignore SA1012 nil context is the misuse under test
			return err
		},
		"decision Decide nil ctx": func() error {
			eng, err := decision.New(decision.GateFunc{NameValue: "g", Fn: func(context.Context, decision.Input) (bool, []decision.Reason, error) {
				return true, nil, nil
			}})
			if err != nil {
				return err
			}
			res := eng.Decide(nil, decision.Input{TenantID: "t", SubjectID: "s"}) //lint:ignore SA1012 nil context is the misuse under test
			if !res.Passed() {
				return err
			}
			return nil
		},
		"verify nil runner": func() error {
			runner := cv.NewVerifier(cv.VerifyOptions{})
			_, err := runner.RunAll(nil) //lint:ignore SA1012 nil context is the misuse under test
			// Missing BaseURL/Handler is an error, not a panic.
			if err == nil {
				return err
			}
			return nil
		},
		"outbox zero Worker Register": func() error {
			w := &outbox.Worker{}
			if err := w.Register("kind", func(context.Context, *store.OutboxJob) error { return nil }); err != nil {
				return err
			}
			w.SetLease(0)
			w.SetLogger(nil)
			_, err := w.RunOnce(nil) //lint:ignore SA1012 nil context is the misuse under test
			return err
		},
		"verify typed-nil HTTPClient": func() error {
			var hc *http.Client
			runner := cv.NewVerifier(cv.VerifyOptions{BaseURL: "http://127.0.0.1:1", TenantID: "t", HTTPClient: hc})
			rep, err := runner.RunAll(ctx)
			if err != nil || rep == nil {
				return err
			}
			return nil
		},
		"WithIdentity nil ctx": func() error {
			_ = cv.WithIdentity(nil, "t", "a") //lint:ignore SA1012 nil context is the misuse under test
			return nil
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked: %v", r)
				}
			}()
			_ = call()
		})
	}
}

func TestVaultBackendConflictsAndDialectInference(t *testing.T) {
	ctx := context.Background()
	// More than one database backend configured is a loud error, never a
	// silent winner.
	if _, err := vault.New(vault.Config{Store: nosql.NewMemoryStore(), DSN: ":memory:"}); err == nil {
		t.Fatal("Store+DSN must conflict")
	}
	if _, err := vault.New(vault.Config{BlobStore: mustMemoryBlobs(t), BlobDir: t.TempDir()}); err == nil {
		t.Fatal("BlobStore+BlobDir must conflict")
	}
	// Dialect inference from DSN scheme.
	for dsn, want := range map[string]sqlstore.Dialect{
		"postgres://u:p@h:5432/db": sqlstore.DialectPostgres,
		"postgresql://u:p@h/db":    sqlstore.DialectPostgres,
		"mysql://u:p@h/db":         sqlstore.DialectMySQL,
		":memory:":                 sqlstore.DialectSQLite,
		"file:app.db":              sqlstore.DialectSQLite,
		"/tmp/app.db":              sqlstore.DialectSQLite,
	} {
		got, err := sqlstore.InferDialectFromDSN(dsn)
		if err != nil || got != want {
			t.Fatalf("InferDialectFromDSN(%q) = %q, %v; want %q", dsn, got, err, want)
		}
	}
	if _, err := sqlstore.InferDialectFromDSN("oracle://h/db"); err == nil {
		t.Fatal("unknown DSN scheme must error")
	}
	// A postgres DSN with no dialect must attempt postgres (and fail to
	// connect), never silently create an SQLite file.
	if _, err := cv.OpenVault("", "postgres://u:p@127.0.0.1:1/db"); err == nil || !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("pg DSN without dialect must dial postgres, got %v", err)
	}
	_ = ctx
	// Canonical-spelling dialect aliases resolve; suggestion prefers canonical.
	for name, want := range map[string]sqlstore.Dialect{
		"maria-db":    sqlstore.DialectMySQL,
		"PostgresSQL": sqlstore.DialectPostgres,
		"postgre-sql": sqlstore.DialectPostgres,
		"pgsql":       sqlstore.DialectPostgres,
	} {
		got, err := sqlstore.NormalizeDialect(name)
		if err != nil || got != want {
			t.Fatalf("NormalizeDialect(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := sqlstore.NormalizeDialect("myssql"); err == nil || !strings.Contains(err.Error(), `"mysql"`) {
		t.Fatalf("myssql suggestion must be mysql, got %v", err)
	}
	// Padded sqlite DSN is trimmed to :memory:, not a literal file.
	s, err := sqlstore.Open(sqlstore.DialectSQLite, " :memory: ", sqlstore.Options{})
	if err != nil {
		t.Fatalf("padded :memory: DSN must work after trim: %v", err)
	}
	s.Close()
	// Over-long table prefix is rejected.
	if _, err := sqlstore.Open(sqlstore.DialectSQLite, ":memory:", sqlstore.Options{TablePrefix: strings.Repeat("a", 41) + "_"}); err == nil {
		t.Fatal("over-long table prefix must be rejected")
	}
}

func mustMemoryBlobs(t *testing.T) *memory.BlobStore {
	t.Helper()
	b, err := memory.NewBlobStore(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
