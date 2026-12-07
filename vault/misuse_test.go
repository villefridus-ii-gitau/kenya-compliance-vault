package vault

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers"
)

func TestNewRejectsMisspelledDatabaseProvider(t *testing.T) {
	if _, err := New(Config{Dialect: "postgress", DSN: "vault.db"}); err == nil {
		t.Fatal("expected misspelled dialect to be rejected")
	} else if !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("error should list supported providers: %v", err)
	}
	if _, err := New(Config{AuditDBDialect: "sqlllite", AuditDBDSN: "audit.db"}); err == nil {
		t.Fatal("expected misspelled audit dialect to be rejected")
	}
	// A canonical alias must be accepted (sqlite in-memory).
	v, err := New(Config{Dialect: "SQLite3", DSN: ":memory:", AutoMigrate: true})
	if err != nil {
		t.Fatalf("alias dialect rejected: %v", err)
	}
	_ = v.Close()
}

func TestNewRejectsBadKeysAndDerivesMissingPublicKey(t *testing.T) {
	if _, err := New(Config{EncryptionKey: []byte("short")}); !errors.Is(err, crypto.ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
	pub, priv, err := crypto.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{SigningPrivKey: []byte("bad")}); !errors.Is(err, crypto.ErrInvalidSigningKey) {
		t.Fatalf("expected invalid private key error, got %v", err)
	}
	otherPub, _, _ := crypto.GenerateSigningKeyPair()
	if _, err := New(Config{SigningPubKey: otherPub, SigningPrivKey: priv}); !errors.Is(err, crypto.ErrInvalidSigningKey) {
		t.Fatalf("expected mismatched key error, got %v", err)
	}
	v, err := New(Config{SigningPrivKey: priv, AutoMigrate: true})
	if err != nil {
		t.Fatalf("private key alone should be enough: %v", err)
	}
	defer v.Close()
	if got := v.ESign; got == nil {
		t.Fatal("engine missing")
	}
	_ = pub
}

func TestUploadDocumentNormalizesAndValidatesInputs(t *testing.T) {
	ctx := context.Background()
	v, err := New(Config{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	if _, err := v.UploadDocument(ctx, UploadDocumentRequest{TenantID: "gck", FileName: "a.pdf", Data: []byte("x"), Classification: "top_secret"}); !errors.Is(err, ErrInvalidClassification) {
		t.Fatalf("expected ErrInvalidClassification, got %v", err)
	}
	if _, err := v.UploadDocument(ctx, UploadDocumentRequest{TenantID: "gck", FileName: "a.pdf", Data: []byte("x"), RetentionDays: -1}); err == nil {
		t.Fatal("expected error for negative retention")
	}

	doc, err := v.UploadDocument(ctx, UploadDocumentRequest{
		TenantID: "../escape", FileName: "a.pdf", Data: []byte("x"), Classification: "PHI",
	})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Classification != store.ClassSensitiveHealth {
		t.Fatalf("PHI alias not normalized: %s", doc.Classification)
	}
	parts := strings.Split(doc.BlobKey, "/")
	if len(parts) < 2 || parts[0] == ".." || parts[0] == "." || parts[0] == "" {
		t.Fatalf("tenant traversal leaked into blob key: %q", doc.BlobKey)
	}
	if _, err := v.Blobs.Get(ctx, doc.BlobKey); err != nil {
		t.Fatalf("sanitized blob key must be readable: %v", err)
	}
}

func TestDirectUploadAndBlobSizeLimits(t *testing.T) {
	ctx := context.Background()
	v, err := New(Config{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	if _, err := v.UploadDocument(ctx, UploadDocumentRequest{
		FileName: "huge.pdf", Data: make([]byte, MaxDocumentBytes+1),
	}); !errors.Is(err, ErrDocumentTooLarge) {
		t.Fatalf("expected ErrDocumentTooLarge, got %v", err)
	}
	if _, _, err := v.Blobs.Put(ctx, "tenant/huge.pdf", make([]byte, MaxDocumentBytes+1)); !errors.Is(err, ErrDocumentTooLarge) {
		t.Fatalf("blob store should reject oversize data: %v", err)
	}
	if _, _, err := v.Blobs.Put(ctx, "  ", []byte("x")); err == nil {
		t.Fatal("empty blob key must be rejected")
	}
	// A document just under the limit must still round-trip.
	doc, err := v.UploadDocument(ctx, UploadDocumentRequest{TenantID: "gck", FileName: "ok.pdf", Data: make([]byte, 1024)})
	if err != nil {
		t.Fatalf("normal upload failed: %v", err)
	}
	if _, data, err := v.DownloadDocument(ctx, "gck", doc.ID, "admin"); err != nil || len(data) != 1024 {
		t.Fatalf("round trip failed: %v len=%d", err, len(data))
	}
}

func TestTypedNilStoresDoNotPanic(t *testing.T) {
	v, err := New(Config{Store: (*nosqlStore)(nil)})
	if err != nil {
		t.Fatal(err)
	}
	_ = v.Close()
	// A typed nil BlobStore is replaced with a working in-memory store.
	v2, err := New(Config{BlobStore: (*memoryBlobStore)(nil), AutoMigrate: true})
	if err != nil {
		t.Fatalf("typed nil blob store caused an error: %v", err)
	}
	_ = v2.Close()
}

// Minimal named pointer types let the test express typed-nil interfaces without
// importing concrete store implementations into this package's public API.
type nosqlStore struct{ store.Store }
type memoryBlobStore struct{}

func (*memoryBlobStore) Put(context.Context, string, []byte) (string, int64, error) {
	return "", 0, nil
}
func (*memoryBlobStore) Get(context.Context, string) ([]byte, error) { return nil, nil }
func (*memoryBlobStore) Delete(context.Context, string) error        { return nil }
func (*memoryBlobStore) Exists(context.Context, string) (bool, error) {
	return false, nil
}
