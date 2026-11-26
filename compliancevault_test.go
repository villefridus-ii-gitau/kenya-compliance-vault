package compliancevault_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cv "github.com/kenya-compliance-vault/kenya-compliance-vault"
)

// This test imports the module root exactly as an application would: no
// sub-package paths are needed to create a vault, store a document, redact PII
// or mount the HTTP API.
func TestImportableFacade(t *testing.T) {
	ctx := context.Background()
	v, err := cv.NewMemoryVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	key, err := cv.GenerateAESKey()
	if err != nil {
		t.Fatal(err)
	}

	doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
		TenantID: "gck", FileName: "care agreement.pdf", Data: []byte("%PDF-1.4 agreement"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := v.DownloadDocument(ctx, "gck", doc.ID, "admin")
	if err != nil || !bytes.Equal(data, []byte("%PDF-1.4 agreement")) {
		t.Fatalf("round trip failed: err=%v data=%q", err, data)
	}

	chain, err := cv.VerifyAuditChain(ctx, v, "gck")
	if err != nil || !chain.Valid || chain.EntryCount < 2 {
		t.Fatalf("audit chain: %+v err=%v", chain, err)
	}

	ct, err := cv.Encrypt(key, []byte("secret patient record"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := cv.Decrypt(key, ct)
	if err != nil || string(pt) != "secret patient record" {
		t.Fatalf("encrypt/decrypt facade: %q %v", pt, err)
	}
	if got := cv.RedactString("Call 0712345678 or jane@example.co.ke"); strings.Contains(got, "0712345678") || strings.Contains(got, "jane@") {
		t.Fatalf("redaction facade failed: %q", got)
	}
	if !cv.VerifyWebhook("s3cret", []byte(`{}`), "sha256="+cv.SignWebhook("s3cret", []byte(`{}`))) {
		t.Fatal("HMAC facade failed")
	}

	mux := http.NewServeMux()
	if _, err := cv.Mount(mux, v, cv.MountOptions{Prefix: "/api/compliance"}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/compliance/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("mounted health endpoint: %d %s", rec.Code, rec.Body.String())
	}
}

func TestFacadeRejectsMisspelledProvidersAndBadKeys(t *testing.T) {
	if got, err := cv.NormalizeDialect("PostgreSQL"); err != nil || got != cv.DialectPostgres {
		t.Fatalf("NormalizeDialect alias failed: %s %v", got, err)
	}
	if got, err := cv.NormalizeDialect("postgress"); err != nil || got != cv.DialectPostgres {
		t.Fatalf("common misspelling should resolve to postgres: %s %v", got, err)
	}
	if _, err := cv.NormalizeDialect("mongo_db"); err == nil {
		t.Fatal("unsupported dialect must be rejected")
	}
	if len(cv.SupportedDialects()) < 5 {
		t.Fatal("expected all supported dialects to be exported")
	}
	if _, err := cv.SignChecked(nil, []byte("x")); err == nil {
		t.Fatal("invalid signing key must return an error via the facade")
	}
	v, err := cv.New(cv.Config{Dialect: "sqllite", DSN: ":memory:", AutoMigrate: true})
	if err != nil {
		t.Fatalf("alias dialect rejected by facade: %v", err)
	}
	_ = v.Close()
}

func ExampleNewMemoryVault() {
	v, err := cv.NewMemoryVault()
	if err != nil {
		panic(err)
	}
	defer v.Close()
	fmt.Println("vault ready:", v.Store != nil)
	// Output:
	// vault ready: true
}

func ExampleNormalizeDialect() {
	d, err := cv.NormalizeDialect("PostgreSQL")
	if err != nil {
		panic(err)
	}
	fmt.Println(d)
	// Output:
	// postgres
}

func ExampleRedactString() {
	fmt.Println(cv.RedactString("Patient phone: 0712345678"))
	// Output:
	// Patient phone: [REDACTED_PHONE]
}

func ExampleEncrypt() {
	key, _ := cv.GenerateAESKey()
	ct, _ := cv.Encrypt(key, []byte("Kenya DPA 2019"))
	pt, _ := cv.Decrypt(key, ct)
	fmt.Println(string(pt))
	// Output:
	// Kenya DPA 2019
}
