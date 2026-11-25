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
