// Command import_package demonstrates using Kenya Compliance Vault as a plain
// Go package: import the module root and call its functions directly.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	cv "github.com/kenya-compliance-vault/kenya-compliance-vault"
)

func main() {
	ctx := context.Background()

	// Zero-setup vault (swap for cv.OpenVault / cv.OpenSharedVault in production).
	v, err := cv.NewMemoryVault()
	if err != nil {
		log.Fatal(err)
	}
	defer v.Close()

	doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
		TenantID: "gck", FileName: "care-agreement.pdf", Data: []byte("%PDF-1.4 agreement"),
	})
	if err != nil {
		log.Fatal(err)
	}
	_, data, err := v.DownloadDocument(ctx, "gck", doc.ID, "admin")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("document %s round-tripped: %s\n", doc.ID, data)

	// Standalone helpers need no vault at all.
	fmt.Println(cv.RedactString("Jane Wanjiku, phone 0712345678, email jane@example.co.ke"))
	fmt.Printf("audit chain valid: %v\n", mustChain(ctx, v))

	// Mount the API onto any host mux.
	mux := http.NewServeMux()
	if _, err := cv.Mount(mux, v, cv.MountOptions{Prefix: "/api/compliance"}); err != nil {
		log.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/compliance/health", nil))
	fmt.Printf("health endpoint: %d\n", rec.Code)
}

func mustChain(ctx context.Context, v *cv.Vault) bool {
	ver, err := cv.VerifyAuditChain(ctx, v, "gck")
	return err == nil && ver.Valid
}
