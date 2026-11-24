package sdk_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	sdk "github.com/kenya-compliance-vault/kenya-compliance-vault/sdk/go"
)

func TestSDKFacadeAndMount(t *testing.T) {
	ctx := context.Background()
	v, err := sdk.NewVault(sdk.Config{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	mux := http.NewServeMux()
	if _, err := sdk.Mount(mux, v, sdk.MountOptions{Prefix: "/api/compliance"}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/compliance/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on mounted /health, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Verify sentinel error re-exports
	_, err = v.UploadDocument(ctx, sdk.UploadDocumentRequest{
		TenantID: "t1", OwnerID: "u1", FileName: "test.pdf", Data: []byte("hello"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.DownloadDocument(ctx, "t1", "nonexistent", "u1"); !errors.Is(err, sdk.ErrNotFound) {
		t.Fatalf("expected sdk.ErrNotFound, got %v", err)
	}

	srv := httptest.NewServer(mux)
	defer srv.Close()

	runner := sdk.NewVerifier(NewVerifierOptionsForTest(srv.URL+"/api/compliance", v))
	rep, err := runner.RunAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Passed {
		t.Fatalf("expected mounted SDK verifier to pass:\n%s", rep.FormatText())
	}
}
