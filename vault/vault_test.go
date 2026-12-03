package vault_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
)

func TestInvalidEncryptionKeyRejected(t *testing.T) {
	if _, err := vault.New(vault.Config{EncryptionKey: []byte("too-short")}); !errors.Is(err, crypto.ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
}

func TestVaultCloseReleasesOwnedBlobStore(t *testing.T) {
	ctx := context.Background()
	v, err := vault.New(vault.Config{
		AutoMigrate:   true,
		BlobDir:       t.TempDir(),
		EncryptionKey: bytes.Repeat([]byte{0x11}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = v.Blobs.Put(ctx, "tenant/a.pdf", []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Blobs.Put(ctx, "tenant/after-close.pdf", []byte("data")); err == nil {
		t.Fatal("owned local blob store must be closed by vault.Close")
	}
}

func TestMemoryVaultDocumentRoundTrip(t *testing.T) {
	ctx := context.Background()
	v, err := vault.New(vault.Config{AutoMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	doc, err := v.UploadDocument(ctx, vault.UploadDocumentRequest{
		TenantID: "gck", FileName: "consent.pdf", Data: []byte("%PDF-1.4 consent"),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := v.DownloadDocument(ctx, "gck", doc.ID, "dpo")
	if err != nil || string(data) != "%PDF-1.4 consent" {
		t.Fatalf("round trip: %q %v", data, err)
	}
	ver, err := v.Audit.VerifyChain(ctx, "gck")
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid: %+v %v", ver, err)
	}
}
