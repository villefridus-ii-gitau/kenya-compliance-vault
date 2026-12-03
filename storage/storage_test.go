package storage_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/local"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/memory"
)

func TestMemoryAndLocalEncryptedBlobStores(t *testing.T) {
	ctx := context.Background()
	key, err := crypto.GenerateAESKey()
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("%PDF-1.4\nKenya Compliance Vault Agreement\n%%EOF")

	mem, err := memory.NewBlobStore(key)
	if err != nil {
		t.Fatal(err)
	}
	locDir := t.TempDir()
	loc, err := local.NewBlobStore(locDir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer loc.Close()

	for name, bs := range map[string]storage.BlobStore{"memory": mem, "local": loc} {
		sha, size, err := bs.Put(ctx, "tenant1/doc_1.pdf", payload)
		if err != nil || size != int64(len(payload)) || sha == "" {
			t.Fatalf("%s Put failed: sha=%s size=%d err=%v", name, sha, size, err)
		}
		ok, err := bs.Exists(ctx, "tenant1/doc_1.pdf")
		if err != nil || !ok {
			t.Fatalf("%s Exists failed: ok=%v err=%v", name, ok, err)
		}
		got, err := bs.Get(ctx, "tenant1/doc_1.pdf")
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("%s Get mismatch: err=%v", name, err)
		}
	}

	// Verify disk file is actually encrypted and tampering triggers ErrBlobTampered
	diskPath := filepath.Join(locDir, "tenant1", "doc_1.pdf")
	diskBytes, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(diskBytes, []byte("Kenya Compliance Vault")) {
		t.Fatalf("local blob on disk must be AES-256-GCM encrypted, found plaintext")
	}
	diskBytes[len(diskBytes)-1] ^= 0xAA
	_ = os.WriteFile(diskPath, diskBytes, 0o600)
	if _, err := loc.Get(ctx, "tenant1/doc_1.pdf"); !errors.Is(err, storage.ErrBlobTampered) {
		t.Fatalf("expected ErrBlobTampered after disk modification, got %v", err)
	}

	// Path traversal must be rejected
	if _, _, err := loc.Put(ctx, "../../etc/passwd", payload); err == nil {
		t.Fatalf("expected path traversal rejection")
	}

	// Delete removes blob
	if err := mem.Delete(ctx, "tenant1/doc_1.pdf"); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.Get(ctx, "tenant1/doc_1.pdf"); !errors.Is(err, storage.ErrBlobNotFound) {
		t.Fatalf("expected ErrBlobNotFound after delete, got %v", err)
	}
}
