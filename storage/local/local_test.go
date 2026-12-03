package local_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage/local"
)

func TestCorruptDigestFailsClosed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	bs, err := local.NewBlobStore(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bs.Close()
	if _, _, err := bs.Put(ctx, "tenant/doc.pdf", []byte("sensitive")); err != nil {
		t.Fatal(err)
	}
	// The digest is embedded in the blob header. Corrupt one digest character
	// and the read must fail closed.
	path := filepath.Join(dir, "tenant", "doc.pdf")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len("KCVB\x00\x01")+5] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := bs.Get(ctx, "tenant/doc.pdf"); !errors.Is(err, storage.ErrBlobTampered) {
		t.Fatalf("missing sidecar must fail closed with ErrBlobTampered, got %v", err)
	}
}

func TestSymlinkEscapeRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on Windows")
	}
	ctx := context.Background()
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	bs, err := local.NewBlobStore(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bs.Close()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := bs.Get(ctx, "escape/secret.txt"); err == nil {
		t.Fatal("symlink escape outside root must be rejected")
	}
	if _, _, err := bs.Put(ctx, "escape/written.txt", []byte("bad")); err == nil {
		t.Fatal("write through escaping symlink must be rejected")
	}
}

func TestTraversalAndClosedStore(t *testing.T) {
	ctx := context.Background()
	bs, err := local.NewBlobStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"../secret", "a/../secret", "/etc/passwd", "..\\secret", "a\\..\\secret", ""} {
		if _, _, err := bs.Put(ctx, key, []byte("x")); err == nil {
			t.Fatalf("expected traversal/empty key %q to be rejected", key)
		}
	}
	if err := bs.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bs.Put(ctx, "ok.pdf", []byte("x")); err == nil {
		t.Fatal("write after Close must fail")
	}
	if err := bs.Close(); err != nil {
		t.Fatalf("Close must be idempotent: %v", err)
	}
}
