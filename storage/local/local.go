// Package local implements a filesystem BlobStore with path-traversal protection,
// optional AES-256-GCM encryption at rest, and SHA-256 sidecar integrity verification.
package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage"
)

// BlobStore persists encrypted or plaintext blobs under RootDir on local disk.
type BlobStore struct {
	RootDir string
	aesKey  []byte
}

// NewBlobStore initializes a local filesystem BlobStore rooted at rootDir.
// If aesKey is 32 bytes, all blobs are encrypted with AES-256-GCM before writing to disk.
func NewBlobStore(rootDir string, aesKey []byte) (*BlobStore, error) {
	if len(aesKey) != 0 && len(aesKey) != 32 {
		return nil, crypto.ErrInvalidKeySize
	}
	abs, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("creating blob directory %q: %w", abs, err)
	}
	var keyCopy []byte
	if len(aesKey) == 32 {
		keyCopy = append([]byte(nil), aesKey...)
	}
	return &BlobStore{RootDir: abs, aesKey: keyCopy}, nil
}

func (s *BlobStore) resolvePath(key string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(key))
	if clean == "" || clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) || strings.Contains(clean, string(filepath.Separator)+"..") {
		return "", fmt.Errorf("invalid blob key %q", key)
	}
	target := filepath.Join(s.RootDir, clean)
	rel, err := filepath.Rel(s.RootDir, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("blob key %q escapes root directory", key)
	}
	return target, nil
}

// Put writes data (encrypted if aesKey is set) and a .sha256 sidecar file.
func (s *BlobStore) Put(_ context.Context, key string, data []byte) (string, int64, error) {
	target, err := s.resolvePath(key)
	if err != nil {
		return "", 0, err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return "", 0, err
	}
	plainSHA := crypto.SHA256Hex(data)
	toWrite := data
	if len(s.aesKey) == 32 {
		enc, err := crypto.EncryptAESGCM(s.aesKey, data)
		if err != nil {
			return "", 0, err
		}
		toWrite = enc
	}
	if err := os.WriteFile(target, toWrite, 0o600); err != nil {
		return "", 0, err
	}
	if err := os.WriteFile(target+".sha256", []byte(plainSHA), 0o600); err != nil {
		return "", 0, err
	}
	return plainSHA, int64(len(data)), nil
}

// Get reads, decrypts (if encrypted), and verifies the SHA-256 sidecar of the blob.
func (s *BlobStore) Get(_ context.Context, key string) ([]byte, error) {
	target, err := s.resolvePath(key)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, storage.ErrBlobNotFound
		}
		return nil, err
	}
	plain := raw
	if len(s.aesKey) == 32 {
		dec, err := crypto.DecryptAESGCM(s.aesKey, raw)
		if err != nil {
			return nil, storage.ErrBlobTampered
		}
		plain = dec
	}
	expectedSHA, err := os.ReadFile(target + ".sha256")
	if err == nil && strings.TrimSpace(string(expectedSHA)) != crypto.SHA256Hex(plain) {
		return nil, storage.ErrBlobTampered
	}
	return plain, nil
}

// Delete removes the blob and its .sha256 sidecar from disk.
func (s *BlobStore) Delete(_ context.Context, key string) error {
	target, err := s.resolvePath(key)
	if err != nil {
		return err
	}
	_ = os.Remove(target + ".sha256")
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Exists checks whether the blob file is present on disk.
func (s *BlobStore) Exists(_ context.Context, key string) (bool, error) {
	target, err := s.resolvePath(key)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(target)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}
