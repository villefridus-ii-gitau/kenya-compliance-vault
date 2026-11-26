// Package local implements a filesystem BlobStore with path-traversal and
// symlink-escape protection (via os.Root), optional AES-256-GCM encryption at
// rest, and mandatory SHA-256 sidecar integrity verification.
package local

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage"
)

// BlobStore persists encrypted or plaintext blobs under RootDir on local disk.
// All filesystem access is confined to RootDir, including symlink targets.
type BlobStore struct {
	RootDir string
	root    *os.Root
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
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("opening blob root %q: %w", abs, err)
	}
	var keyCopy []byte
	if len(aesKey) == 32 {
		keyCopy = append([]byte(nil), aesKey...)
	}
	return &BlobStore{RootDir: abs, root: root, aesKey: keyCopy}, nil
}

// Close releases the directory handle held by the store. It is safe to call
// more than once and is a no-op for stores that were never opened.
func (s *BlobStore) Close() error {
	if s.root == nil {
		return nil
	}
	err := s.root.Close()
	s.root = nil
	return err
}

// resolveKey validates a caller-supplied key and returns a native path relative
// to the store root. os.Root provides the actual confinement (including
// symlinks); this validation rejects traversal up front for portability across
// platforms whose path separators and reserved names differ.
func resolveKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return "", fmt.Errorf("invalid empty blob key")
	}
	// Reject traversal components in the raw key (before Clean normalizes them).
	for _, part := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return "", fmt.Errorf("invalid blob key %q", key)
		}
	}
	clean := filepath.Clean(filepath.FromSlash(trimmed))
	if clean == "." || clean == ".." || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" {
		return "", fmt.Errorf("invalid blob key %q", key)
	}
	return clean, nil
}

func (s *BlobStore) rootPath(key string) (string, error) {
	if s.root == nil {
		return "", fmt.Errorf("blob store is closed")
	}
	return resolveKey(key)
}

// Put writes data (encrypted if aesKey is set) and a .sha256 sidecar file.
func (s *BlobStore) Put(_ context.Context, key string, data []byte) (string, int64, error) {
	rel, err := s.rootPath(key)
	if err != nil {
		return "", 0, err
	}
	if int64(len(data)) > storage.MaxBlobBytes {
		return "", 0, fmt.Errorf("%w: %d bytes (maximum %d)", storage.ErrBlobTooLarge, len(data), storage.MaxBlobBytes)
	}
	if err := s.root.MkdirAll(filepath.Dir(rel), 0o700); err != nil {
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
	if err := s.root.WriteFile(rel, toWrite, 0o600); err != nil {
		return "", 0, err
	}
	if err := s.root.WriteFile(rel+".sha256", []byte(plainSHA), 0o600); err != nil {
		return "", 0, err
	}
	return plainSHA, int64(len(data)), nil
}

// Get reads, decrypts (if encrypted), and verifies the SHA-256 sidecar of the blob.
// A missing or altered sidecar fails closed with ErrBlobTampered.
func (s *BlobStore) Get(_ context.Context, key string) ([]byte, error) {
	rel, err := s.rootPath(key)
	if err != nil {
		return nil, err
	}
	raw, err := s.root.ReadFile(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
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
	expectedSHA, err := s.root.ReadFile(rel + ".sha256")
	if err != nil {
		return nil, storage.ErrBlobTampered
	}
	if !crypto.HashEqual(strings.TrimSpace(string(expectedSHA)), crypto.SHA256Hex(plain)) {
		return nil, storage.ErrBlobTampered
	}
	return plain, nil
}

// Delete removes the blob and its .sha256 sidecar from disk.
func (s *BlobStore) Delete(_ context.Context, key string) error {
	rel, err := s.rootPath(key)
	if err != nil {
		return err
	}
	_ = s.root.Remove(rel + ".sha256")
	if err := s.root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Exists checks whether the blob file is present on disk.
func (s *BlobStore) Exists(_ context.Context, key string) (bool, error) {
	rel, err := s.rootPath(key)
	if err != nil {
		return false, err
	}
	_, err = s.root.Stat(rel)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}
