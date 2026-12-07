// Package local implements a filesystem BlobStore with path-traversal and
// symlink-escape protection (via os.Root), optional AES-256-GCM encryption at
// rest, and SHA-256 integrity verification.
package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
)

// BlobStore persists encrypted or plaintext blobs under RootDir on local disk.
// All filesystem access is confined to RootDir, including symlink targets.
type BlobStore struct {
	RootDir  string
	root     *os.Root
	aesKey   []byte
	close    sync.Once
	closeErr error
}

const blobMagic = "KCVB\x00\x01"
const digestSize = 64              // lowercase hex SHA-256
const encryptionOverhead = 12 + 16 // AES-GCM nonce and authentication tag
const headerSize = len(blobMagic) + digestSize

// NewBlobStore initializes a local filesystem BlobStore rooted at rootDir.
// If aesKey is 32 bytes, all blobs are encrypted with AES-256-GCM before writing to disk.
func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func NewBlobStore(rootDir string, aesKey []byte) (*BlobStore, error) {
	rootDir = strings.TrimSpace(rootDir)
	if rootDir == "" {
		return nil, fmt.Errorf("blob directory is required")
	}
	if len(aesKey) != 0 {
		normalized, err := crypto.NormalizeAESKey(aesKey)
		if err != nil {
			return nil, err
		}
		aesKey = normalized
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
	if s == nil {
		return nil
	}
	s.close.Do(func() {
		if s.root != nil {
			s.closeErr = s.root.Close()
		}
	})
	return s.closeErr
}

// resolveKey validates a caller-supplied key and returns a native path relative
// to the store root. os.Root provides the actual confinement (including
// symlinks); this validation rejects traversal up front for portability across
// platforms whose path separators and reserved names differ.
func resolveKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "." || strings.ContainsAny(trimmed, "\\:\x00") {
		return "", fmt.Errorf("invalid blob key %q", key)
	}
	rel, err := filepath.Localize(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid blob key %q: %w", key, err)
	}
	return rel, nil
}

func (s *BlobStore) rootPath(key string) (string, error) {
	if s == nil {
		return "", fmt.Errorf("blob store is not configured")
	}
	if s.root == nil {
		return "", fmt.Errorf("blob store is closed")
	}
	return resolveKey(key)
}

// Put writes the data and its digest together using a temporary file and rename.
func (s *BlobStore) Put(ctx context.Context, key string, data []byte) (string, int64, error) {
	ctx = safeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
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
	if err := s.writeBlob(ctx, rel, blobMagic+plainSHA, toWrite); err != nil {
		return "", 0, err
	}
	return plainSHA, int64(len(data)), nil
}

func (s *BlobStore) writeBlob(ctx context.Context, rel, header string, data []byte) error {
	token, err := crypto.RandomToken(12)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(rel), ".kcv-"+token)
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer s.root.Remove(tmp)
	_, err = f.WriteString(header)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.root.Rename(tmp, rel)
}

// Get reads, decrypts, and verifies a blob. Older blobs use a .sha256 sidecar.
func (s *BlobStore) Get(ctx context.Context, key string) ([]byte, error) {
	ctx = safeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rel, err := s.rootPath(key)
	if err != nil {
		return nil, err
	}
	raw, err := s.readBounded(rel, storage.MaxBlobBytes+int64(encryptionOverhead+headerSize))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, storage.ErrBlobNotFound
		}
		return nil, err
	}
	if len(raw) >= headerSize && string(raw[:len(blobMagic)]) == blobMagic {
		if plain, ok := s.verifyBlob(raw[headerSize:], string(raw[len(blobMagic):headerSize])); ok {
			return plain, nil
		}
	}
	// Fall back to the previous format, including when a legacy file's
	// first bytes happen to match the new header.
	expected, err := s.readBounded(rel+".sha256", digestSize+16)
	if err != nil {
		return nil, storage.ErrBlobTampered
	}
	if plain, ok := s.verifyBlob(raw, strings.TrimSpace(string(expected))); ok {
		return plain, nil
	}
	return nil, storage.ErrBlobTampered
}

func (s *BlobStore) readBounded(rel string, maxBytes int64) ([]byte, error) {
	info, err := s.root.Stat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, storage.ErrBlobTampered
	}
	f, err := s.root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var data bytes.Buffer
	data.Grow(int(info.Size()) + bytes.MinRead)
	if _, err := data.ReadFrom(io.LimitReader(f, maxBytes+1)); err != nil {
		return nil, err
	}
	if int64(data.Len()) > maxBytes {
		return nil, storage.ErrBlobTampered
	}
	return data.Bytes(), nil
}

func (s *BlobStore) verifyBlob(raw []byte, expectedSHA string) ([]byte, bool) {
	plain := raw
	if len(s.aesKey) == 32 {
		dec, err := crypto.DecryptAESGCM(s.aesKey, raw)
		if err != nil {
			return nil, false
		}
		plain = dec
	}
	return plain, int64(len(plain)) <= storage.MaxBlobBytes && crypto.HashEqual(expectedSHA, crypto.SHA256Hex(plain))
}

// Delete removes the blob and its .sha256 sidecar from disk.
func (s *BlobStore) Delete(ctx context.Context, key string) error {
	ctx = safeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	rel, err := s.rootPath(key)
	if err != nil {
		return err
	}
	if err := s.root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := s.root.Remove(rel + ".sha256"); err != nil && !errors.Is(err, os.ErrNotExist) {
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
