// Package memory implements an in-memory BlobStore with optional AES-256-GCM
// encryption at rest and SHA-256 integrity checks.
package memory

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/storage"
)

type blobEntry struct {
	ciphertext []byte
	plainSHA   string
}

// BlobStore is a thread-safe in-memory implementation of storage.BlobStore.
type BlobStore struct {
	mu     sync.RWMutex
	aesKey []byte
	blobs  map[string]blobEntry
}

// NewBlobStore creates an in-memory BlobStore. If aesKey is 32 bytes, blobs are
// encrypted at rest using AES-256-GCM.
func NewBlobStore(aesKey []byte) (*BlobStore, error) {
	if len(aesKey) != 0 {
		normalized, err := crypto.NormalizeAESKey(aesKey)
		if err != nil {
			return nil, err
		}
		aesKey = normalized
	}
	var keyCopy []byte
	if len(aesKey) == 32 {
		keyCopy = append([]byte(nil), aesKey...)
	}
	return &BlobStore{
		aesKey: keyCopy,
		blobs:  make(map[string]blobEntry),
	}, nil
}

// Put stores data (encrypting if configured) and returns its plaintext SHA-256 and size.
func (s *BlobStore) Put(_ context.Context, key string, data []byte) (string, int64, error) {
	if s == nil {
		return "", 0, fmt.Errorf("blob store is not configured")
	}
	if strings.TrimSpace(key) == "" {
		return "", 0, fmt.Errorf("invalid empty blob key")
	}
	if int64(len(data)) > storage.MaxBlobBytes {
		return "", 0, fmt.Errorf("%w: %d bytes (maximum %d)", storage.ErrBlobTooLarge, len(data), storage.MaxBlobBytes)
	}
	plainSHA := crypto.SHA256Hex(data)
	var stored []byte
	if len(s.aesKey) == 32 {
		enc, err := crypto.EncryptAESGCM(s.aesKey, data)
		if err != nil {
			return "", 0, err
		}
		stored = enc
	} else {
		stored = append([]byte(nil), data...)
	}
	s.mu.Lock()
	if s.blobs == nil {
		s.blobs = make(map[string]blobEntry)
	}
	s.blobs[key] = blobEntry{ciphertext: stored, plainSHA: plainSHA}
	s.mu.Unlock()
	return plainSHA, int64(len(data)), nil
}

// Get retrieves, decrypts (if encrypted), and SHA-256 verifies the blob for key.
func (s *BlobStore) Get(_ context.Context, key string) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("blob store is not configured")
	}
	s.mu.RLock()
	entry, ok := s.blobs[key]
	s.mu.RUnlock()
	if !ok {
		return nil, storage.ErrBlobNotFound
	}
	plain := entry.ciphertext
	if len(s.aesKey) == 32 {
		dec, err := crypto.DecryptAESGCM(s.aesKey, entry.ciphertext)
		if err != nil {
			return nil, storage.ErrBlobTampered
		}
		plain = dec
	}
	if crypto.SHA256Hex(plain) != entry.plainSHA {
		return nil, storage.ErrBlobTampered
	}
	if len(s.aesKey) == 32 {
		return plain, nil // GCM already allocated a buffer owned by this caller.
	}
	return append([]byte(nil), plain...), nil
}

// Delete removes the blob for key.
func (s *BlobStore) Delete(_ context.Context, key string) error {
	if s == nil {
		return fmt.Errorf("blob store is not configured")
	}
	s.mu.Lock()
	delete(s.blobs, key)
	s.mu.Unlock()
	return nil
}

// Exists reports whether key is stored.
func (s *BlobStore) Exists(_ context.Context, key string) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("blob store is not configured")
	}
	s.mu.RLock()
	_, ok := s.blobs[key]
	s.mu.RUnlock()
	return ok, nil
}
