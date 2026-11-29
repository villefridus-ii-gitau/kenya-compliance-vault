// Package storage defines the encrypted, integrity-verified binary document
// storage contract (BlobStore) used by Kenya Compliance Vault.
package storage

import (
	"context"
	"errors"
)

// MaxBlobBytes bounds the size of a single document blob accepted by the
// bundled BlobStore implementations (matching the HTTP API's request limit).
const MaxBlobBytes int64 = 32 << 20 // 32 MiB

var (
	// ErrBlobNotFound is returned when a requested document blob key does not exist.
	ErrBlobNotFound = errors.New("document blob not found")
	// ErrBlobTampered is returned when stored bytes fail SHA-256 or AES-GCM integrity verification.
	ErrBlobTampered = errors.New("document blob failed integrity verification")
	// ErrBlobTooLarge is returned when a blob exceeds MaxBlobBytes.
	ErrBlobTooLarge = errors.New("document blob exceeds the maximum allowed size")
)

// BlobStore persists and retrieves encrypted document bytes with SHA-256 verification.
type BlobStore interface {
	Put(ctx context.Context, key string, data []byte) (sha256Hex string, sizeBytes int64, err error)
	Get(ctx context.Context, key string) ([]byte, error)
	// Delete is idempotent and succeeds when the key has already been removed.
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
}
