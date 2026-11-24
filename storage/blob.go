// Package storage defines the encrypted, integrity-verified binary document
// storage contract (BlobStore) used by Kenya Compliance Vault.
package storage

import (
	"context"
	"errors"
)

var (
	// ErrBlobNotFound is returned when a requested document blob key does not exist.
	ErrBlobNotFound = errors.New("document blob not found")
	// ErrBlobTampered is returned when stored bytes fail SHA-256 or AES-GCM integrity verification.
	ErrBlobTampered = errors.New("document blob failed integrity verification")
)

// BlobStore persists and retrieves encrypted document bytes with SHA-256 verification.
type BlobStore interface {
	Put(ctx context.Context, key string, data []byte) (sha256Hex string, sizeBytes int64, err error)
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
	Exists(ctx context.Context, key string) (bool, error)
}
