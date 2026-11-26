package nosql

import (
	"context"
	"errors"
	"testing"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
)

func TestNilCollectionStoreFailsSafely(t *testing.T) {
	s := NewStore("", nil)
	ctx := context.Background()
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("Migrate should be a no-op: %v", err)
	}
	if err := s.SaveDocument(ctx, &store.Document{ID: "d"}); !errors.Is(err, store.ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}
	if _, err := s.GetDocument(ctx, "", "d"); !errors.Is(err, store.ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}
	if _, err := s.ListDocuments(ctx, store.Filter{}); !errors.Is(err, store.ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
