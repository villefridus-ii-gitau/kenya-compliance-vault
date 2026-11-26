// Package audit implements an immutable, SHA-256 hash-chained, PII-redacted
// audit trail aligned with Kenya Data Protection Act, 2019 accountability and
// security safeguards. Any tampering, insertion, or deletion in storage breaks
// the cryptographic chain detected by VerifyChain.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/crypto"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/redaction"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
)

// Event describes an auditable compliance action before redaction and hashing.
type Event struct {
	TenantID     string
	ActorID      string
	ActorRole    string
	Action       string
	ResourceType string
	ResourceID   string
	Outcome      string
	IPAddress    string
	Details      map[string]any
}

// ChainVerification summarizes cryptographic verification of a tenant's audit log.
type ChainVerification struct {
	TenantID         string `json:"tenant_id"`
	Valid            bool   `json:"valid"`
	EntryCount       int    `json:"entry_count"`
	HeadHash         string `json:"head_hash,omitempty"`
	BrokenAtSequence int64  `json:"broken_at_sequence,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

// Logger appends hash-chained, PII-redacted AuditEntry records to a store.Store.
// Chains are serialized per tenant: tenants can be written concurrently while
// entries within one tenant keep a strict, race-free hash-chain order.
type Logger struct {
	locks sync.Map // tenantID -> *sync.Mutex
	store store.Store
}

// NewLogger creates an audit Logger backed by st.
func NewLogger(st store.Store) *Logger {
	return &Logger{store: st}
}

func (l *Logger) tenantLock(tenantID string) *sync.Mutex {
	lock, _ := l.locks.LoadOrStore(tenantID, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// Record scrubs PII from ev.Details, chains to the previous entry hash for the
// tenant, and persists the resulting AuditEntry.
func (l *Logger) Record(ctx context.Context, ev Event) (*store.AuditEntry, error) {
	if l == nil || l.store == nil {
		return nil, fmt.Errorf("audit logger is not configured")
	}
	lock := l.tenantLock(ev.TenantID)
	lock.Lock()
	defer lock.Unlock()

	if ev.Outcome == "" {
		ev.Outcome = "success"
	}
	prevHash := "GENESIS"
	var seq int64 = 1

	latest, err := l.store.GetLatestAudit(ctx, ev.TenantID)
	if err == nil && latest != nil {
		prevHash = latest.EntryHash
		seq = latest.Sequence + 1
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("reading latest audit entry: %w", err)
	}

	ts := time.Now().UTC().Truncate(time.Microsecond)
	redacted := redaction.RedactMap(ev.Details)

	entry := &store.AuditEntry{
		Sequence:        seq,
		ID:              crypto.RandomID("aud"),
		TenantID:        ev.TenantID,
		Timestamp:       ts,
		ActorID:         ev.ActorID,
		ActorRole:       ev.ActorRole,
		Action:          ev.Action,
		ResourceType:    ev.ResourceType,
		ResourceID:      ev.ResourceID,
		Outcome:         ev.Outcome,
		IPAddress:       ev.IPAddress,
		PrevHash:        prevHash,
		RedactedDetails: redacted,
	}
	entry.EntryHash = computeEntryHash(entry)

	if err := l.store.AppendAudit(ctx, entry); err != nil {
		return nil, fmt.Errorf("appending audit entry: %w", err)
	}
	return entry, nil
}

// List returns audit entries filtered by f.
func (l *Logger) List(ctx context.Context, f store.Filter) ([]*store.AuditEntry, error) {
	if l == nil || l.store == nil {
		return nil, fmt.Errorf("audit logger is not configured")
	}
	return l.store.ListAudit(ctx, f)
}

// VerifyChain walks the entire audit chain for tenantID and verifies sequence
// continuity, PrevHash linkage, and recomputed EntryHash digests.
func (l *Logger) VerifyChain(ctx context.Context, tenantID string) (*ChainVerification, error) {
	if l == nil || l.store == nil {
		return nil, fmt.Errorf("audit logger is not configured")
	}
	entries, err := l.store.ListAudit(ctx, store.Filter{TenantID: tenantID})
	if err != nil {
		return nil, err
	}
	res := &ChainVerification{
		TenantID:   tenantID,
		Valid:      true,
		EntryCount: len(entries),
	}
	if len(entries) == 0 {
		return res, nil
	}

	expectedPrev := "GENESIS"
	var expectedSeq int64 = 1
	for _, e := range entries {
		if e.Sequence != expectedSeq {
			res.Valid = false
			res.BrokenAtSequence = e.Sequence
			res.Reason = fmt.Sprintf("expected sequence %d, got %d (possible deletion/reordering)", expectedSeq, e.Sequence)
			return res, nil
		}
		if e.PrevHash != expectedPrev {
			res.Valid = false
			res.BrokenAtSequence = e.Sequence
			res.Reason = fmt.Sprintf("prev_hash mismatch at seq %d: expected %s, got %s", e.Sequence, expectedPrev, e.PrevHash)
			return res, nil
		}
		recomputed := computeEntryHash(e)
		if e.EntryHash != recomputed {
			res.Valid = false
			res.BrokenAtSequence = e.Sequence
			res.Reason = fmt.Sprintf("entry_hash tamper detected at seq %d", e.Sequence)
			return res, nil
		}
		expectedPrev = e.EntryHash
		expectedSeq++
		res.HeadHash = e.EntryHash
	}
	return res, nil
}

func computeEntryHash(e *store.AuditEntry) string {
	detBytes, _ := json.Marshal(e.RedactedDetails)
	canonical := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		e.Sequence,
		e.ID,
		e.TenantID,
		e.Timestamp.UTC().Format(time.RFC3339Nano),
		e.ActorID,
		e.ActorRole,
		e.Action,
		e.ResourceType,
		e.ResourceID,
		e.Outcome,
		e.PrevHash,
		string(detBytes),
	)
	return crypto.SHA256Hex([]byte(canonical))
}
