// Package audit implements an append-only, SHA-256 hash-chained, PII-redacted
// audit trail aligned with Kenya Data Protection Act, 2019 accountability and
// security safeguards. A trusted head hash can also detect truncation.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/crypto"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/redaction"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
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
	locks [64]sync.Mutex
	seed  maphash.Seed
	store store.Store
}

// isNilStore detects typed-nil stores, which slip past == nil and panic on
// first use when an ignored constructor error is passed onward.
func isNilStore(st store.Store) bool {
	if st == nil {
		return true
	}
	rv := reflect.ValueOf(st)
	switch rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}

var auditOutcomeAliases = map[string]string{
	"ok": "success", "passed": "success", "error": "failure",
	"failed": "failure", "fail": "failure", "deny": "denied", "block": "blocked",
}

func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// NewLogger creates an audit Logger backed by st.
func NewLogger(st store.Store) *Logger {
	return &Logger{store: st, seed: maphash.MakeSeed()}
}

// Record scrubs PII from ev.Details, chains to the previous entry hash for the
// tenant, and persists the resulting AuditEntry.
func (l *Logger) Record(ctx context.Context, ev Event) (*store.AuditEntry, error) {
	ctx = safeCtx(ctx)
	if l == nil || isNilStore(l.store) {
		return nil, fmt.Errorf("audit logger is not configured")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// An audit event with no tenant or action is almost certainly a caller
	// bug; recording it would pollute the empty-tenant chain and hide it.
	ev.TenantID = strings.TrimSpace(ev.TenantID)
	ev.Action = strings.TrimSpace(ev.Action)
	if ev.TenantID == "" {
		return nil, fmt.Errorf("audit event tenant_id is required")
	}
	if ev.Action == "" {
		return nil, fmt.Errorf("audit event action is required")
	}
	if ev.Outcome == "" {
		ev.Outcome = "success"
	} else {
		resolved, err := values.OneOfAliases("audit outcome", ev.Outcome, auditOutcomeAliases, "success", "failure", "denied", "blocked", "approved")
		if err != nil {
			return nil, err
		}
		ev.Outcome = resolved
	}
	entry := &store.AuditEntry{
		HashVersion:     2,
		ID:              crypto.RandomID("aud"),
		TenantID:        ev.TenantID,
		ActorID:         ev.ActorID,
		ActorRole:       ev.ActorRole,
		Action:          ev.Action,
		ResourceType:    ev.ResourceType,
		ResourceID:      ev.ResourceID,
		Outcome:         ev.Outcome,
		IPAddress:       ev.IPAddress,
		RedactedDetails: redaction.RedactMap(ev.Details),
	}

	lock := &l.locks[maphash.String(l.seed, ev.TenantID)%uint64(len(l.locks))]
	lock.Lock()
	defer lock.Unlock()
	for range 16 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry.Timestamp = time.Now().UTC().Truncate(time.Microsecond)
		entry.Sequence, entry.PrevHash = 1, "GENESIS"
		latest, err := l.store.GetLatestAudit(ctx, ev.TenantID)
		if err == nil && latest != nil {
			entry.Sequence, entry.PrevHash = latest.Sequence+1, latest.EntryHash
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("reading latest audit entry: %w", err)
		}
		entry.EntryHash, err = computeEntryHash(entry)
		if err != nil {
			return nil, fmt.Errorf("encoding audit entry: %w", err)
		}
		err = l.store.AppendAudit(ctx, entry)
		if !errors.Is(err, store.ErrConflict) {
			if err != nil {
				return nil, fmt.Errorf("appending audit entry: %w", err)
			}
			return entry, nil
		}
	}
	return nil, fmt.Errorf("appending audit entry after repeated contention: %w", store.ErrConflict)
}

// RecordBestEffort reports an audit failure for a mutation that has already committed.
func (l *Logger) RecordBestEffort(ctx context.Context, ev Event) {
	ctx = safeCtx(ctx)
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := l.Record(writeCtx, ev); err != nil {
		slog.ErrorContext(writeCtx, "compliance audit write failed", "action", ev.Action)
	}
}

// List returns audit entries filtered by f.
func (l *Logger) List(ctx context.Context, f store.Filter) ([]*store.AuditEntry, error) {
	ctx = safeCtx(ctx)
	if l == nil || isNilStore(l.store) {
		return nil, fmt.Errorf("audit logger is not configured")
	}
	return l.store.ListAudit(ctx, f)
}

// VerifyChain walks the entire audit chain for tenantID and verifies sequence
// continuity, PrevHash linkage, and recomputed EntryHash digests.
func (l *Logger) VerifyChain(ctx context.Context, tenantID string) (*ChainVerification, error) {
	ctx = safeCtx(ctx)
	if l == nil || isNilStore(l.store) {
		return nil, fmt.Errorf("audit logger is not configured")
	}
	res := &ChainVerification{TenantID: tenantID, Valid: true}
	expectedPrev := "GENESIS"
	var expectedSeq int64 = 1
	err := store.WalkAudit(ctx, l.store, tenantID, func(e *store.AuditEntry) error {
		res.EntryCount++
		if !res.Valid {
			return nil
		}
		switch {
		case e.TenantID != tenantID:
			res.Reason = fmt.Sprintf("tenant mismatch at seq %d", e.Sequence)
		case e.Sequence != expectedSeq:
			res.Reason = fmt.Sprintf("expected sequence %d, got %d (possible deletion/reordering)", expectedSeq, e.Sequence)
		case e.PrevHash != expectedPrev:
			res.Reason = fmt.Sprintf("prev_hash mismatch at seq %d", e.Sequence)
		default:
			recomputed, err := computeEntryHash(e)
			if err != nil || e.EntryHash != recomputed {
				res.Reason = fmt.Sprintf("entry_hash tamper detected at seq %d", e.Sequence)
			}
		}
		if res.Reason != "" {
			res.Valid = false
			res.BrokenAtSequence = e.Sequence
			return nil
		}
		expectedPrev = e.EntryHash
		expectedSeq++
		res.HeadHash = e.EntryHash
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func computeEntryHash(e *store.AuditEntry) (string, error) {
	switch e.HashVersion {
	case 2:
		entry := *e
		entry.EntryHash = ""
		entry.Timestamp = entry.Timestamp.UTC()
		canonical, err := json.Marshal(entry)
		if err != nil {
			return "", err
		}
		return crypto.SHA256Hex(canonical), nil
	case 0: // Legacy delimiter-based hash.
	default:
		return "", fmt.Errorf("unsupported audit hash version %d", e.HashVersion)
	}
	detBytes, err := json.Marshal(e.RedactedDetails)
	if err != nil {
		return "", err
	}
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
	return crypto.SHA256Hex([]byte(canonical)), nil
}
