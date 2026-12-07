package sql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers"
)

func newOutboxTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	st, err := NewFromStdDB(db, Options{Dialect: DialectSQLite, TablePrefix: "kcv_"})
	if err != nil {
		t.Fatalf("NewFromStdDB: %v", err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return st
}

func outboxJob(id string) *store.OutboxJob {
	return &store.OutboxJob{
		ID: id, TenantID: "gck", Kind: "audit.append", IdempotencyKey: "idem-" + id,
		Payload: json.RawMessage(`{"entry":"abc"}`), MaxAttempts: 2,
		Status: store.OutboxPending, NextAttemptAt: time.Now().UTC().Add(-time.Second),
		CreatedAt: time.Now().UTC(),
	}
}

func TestOutboxEnqueueClaimComplete(t *testing.T) {
	ctx := context.Background()
	st := newOutboxTestStore(t)
	if err := st.EnqueueOutbox(ctx, outboxJob("job-1")); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}
	claimed, err := st.ClaimOutbox(ctx, "gck", time.Now().UTC(), time.Minute, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claimed=%d err=%v", len(claimed), err)
	}
	if claimed[0].ID != "job-1" || string(claimed[0].Payload) != `{"entry":"abc"}` || claimed[0].Attempts != 1 {
		t.Fatalf("unexpected claimed job: %+v", claimed[0])
	}
	if claimed[0].Status != store.OutboxRunning || claimed[0].LockedUntil.IsZero() {
		t.Fatalf("job was not leased: %+v", claimed[0])
	}
	// Second claim must not return the leased job.
	again, err := st.ClaimOutbox(ctx, "gck", time.Now().UTC(), time.Minute, 10)
	if err != nil || len(again) != 0 {
		t.Fatalf("leased job was claimed twice: %d, err=%v", len(again), err)
	}
	if err := st.CompleteOutboxLease(ctx, "job-1", claimed[0].Attempts, time.Now()); err != nil {
		t.Fatalf("CompleteOutbox: %v", err)
	}
	remaining, err := st.ClaimOutbox(ctx, "gck", time.Now().UTC().Add(time.Hour), time.Minute, 10)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("completed job was reclaimed: %d, err=%v", len(remaining), err)
	}
}

func TestOutboxEnqueueRejectsDuplicateKey(t *testing.T) {
	ctx := context.Background()
	st := newOutboxTestStore(t)
	if err := st.EnqueueOutbox(ctx, outboxJob("job-1")); err != nil {
		t.Fatal(err)
	}
	duplicate := outboxJob("job-2")
	duplicate.IdempotencyKey = "idem-job-1"
	if err := st.EnqueueOutbox(ctx, duplicate); !errors.Is(err, store.ErrOutboxConflict) {
		t.Fatalf("expected ErrOutboxConflict, got %v", err)
	}
}

func TestOutboxFailAndReap(t *testing.T) {
	ctx := context.Background()
	st := newOutboxTestStore(t)
	job := outboxJob("job-1")
	job.MaxAttempts = 3
	if err := st.EnqueueOutbox(ctx, job); err != nil {
		t.Fatal(err)
	}
	claimed, err := st.ClaimOutbox(ctx, "gck", time.Now().UTC(), time.Second, 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %d, %v", len(claimed), err)
	}
	future := time.Now().UTC().Add(time.Minute)
	if err := st.FailOutboxLease(ctx, "job-1", claimed[0].Attempts, time.Now(), store.OutboxPending, future, "provider down"); err != nil {
		t.Fatalf("FailOutbox: %v", err)
	}
	notDue, _ := st.ClaimOutbox(ctx, "gck", time.Now().UTC(), time.Minute, 1)
	if len(notDue) != 0 {
		t.Fatalf("job retried before next_attempt_at")
	}
	due, err := st.ClaimOutbox(ctx, "gck", future, time.Minute, 1)
	if err != nil || len(due) != 1 || due[0].Attempts != 2 || due[0].LastError != "provider down" {
		t.Fatalf("retry: %+v err=%v", due, err)
	}
	// Simulate a worker crash: expired lease must be reclaimed.
	reaped, err := st.ReapOutbox(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil || reaped != 1 {
		t.Fatalf("reaped=%d err=%v", reaped, err)
	}
	pending, _ := st.ClaimOutbox(ctx, "gck", time.Now().UTC().Add(time.Hour), time.Minute, 1)
	if len(pending) != 1 {
		t.Fatalf("reclaimed job not available")
	}
}

func TestOutboxDeadLettersExhaustedJobs(t *testing.T) {
	ctx := context.Background()
	st := newOutboxTestStore(t)
	job := outboxJob("job-1")
	job.MaxAttempts = 1
	if err := st.EnqueueOutbox(ctx, job); err != nil {
		t.Fatal(err)
	}
	claimed, err := st.ClaimOutbox(ctx, "gck", time.Now().UTC(), time.Second, 1)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %v, %v", claimed, err)
	}
	_, err = st.ReapOutbox(ctx, time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("ReapOutbox: %v", err)
	}
	var status string
	if err := st.DB().QueryRowContext(ctx, "SELECT status FROM kcv_outbox WHERE id = ?", "job-1").Scan(&status); err != nil {
		t.Fatalf("query status: %v", err)
	}
	if status != string(store.OutboxDeadLetter) {
		t.Fatalf("expected DEAD_LETTER, got %s", status)
	}
}

func TestOutboxReapedLeaseCannotChangeNewAttempt(t *testing.T) {
	st := newOutboxTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	if err := st.EnqueueOutbox(ctx, outboxJob("job-1")); err != nil {
		t.Fatal(err)
	}
	first, err := st.ClaimOutbox(ctx, "gck", now, time.Second, 1)
	if err != nil || len(first) != 1 {
		t.Fatalf("first claim: %v, %v", first, err)
	}
	expired := first[0].LockedUntil
	if err := st.CompleteOutboxLease(ctx, "job-1", first[0].Attempts, expired); !errors.Is(err, store.ErrOutboxLeaseLost) {
		t.Fatalf("completion at lease expiration: %v", err)
	}
	if reaped, err := st.ReapOutbox(ctx, expired); err != nil || reaped != 1 {
		t.Fatalf("reap: %d, %v", reaped, err)
	}
	next, err := st.ClaimOutbox(ctx, "gck", expired, time.Second, 1)
	if err != nil || len(next) != 1 {
		t.Fatalf("second claim: %v, %v", next, err)
	}
	if err := st.FailOutboxLease(ctx, "job-1", first[0].Attempts, expired, store.OutboxPending, expired, "stale"); !errors.Is(err, store.ErrOutboxLeaseLost) {
		t.Fatalf("stale claim changed the new attempt: %v", err)
	}
	if err := st.CompleteOutboxLease(ctx, "job-1", next[0].Attempts, expired); err != nil {
		t.Fatal(err)
	}
}

func TestOutboxTimestampMigrationAndSubsecondOrdering(t *testing.T) {
	st := newOutboxTestStore(t)
	ctx := t.Context()
	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	job := outboxJob("job-1")
	job.NextAttemptAt = base.Add(time.Nanosecond)
	if err := st.EnqueueOutbox(ctx, job); err != nil {
		t.Fatal(err)
	}
	// Simulate a legacy value written with RFC3339Nano.
	if _, err := st.DB().ExecContext(ctx, "UPDATE kcv_outbox SET next_attempt_at = ? WHERE id = ?", base.Add(200*time.Millisecond).Format(time.RFC3339Nano), job.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if jobs, err := st.ClaimOutbox(ctx, "", base, time.Second, 1); err != nil || len(jobs) != 0 {
		t.Fatalf("claimed before due: %v, %v", jobs, err)
	}
	if jobs, err := st.ClaimOutbox(ctx, "", base.Add(200*time.Millisecond), time.Second, 1); err != nil || len(jobs) != 1 {
		t.Fatalf("not claimed when due: %v, %v", jobs, err)
	}
}

func TestEnqueueTxCommitsJobWithBusinessWrite(t *testing.T) {
	ctx := context.Background()
	st := newOutboxTestStore(t)
	job := outboxJob("job-1")
	err := store.EnqueueTx(ctx, st, job, func(tx store.Store) error {
		return tx.SaveConsent(ctx, &store.ConsentRecord{
			ID: "consent-1", TenantID: "gck", SubjectID: "sub-1", Purpose: "care", Status: "active",
		})
	})
	if err != nil {
		t.Fatalf("EnqueueTx: %v", err)
	}
	if _, err := st.GetConsent(ctx, "gck", "consent-1"); err != nil {
		t.Fatalf("business write missing: %v", err)
	}
	claimed, _ := st.ClaimOutbox(ctx, "gck", time.Now().UTC(), time.Minute, 1)
	if len(claimed) != 1 {
		t.Fatalf("outbox job missing after commit")
	}
}

func TestEnqueueTxRollsBackBothWrites(t *testing.T) {
	ctx := context.Background()
	st := newOutboxTestStore(t)
	want := errors.New("business failure")
	err := store.EnqueueTx(ctx, st, outboxJob("job-1"), func(tx store.Store) error {
		_ = tx.SaveConsent(ctx, &store.ConsentRecord{
			ID: "consent-1", TenantID: "gck", SubjectID: "sub-1", Purpose: "care", Status: "active",
		})
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("expected business failure, got %v", err)
	}
	if _, err := st.GetConsent(ctx, "gck", "consent-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("business write was not rolled back: %v", err)
	}
	claimed, _ := st.ClaimOutbox(ctx, "gck", time.Now().UTC(), time.Minute, 1)
	if len(claimed) != 0 {
		t.Fatalf("outbox job was not rolled back")
	}
}

func TestEnqueueTxFailsClosedWithoutTransactor(t *testing.T) {
	st := nosql.NewMemoryStore()
	err := store.EnqueueTx(context.Background(), st, outboxJob("job-1"), nil)
	if err == nil {
		t.Fatal("expected fail-closed error on non-transactional store")
	}
}

func TestOutboxPaddedIdentifiersAreTrimmed(t *testing.T) {
	ctx := context.Background()
	st := newOutboxTestStore(t)
	job := outboxJob("job-pad")
	job.TenantID = " gck "
	job.Kind = " charge "
	job.IdempotencyKey = " idem-pad "
	if err := st.EnqueueOutbox(ctx, job); err != nil {
		t.Fatal(err)
	}
	if job.TenantID != "gck" || job.Kind != "charge" || job.IdempotencyKey != "idem-pad" {
		t.Fatalf("identifiers must be trimmed at enqueue: %+v", job)
	}
	got, err := st.GetOutboxByKey(ctx, " gck ", " idem-pad ")
	if err != nil || got == nil || got.ID != "job-pad" {
		t.Fatalf("padded lookup must find trimmed job: %+v err=%v", got, err)
	}
	claimed, err := st.ClaimOutbox(ctx, " gck ", time.Now().UTC(), time.Minute, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("padded claim tenant must match: jobs=%d err=%v", len(claimed), err)
	}
	if err := st.CompleteOutboxLease(ctx, " job-pad ", claimed[0].Attempts, time.Now().UTC()); err != nil {
		t.Fatalf("padded completion id must trim: %v", err)
	}
}
