package sql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mwangigitau/kenya-compliance-vault/store"
)

const outboxTimeFormat = time.RFC3339Nano

var outboxColumns = []string{
	"id", "tenant_id", "kind", "idempotency_key", "payload", "attempts", "max_attempts",
	"status", "next_attempt_at", "locked_until", "last_error", "created_at",
}

func formatOutboxTime(t time.Time) string {
	return t.UTC().Format(outboxTimeFormat)
}

func parseOutboxTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	t, err := time.Parse(outboxTimeFormat, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}

func isOutboxUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate") ||
		strings.Contains(msg, "constraint failed")
}

// EnqueueOutbox inserts a durable job. A duplicate (tenant, idempotency key)
// returns store.ErrOutboxConflict so EnqueueTx can replay the earlier outcome.
func (s *Store) EnqueueOutbox(ctx context.Context, job *store.OutboxJob) error {
	if job == nil || job.ID == "" || job.Kind == "" {
		return errors.New("outbox job requires id and kind")
	}
	if job.IdempotencyKey == "" {
		job.IdempotencyKey = job.ID
	}
	if job.MaxAttempts <= 0 {
		job.MaxAttempts = 8
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = time.Now().UTC()
	}
	if job.NextAttemptAt.IsZero() {
		job.NextAttemptAt = job.CreatedAt
	}
	if job.Status == "" {
		job.Status = store.OutboxPending
	}
	payload := string(job.Payload)
	if payload == "" {
		payload = "{}"
	}
	query := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", s.table("outbox"),
		strings.Join(outboxColumns, ", "), placeholders(len(outboxColumns), s.ph))
	_, err := s.db.ExecContext(ctx, query,
		job.ID, job.TenantID, job.Kind, job.IdempotencyKey, payload, job.Attempts, job.MaxAttempts,
		string(job.Status), formatOutboxTime(job.NextAttemptAt), "", "", formatOutboxTime(job.CreatedAt))
	if err != nil {
		if isOutboxUniqueViolation(err) {
			return store.ErrOutboxConflict
		}
		return fmt.Errorf("enqueueing outbox job: %w", err)
	}
	return nil
}

// placeholders returns n comma-separated dialect placeholders starting at 1.
func placeholders(n int, ph func(int) string) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = ph(i + 1)
	}
	return strings.Join(parts, ", ")
}

// ClaimOutbox atomically leases up to limit due jobs. The conditional UPDATE
// makes concurrent workers safe on every supported dialect.
func (s *Store) ClaimOutbox(ctx context.Context, tenantID string, now time.Time, lease time.Duration, limit int) ([]*store.OutboxJob, error) {
	if limit <= 0 {
		limit = 1
	}
	selectQuery := fmt.Sprintf("SELECT id FROM %s WHERE status = %s AND next_attempt_at <= %s",
		s.table("outbox"), s.ph(1), s.ph(2))
	args := []any{string(store.OutboxPending), formatOutboxTime(now)}
	if tenantID != "" {
		selectQuery += " AND tenant_id = " + s.ph(3)
		args = append(args, tenantID)
	}
	selectQuery += " ORDER BY next_attempt_at, id LIMIT " + fmt.Sprintf("%d", limit)

	rows, err := s.db.QueryContext(ctx, selectQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("claiming outbox jobs: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	lockedUntil := formatOutboxTime(now.Add(lease))
	claimed := make([]*store.OutboxJob, 0, len(ids))
	for _, id := range ids {
		update := fmt.Sprintf("UPDATE %s SET status = %s, locked_until = %s WHERE id = %s AND status = %s",
			s.table("outbox"), s.ph(1), s.ph(2), s.ph(3), s.ph(4))
		result, err := s.db.ExecContext(ctx, update, string(store.OutboxRunning), lockedUntil, id, string(store.OutboxPending))
		if err != nil {
			return claimed, fmt.Errorf("leasing outbox job %s: %w", id, err)
		}
		affected, err := result.RowsAffected()
		if err != nil || affected == 0 {
			continue
		}
		job, err := s.getOutboxJob(ctx, id)
		if err != nil {
			return claimed, err
		}
		if job != nil {
			claimed = append(claimed, job)
		}
	}
	return claimed, nil
}

func (s *Store) getOutboxJob(ctx context.Context, id string) (*store.OutboxJob, error) {
	query := "SELECT " + strings.Join(outboxColumns, ", ") + " FROM " + s.table("outbox") + " WHERE id = " + s.ph(1)
	var job store.OutboxJob
	var payload, status, next, locked, lastError, created string
	err := s.db.QueryRowContext(ctx, query, id).Scan(
		&job.ID, &job.TenantID, &job.Kind, &job.IdempotencyKey, &payload, &job.Attempts, &job.MaxAttempts,
		&status, &next, &locked, &lastError, &created)
	if errors.Is(err, context.Canceled) {
		return nil, err
	}
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no rows") {
			return nil, nil
		}
		return nil, fmt.Errorf("reading outbox job: %w", err)
	}
	job.Payload = json.RawMessage(payload)
	job.Status = store.OutboxStatus(status)
	job.NextAttemptAt = parseOutboxTime(next)
	job.LockedUntil = parseOutboxTime(locked)
	job.LastError = lastError
	job.CreatedAt = parseOutboxTime(created)
	return &job, nil
}

// CompleteOutbox marks a job done. Replaying a done job is a no-op.
func (s *Store) CompleteOutbox(ctx context.Context, id string) error {
	query := fmt.Sprintf("UPDATE %s SET status = %s, last_error = '' WHERE id = %s",
		s.table("outbox"), s.ph(1), s.ph(2))
	_, err := s.db.ExecContext(ctx, query, string(store.OutboxDone), id)
	return err
}

// FailOutbox records a failed attempt and schedules the next one, or dead-letters it.
func (s *Store) FailOutbox(ctx context.Context, id string, status store.OutboxStatus, next time.Time, lastError string) error {
	if len(lastError) > 500 {
		lastError = lastError[:500]
	}
	query := fmt.Sprintf("UPDATE %s SET status = %s, attempts = attempts + 1, next_attempt_at = %s, locked_until = '', last_error = %s WHERE id = %s",
		s.table("outbox"), s.ph(1), s.ph(2), s.ph(3), s.ph(4))
	_, err := s.db.ExecContext(ctx, query, string(status), formatOutboxTime(next), lastError, id)
	return err
}

// ReapOutbox requeues expired leases and dead-letters jobs that exhausted retries.
func (s *Store) ReapOutbox(ctx context.Context, now time.Time) (int, error) {
	stamp := formatOutboxTime(now)
	dead := fmt.Sprintf("UPDATE %s SET status = %s, locked_until = '' WHERE status = %s AND locked_until < %s AND attempts >= max_attempts",
		s.table("outbox"), s.ph(1), s.ph(2), s.ph(3))
	if _, err := s.db.ExecContext(ctx, dead, string(store.OutboxDeadLetter), string(store.OutboxRunning), stamp); err != nil {
		return 0, fmt.Errorf("dead-lettering outbox jobs: %w", err)
	}
	requeue := fmt.Sprintf("UPDATE %s SET status = %s, locked_until = '', next_attempt_at = %s WHERE status = %s AND locked_until < %s AND attempts < max_attempts",
		s.table("outbox"), s.ph(1), s.ph(2), s.ph(3), s.ph(4))
	result, err := s.db.ExecContext(ctx, requeue, string(store.OutboxPending), stamp, string(store.OutboxRunning), stamp)
	if err != nil {
		return 0, fmt.Errorf("requeueing outbox jobs: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(count), nil
}
