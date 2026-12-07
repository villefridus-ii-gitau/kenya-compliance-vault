package sql

import (
	"context"
	stdsql "database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
)

// The fixed width keeps SQL text ordering chronological, including when one
// of the timestamps falls on an exact second.
const outboxTimeFormat = "2006-01-02T15:04:05.000000000Z"

const maxOutboxPayloadBytes = 1 << 20

const outboxColumns = "id, tenant_id, kind, idempotency_key, payload, attempts, max_attempts, status, next_attempt_at, locked_until, last_error, created_at"

func formatOutboxTime(t time.Time) string { return t.UTC().Format(outboxTimeFormat) }

func (s *Store) normalizeOutboxTimes(ctx context.Context) error {
	// Older versions wrote RFC3339Nano, which omits trailing zeroes.
	for _, column := range []string{"next_attempt_at", "locked_until", "created_at"} {
		col := s.quoteIdent(column)
		length := "LENGTH(" + col + ")"
		update := "UPDATE " + s.table("outbox") + " SET " + col + " = CASE WHEN " + length + " = 20" +
			" THEN CONCAT(SUBSTR(" + col + ", 1, 19), '.000000000Z')" +
			" ELSE CONCAT(SUBSTR(" + col + ", 1, " + length + " - 1), SUBSTR('000000000', 1, 30 - " + length + "), 'Z') END" +
			" WHERE " + length + " BETWEEN 20 AND 29 AND SUBSTR(" + col + ", " + length + ", 1) = 'Z'"
		if _, err := s.db.ExecContext(ctx, update); err != nil {
			return fmt.Errorf("normalizing outbox timestamps: %w", err)
		}
	}
	query := "UPDATE " + s.table("outbox") + " SET status = 'DEAD_LETTER', last_error = 'outbox attempt limit reached'" +
		" WHERE status = 'PENDING' AND attempts >= max_attempts"
	if _, err := s.db.ExecContext(ctx, query); err != nil {
		return fmt.Errorf("migrating exhausted outbox jobs: %w", err)
	}
	return nil
}

func isOutboxUniqueViolation(err error) bool {
	var postgres interface{ SQLState() string }
	var sqlite interface{ Code() int }
	return errors.Is(err, &mysql.MySQLError{Number: 1062}) ||
		(errors.As(err, &postgres) && postgres.SQLState() == "23505") ||
		(errors.As(err, &sqlite) && (sqlite.Code() == 1555 || sqlite.Code() == 2067))
}

// EnqueueOutbox inserts a durable job and rejects duplicate keys.
func (s *Store) EnqueueOutbox(ctx context.Context, job *store.OutboxJob) error {
	if job == nil {
		return fmt.Errorf("outbox job is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	// Trim identifiers at ingress so a padded Kind still matches the
	// handler registered for the unpadded kind.
	job.ID = strings.TrimSpace(job.ID)
	job.TenantID = strings.TrimSpace(job.TenantID)
	job.Kind = strings.TrimSpace(job.Kind)
	job.IdempotencyKey = strings.TrimSpace(job.IdempotencyKey)
	if job.ID == "" || job.Kind == "" {
		return errors.New("outbox job requires id and kind")
	}
	if job.IdempotencyKey == "" {
		job.IdempotencyKey = job.ID
	}
	for _, value := range []string{job.ID, job.TenantID, job.Kind, job.IdempotencyKey} {
		if len(value) > 128 || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return errors.New("outbox identifiers must be valid UTF-8, at most 128 bytes, and contain no NUL")
		}
	}
	if job.MaxAttempts <= 0 {
		job.MaxAttempts = 8
	}
	if job.Status == "" {
		job.Status = store.OutboxPending
	}
	if job.Status != store.OutboxPending || job.Attempts < 0 || job.Attempts >= job.MaxAttempts || job.MaxAttempts > 1000 {
		return errors.New("outbox job must be pending with attempts below max_attempts (1 to 1000)")
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = time.Now().UTC()
	}
	if job.NextAttemptAt.IsZero() {
		job.NextAttemptAt = job.CreatedAt
	}
	payload := job.Payload
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	if len(payload) > maxOutboxPayloadBytes || !utf8.Valid(payload) || !json.Valid(payload) {
		return errors.New("outbox payload must be valid UTF-8 JSON and at most 1 MiB")
	}
	query := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", s.table("outbox"), outboxColumns, placeholders(12, s.ph))
	_, err := s.db.ExecContext(ctx, query, job.ID, job.TenantID, job.Kind, job.IdempotencyKey, string(payload),
		job.Attempts, job.MaxAttempts, job.Status, formatOutboxTime(job.NextAttemptAt), "", "", formatOutboxTime(job.CreatedAt))
	if isOutboxUniqueViolation(err) {
		return store.ErrOutboxConflict
	}
	if err != nil {
		return fmt.Errorf("enqueueing outbox job: %w", err)
	}
	return nil
}

func placeholders(n int, ph func(int) string) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = ph(i + 1)
	}
	return strings.Join(parts, ", ")
}

// ClaimOutbox leases due jobs. Every claim increments the attempt number,
// which fences a worker after its lease has been reaped or replaced.
func (s *Store) ClaimOutbox(ctx context.Context, tenantID string, now time.Time, lease time.Duration, limit int) ([]*store.OutboxJob, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	tenantID = strings.TrimSpace(tenantID)
	if lease <= 0 {
		return nil, errors.New("outbox lease must be positive")
	}
	limit = min(max(limit, 1), 1000)
	stamp := formatOutboxTime(now)
	query := fmt.Sprintf("SELECT id, attempts FROM %s WHERE status = %s AND next_attempt_at <= %s AND attempts < max_attempts",
		s.table("outbox"), s.ph(1), s.ph(2))
	args := []any{store.OutboxPending, stamp}
	if tenantID != "" {
		query += " AND " + s.eq("tenant_id", 3)
		args = append(args, tenantID)
	}
	query += " ORDER BY next_attempt_at, id" + s.page(limit, 0)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing due outbox jobs: %w", err)
	}
	defer rows.Close()
	type candidate struct {
		id       string
		attempts int
	}
	var candidates []candidate
	for rows.Next() {
		var job candidate
		if err := rows.Scan(&job.id, &job.attempts); err != nil {
			return nil, err
		}
		candidates = append(candidates, job)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	lockedUntil := now.Add(lease)
	claimed := make([]*store.OutboxJob, 0, len(candidates))
	update := fmt.Sprintf("UPDATE %s SET status = %s, locked_until = %s, attempts = attempts + 1 WHERE %s AND status = %s AND attempts = %s AND next_attempt_at <= %s AND attempts < max_attempts",
		s.table("outbox"), s.ph(1), s.ph(2), s.eq("id", 3), s.ph(4), s.ph(5), s.ph(6))
	for _, candidate := range candidates {
		result, err := s.db.ExecContext(ctx, update, store.OutboxRunning, formatOutboxTime(lockedUntil), candidate.id,
			store.OutboxPending, candidate.attempts, stamp)
		if err != nil {
			return claimed, fmt.Errorf("leasing outbox job: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return claimed, err
		}
		if affected == 0 {
			continue
		}
		job, err := s.getOutboxJob(ctx, s.eq("id", 1), candidate.id)
		if err != nil {
			return claimed, err
		}
		if job.Status == store.OutboxRunning && job.Attempts == candidate.attempts+1 && job.LockedUntil.Equal(lockedUntil) {
			claimed = append(claimed, job)
		}
	}
	return claimed, nil
}

// GetOutboxByKey returns the stored job and its stable ID on an idempotent replay.
func (s *Store) GetOutboxByKey(ctx context.Context, tenantID, key string) (*store.OutboxJob, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	tenantID = strings.TrimSpace(tenantID)
	key = strings.TrimSpace(key)
	return s.getOutboxJob(ctx, s.eq("tenant_id", 1)+" AND "+s.eq("idempotency_key", 2), tenantID, key)
}

func (s *Store) getOutboxJob(ctx context.Context, where string, args ...any) (*store.OutboxJob, error) {
	query := "SELECT " + outboxColumns + " FROM " + s.table("outbox") + " WHERE " + where
	var job store.OutboxJob
	var payload, next, created string
	var locked, lastError stdsql.NullString
	err := s.db.QueryRowContext(ctx, query, args...).Scan(
		&job.ID, &job.TenantID, &job.Kind, &job.IdempotencyKey, &payload, &job.Attempts, &job.MaxAttempts,
		&job.Status, &next, &locked, &lastError, &created)
	if errors.Is(err, stdsql.ErrNoRows) {
		return nil, store.ErrOutboxNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading outbox job: %w", err)
	}
	job.Payload = json.RawMessage(payload)
	job.LastError = lastError.String
	job.NextAttemptAt, err = time.Parse(time.RFC3339Nano, next)
	if err == nil {
		job.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	}
	if err == nil && locked.String != "" {
		job.LockedUntil, err = time.Parse(time.RFC3339Nano, locked.String)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid stored outbox timestamp: %w", err)
	}
	return &job, nil
}

// CompleteOutbox marks a job done by ID. Workers use CompleteOutboxLease.
func (s *Store) CompleteOutbox(ctx context.Context, id string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if strings.TrimSpace(id) == "" {
		return errors.New("outbox job id is required")
	}
	return s.finishOutbox(ctx, id, 0, time.Time{}, store.OutboxDone, time.Time{}, "")
}

// CompleteOutboxLease completes the claimed attempt while its lease is active.
func (s *Store) CompleteOutboxLease(ctx context.Context, id string, attempt int, now time.Time) error {
	if err := s.ready(); err != nil {
		return err
	}
	if attempt <= 0 {
		return store.ErrOutboxLeaseLost
	}
	return s.finishOutbox(ctx, id, attempt, now, store.OutboxDone, time.Time{}, "")
}

// FailOutbox records a failure by ID. Workers use FailOutboxLease.
func (s *Store) FailOutbox(ctx context.Context, id string, status store.OutboxStatus, next time.Time, lastError string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if strings.TrimSpace(id) == "" {
		return errors.New("outbox job id is required")
	}
	return s.failOutbox(ctx, id, 0, time.Time{}, status, next, lastError)
}

// FailOutboxLease records a failure for the claimed attempt while its lease is active.
func (s *Store) FailOutboxLease(ctx context.Context, id string, attempt int, now time.Time, status store.OutboxStatus, next time.Time, lastError string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if attempt <= 0 {
		return store.ErrOutboxLeaseLost
	}
	return s.failOutbox(ctx, id, attempt, now, status, next, lastError)
}

func (s *Store) failOutbox(ctx context.Context, id string, attempt int, now time.Time, status store.OutboxStatus, next time.Time, lastError string) error {
	if status != store.OutboxPending && status != store.OutboxDeadLetter {
		return errors.New("outbox failure status must be PENDING or DEAD_LETTER")
	}
	return s.finishOutbox(ctx, id, attempt, now, status, next, lastError)
}

func (s *Store) finishOutbox(ctx context.Context, id string, attempt int, now time.Time, status store.OutboxStatus, next time.Time, lastError string) error {
	id = strings.TrimSpace(id)
	lastError = strings.ToValidUTF8(strings.ReplaceAll(lastError, "\x00", ""), "")
	if len(lastError) > 128 {
		lastError = strings.ToValidUTF8(lastError[:128], "")
	}
	query := fmt.Sprintf("UPDATE %s SET status = CASE WHEN %s = 'PENDING' AND attempts >= max_attempts THEN 'DEAD_LETTER' ELSE %s END, next_attempt_at = %s, locked_until = '', last_error = %s WHERE %s AND status = %s",
		s.table("outbox"), s.ph(1), s.ph(2), s.ph(3), s.ph(4), s.eq("id", 5), s.ph(6))
	args := []any{status, status, formatOutboxTime(next), lastError, id, store.OutboxRunning}
	if attempt > 0 {
		query += " AND attempts = " + s.ph(7) + " AND locked_until > " + s.ph(8)
		args = append(args, attempt, formatOutboxTime(now))
	}
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil || attempt == 0 {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return store.ErrOutboxLeaseLost
	}
	return err
}

// ReapOutbox requeues expired leases and dead-letters exhausted jobs.
func (s *Store) ReapOutbox(ctx context.Context, now time.Time) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	stamp := formatOutboxTime(now)
	query := fmt.Sprintf("UPDATE %s SET status = CASE WHEN attempts >= max_attempts THEN %s ELSE %s END, locked_until = '', next_attempt_at = %s, last_error = 'outbox lease expired' WHERE status = %s AND (locked_until <= %s OR locked_until IS NULL)",
		s.table("outbox"), s.ph(1), s.ph(2), s.ph(3), s.ph(4), s.ph(5))
	result, err := s.db.ExecContext(ctx, query, store.OutboxDeadLetter, store.OutboxPending, stamp,
		store.OutboxRunning, stamp)
	if err != nil {
		return 0, fmt.Errorf("reaping outbox jobs: %w", err)
	}
	count, err := result.RowsAffected()
	return int(count), err
}
