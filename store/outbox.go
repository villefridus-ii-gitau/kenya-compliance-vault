package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var (
	// ErrOutboxNotFound is returned when a claimed job no longer exists.
	ErrOutboxNotFound = errors.New("outbox job not found")
	// ErrOutboxConflict is returned when an idempotency key is already in use.
	ErrOutboxConflict = errors.New("outbox idempotency key already exists")
)

// OutboxStatus is the lifecycle state of a durable outbox job.
type OutboxStatus string

const (
	OutboxPending    OutboxStatus = "PENDING"
	OutboxRunning    OutboxStatus = "RUNNING"
	OutboxDone       OutboxStatus = "DONE"
	OutboxDeadLetter OutboxStatus = "DEAD_LETTER"
)

// OutboxJob is a durable unit of work that must eventually run exactly once.
// Payload is opaque to the store; the worker interprets it by Kind.
type OutboxJob struct {
	ID             string          `json:"id"`
	TenantID       string          `json:"tenant_id"`
	Kind           string          `json:"kind"`
	IdempotencyKey string          `json:"idempotency_key"`
	Payload        json.RawMessage `json:"payload"`
	Attempts       int             `json:"attempts"`
	MaxAttempts    int             `json:"max_attempts"`
	Status         OutboxStatus    `json:"status"`
	NextAttemptAt  time.Time       `json:"next_attempt_at"`
	LockedUntil    time.Time       `json:"locked_until,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// OutboxStore is implemented by stores that can persist durable work alongside
// compliance records. It is optional: stores that do not implement it keep the
// previous synchronous behaviour.
type OutboxStore interface {
	EnqueueOutbox(ctx context.Context, job *OutboxJob) error
	ClaimOutbox(ctx context.Context, tenantID string, now time.Time, lease time.Duration, limit int) ([]*OutboxJob, error)
	CompleteOutbox(ctx context.Context, id string) error
	FailOutbox(ctx context.Context, id string, status OutboxStatus, next time.Time, lastError string) error
	ReapOutbox(ctx context.Context, now time.Time) (int, error)
}

// Transactor is implemented by stores that can run a callback in one database
// transaction. A transactional outbox enqueues its job inside the same
// transaction as the business write it follows.
type Transactor interface {
	InTx(ctx context.Context, fn func(Store) error) error
}

// EnqueueTx writes the job and runs mutate inside one transaction when st
// supports Transactor. Otherwise it fails closed: a non-transactional enqueue
// could leave a committed state change with no way to finish the work.
func EnqueueTx(ctx context.Context, st Store, job *OutboxJob, mutate func(Store) error) error {
	tx, ok := st.(Transactor)
	if !ok {
		return errors.New("store does not support transactional outbox writes")
	}
	return tx.InTx(ctx, func(txStore Store) error {
		if mutate != nil {
			if err := mutate(txStore); err != nil {
				return err
			}
		}
		writer, ok := txStore.(OutboxStore)
		if !ok {
			return errors.New("transactional store does not implement OutboxStore")
		}
		return writer.EnqueueOutbox(ctx, job)
	})
}
