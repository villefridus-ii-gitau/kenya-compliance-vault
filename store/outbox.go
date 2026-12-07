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
	// ErrOutboxLeaseLost indicates that a lease expired or belongs to a newer attempt.
	ErrOutboxLeaseLost = errors.New("outbox lease is no longer active")
	// ErrTransactionalOutboxRequired indicates that a store cannot write jobs
	// in the same transaction as its business records.
	ErrTransactionalOutboxRequired = errors.New("store does not support transactional outbox writes")
)

// OutboxStatus is the lifecycle state of a durable outbox job.
type OutboxStatus string

const (
	OutboxPending    OutboxStatus = "PENDING"
	OutboxRunning    OutboxStatus = "RUNNING"
	OutboxDone       OutboxStatus = "DONE"
	OutboxDeadLetter OutboxStatus = "DEAD_LETTER"
)

// OutboxJob is a durable unit of work with at-least-once delivery semantics and
// a maximum number of attempts.
// Attempts counts leases, including an attempt interrupted by a worker crash.
// Side effects must be idempotent by job ID. Payload is JSON interpreted by Kind.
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
	CompleteOutbox(ctx context.Context, id string) error                                                    // Operator transition by ID. Workers use LeasedOutboxStore.
	FailOutbox(ctx context.Context, id string, status OutboxStatus, next time.Time, lastError string) error // Operator transition by ID.
	ReapOutbox(ctx context.Context, now time.Time) (int, error)
}

// LeasedOutboxStore fences worker transitions with the claimed attempt number
// and rejects writes after the lease has expired.
type LeasedOutboxStore interface {
	OutboxStore
	CompleteOutboxLease(ctx context.Context, id string, attempt int, now time.Time) error
	FailOutboxLease(ctx context.Context, id string, attempt int, now time.Time, status OutboxStatus, next time.Time, lastError string) error
}

// OutboxLookup finds a job by the same tenant and idempotency key used at enqueue.
type OutboxLookup interface {
	GetOutboxByKey(ctx context.Context, tenantID, idempotencyKey string) (*OutboxJob, error)
}

// TransactionalOutboxStore stores business records and durable jobs together.
type TransactionalOutboxStore interface {
	Store
	Transactor
	OutboxStore
	OutboxLookup
}

// TransactionalOutbox returns the primary store that owns both records and jobs.
func TransactionalOutbox(st Store) (TransactionalOutboxStore, error) {
	if split, ok := st.(*SplitStore); ok {
		st = split.primary()
	}
	outbox, ok := st.(TransactionalOutboxStore)
	if !ok {
		return nil, ErrTransactionalOutboxRequired
	}
	return outbox, nil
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
	if job == nil {
		return errors.New("outbox job is required")
	}
	if split, ok := st.(*SplitStore); ok {
		st = split.primary()
	}
	tx, ok := st.(Transactor)
	if !ok {
		return ErrTransactionalOutboxRequired
	}
	return tx.InTx(ctx, func(txStore Store) error {
		writer, ok := txStore.(OutboxStore)
		if !ok {
			return ErrTransactionalOutboxRequired
		}
		if mutate != nil {
			if err := mutate(txStore); err != nil {
				return err
			}
		}
		return writer.EnqueueOutbox(ctx, job)
	})
}
