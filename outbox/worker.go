// Package outbox drains durable jobs produced with store.EnqueueTx.
//
// It is intentionally separate from the business services: the producer only
// writes a job in the same transaction as its state change, and this worker
// retries with bounded backoff, dead-letters exhausted jobs, and reclaims
// leases left by crashed workers.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/mwangigitau/kenya-compliance-vault/store"
)

var (
	// ErrNoHandler indicates a job kind with no registered handler. It is a
	// configuration error and is retried until the job is dead-lettered.
	ErrNoHandler = errors.New("no outbox handler registered")
	// ErrDuplicateRegistration protects against silently replacing a handler.
	ErrDuplicateRegistration = errors.New("outbox handler already registered")
)

// Handler performs the side effect for a job kind. Returning an error schedules
// a retry; returning nil completes the job.
type Handler func(ctx context.Context, job *store.OutboxJob) error

// Result summarizes one drain pass.
type Result struct {
	Processed int
	Failed    int
	Reaped    int
}

// Worker drains jobs from an OutboxStore.
type Worker struct {
	mu          sync.RWMutex
	store       store.OutboxStore
	handlers    map[string]Handler
	lease       time.Duration
	baseBackoff time.Duration
	maxBackoff  time.Duration
	batchSize   int
	now         func() time.Time
	logger      *slog.Logger
}

// New creates a worker with conservative defaults.
func New(st store.OutboxStore) *Worker {
	return &Worker{
		store:       st,
		handlers:    make(map[string]Handler),
		lease:       30 * time.Second,
		baseBackoff: time.Second,
		maxBackoff:  time.Hour,
		batchSize:   16,
		now:         time.Now,
	}
}

// Register adds a handler for a job kind.
func (w *Worker) Register(kind string, handler Handler) error {
	if kind == "" || handler == nil {
		return errors.New("kind and handler are required")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, exists := w.handlers[kind]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateRegistration, kind)
	}
	w.handlers[kind] = handler
	return nil
}

// SetLease overrides the lease duration (useful in tests).
func (w *Worker) SetLease(d time.Duration) {
	if d > 0 {
		w.lease = d
	}
}

// SetLogger sets an optional structured logger.
func (w *Worker) SetLogger(logger *slog.Logger) { w.logger = logger }

// RunOnce claims and processes one batch of due jobs.
func (w *Worker) RunOnce(ctx context.Context) (Result, error) {
	now := w.now()
	jobs, err := w.store.ClaimOutbox(ctx, "", now, w.lease, w.batchSize)
	if err != nil {
		return Result{}, err
	}
	reaped, err := w.store.ReapOutbox(ctx, now)
	if err != nil {
		return Result{}, err
	}
	result := Result{Reaped: reaped}
	for _, job := range jobs {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if w.execute(ctx, job) {
			result.Processed++
		} else {
			result.Failed++
		}
	}
	return result, nil
}

// Run drains jobs every interval until ctx is cancelled.
func (w *Worker) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			result, err := w.RunOnce(ctx)
			if err != nil && w.logger != nil {
				w.logger.WarnContext(ctx, "outbox drain failed", "error", err)
			} else if w.logger != nil && (result.Processed > 0 || result.Failed > 0 || result.Reaped > 0) {
				w.logger.InfoContext(ctx, "outbox drain", "processed", result.Processed,
					"failed", result.Failed, "reaped", result.Reaped)
			}
		}
	}
}

func (w *Worker) execute(ctx context.Context, job *store.OutboxJob) bool {
	w.mu.RLock()
	handler, ok := w.handlers[job.Kind]
	w.mu.RUnlock()
	if !ok {
		return w.fail(ctx, job, fmt.Errorf("%w: %s", ErrNoHandler, job.Kind))
	}

	handled := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				handled <- fmt.Errorf("outbox handler panicked: %v", p)
			}
		}()
		handled <- handler(ctx, job)
	}()
	select {
	case err := <-handled:
		if err == nil {
			if err := w.store.CompleteOutbox(ctx, job.ID); err != nil {
				if w.logger != nil {
					w.logger.ErrorContext(ctx, "completing outbox job", "id", job.ID, "error", err)
				}
				return false
			}
			return true
		}
		return w.fail(ctx, job, err)
	case <-ctx.Done():
		return false
	}
}

func (w *Worker) fail(ctx context.Context, job *store.OutboxJob, handlerErr error) bool {
	attempts := job.Attempts + 1
	status := store.OutboxPending
	if attempts >= job.MaxAttempts {
		status = store.OutboxDeadLetter
	}
	backoff := w.baseBackoff * time.Duration(attempts*attempts)
	if backoff > w.maxBackoff {
		backoff = w.maxBackoff
	}
	next := w.now().Add(backoff)
	if status == store.OutboxDeadLetter {
		next = time.Time{}
	}
	if err := w.store.FailOutbox(ctx, job.ID, status, next, handlerErr.Error()); err != nil {
		if w.logger != nil {
			w.logger.ErrorContext(ctx, "recording outbox failure", "id", job.ID, "error", err)
		}
	}
	return false
}
