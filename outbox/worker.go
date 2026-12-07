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
	"strings"
	"sync"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
)

var (
	// ErrNoHandler indicates a job kind with no registered handler. It is a
	// configuration error and is retried until the job is dead-lettered.
	ErrNoHandler = errors.New("no outbox handler registered")
	// ErrDuplicateRegistration protects against silently replacing a handler.
	ErrDuplicateRegistration = errors.New("outbox handler already registered")
	// ErrLeaseStoreRequired indicates that a worker store cannot fence leased attempts.
	ErrLeaseStoreRequired = errors.New("outbox worker requires a lease-aware store")
	errHandlerPanic       = errors.New("outbox handler panicked")
)

// Handler performs the side effect for a job kind. Returning an error schedules
// a retry; returning nil completes the job. Handlers must honor the context
// deadline and deduplicate side effects by job ID.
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
		logger:      slog.Default(),
	}
}

func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (w *Worker) nowTime() time.Time {
	if w != nil && w.now != nil {
		return w.now()
	}
	return time.Now()
}

// Register adds a handler for a job kind.
func (w *Worker) Register(kind string, handler Handler) error {
	if w == nil {
		return errors.New("outbox worker is not configured")
	}
	kind = strings.TrimSpace(kind)
	if kind == "" || handler == nil {
		return errors.New("kind and handler are required")
	}
	w.mu.Lock()
	if w.handlers == nil {
		w.handlers = make(map[string]Handler)
	}
	defer w.mu.Unlock()
	if _, exists := w.handlers[kind]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateRegistration, kind)
	}
	w.handlers[kind] = handler
	return nil
}

// SetLease overrides the lease duration (useful in tests).
func (w *Worker) SetLease(d time.Duration) {
	if w == nil {
		return
	}
	if d > 0 {
		w.mu.Lock()
		w.lease = d
		w.mu.Unlock()
	}
}

// SetLogger sets an optional structured logger.
func (w *Worker) SetLogger(logger *slog.Logger) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.logger = logger
	w.mu.Unlock()
}

// RunOnce reaps expired jobs and processes up to one batch. Each job is claimed
// just before its handler runs, so queued jobs keep their full lease.
func (w *Worker) RunOnce(ctx context.Context) (Result, error) {
	ctx = safeCtx(ctx)
	if w == nil {
		return Result{}, ErrLeaseStoreRequired
	}
	st, ok := w.store.(store.LeasedOutboxStore)
	if !ok {
		return Result{}, ErrLeaseStoreRequired
	}
	w.mu.RLock()
	lease := w.lease
	w.mu.RUnlock()
	reaped, err := st.ReapOutbox(ctx, w.nowTime())
	if err != nil {
		return Result{}, err
	}
	result := Result{Reaped: reaped}
	for range w.batchSize {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		jobs, err := st.ClaimOutbox(ctx, "", w.nowTime(), lease, 1)
		if err != nil {
			return result, err
		}
		if len(jobs) == 0 {
			break
		}
		passed, err := w.execute(ctx, st, jobs[0])
		if passed {
			result.Processed++
		} else {
			result.Failed++
		}
		if err != nil {
			return result, err
		}
	}
	return result, nil
}

// Run drains jobs every interval until ctx is cancelled.
func (w *Worker) Run(ctx context.Context, interval time.Duration) error {
	// Run needs a cancellable context: a nil context can never be cancelled,
	// so substituting a background context would loop forever. Fail loudly.
	if ctx == nil {
		return errors.New("outbox worker Run requires a non-nil cancellable context")
	}
	if w == nil {
		return ErrLeaseStoreRequired
	}
	if _, ok := w.store.(store.LeasedOutboxStore); !ok {
		return ErrLeaseStoreRequired
	}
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
			w.mu.RLock()
			logger := w.logger
			w.mu.RUnlock()
			if err != nil && logger != nil && ctx.Err() == nil {
				logger.WarnContext(ctx, "outbox drain failed", "error", err)
			} else if logger != nil && (result.Processed > 0 || result.Failed > 0 || result.Reaped > 0) {
				logger.InfoContext(ctx, "outbox drain", "processed", result.Processed,
					"failed", result.Failed, "reaped", result.Reaped)
			}
		}
	}
}

func (w *Worker) execute(ctx context.Context, st store.LeasedOutboxStore, job *store.OutboxJob) (bool, error) {
	if job == nil {
		return false, errors.New("outbox job is nil")
	}
	w.mu.RLock()
	handler, ok := w.handlers[job.Kind]
	w.mu.RUnlock()
	if job.Attempts <= 0 || !w.nowTime().Before(job.LockedUntil) {
		return false, store.ErrOutboxLeaseLost
	}
	if !ok {
		return false, w.fail(ctx, st, job, ErrNoHandler.Error())
	}

	// Keep the claim immutable even if a callback mutates its copy.
	input := *job
	handlerCtx, cancel := context.WithDeadline(ctx, job.LockedUntil)
	defer cancel()
	if err := handlerCtx.Err(); err != nil {
		return false, err
	}
	err := invokeHandler(handlerCtx, handler, &input)
	if err == nil {
		// A handler that completed as the worker stopped can still acknowledge.
		settle, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		err = st.CompleteOutboxLease(settle, job.ID, job.Attempts, w.nowTime())
		return err == nil, err
	}
	reason := "outbox handler failed"
	switch {
	case errors.Is(err, errHandlerPanic):
		reason = errHandlerPanic.Error()
	case errors.Is(err, context.DeadlineExceeded):
		reason = "outbox handler timed out"
	}
	return false, w.fail(ctx, st, job, reason)
}

func invokeHandler(ctx context.Context, handler Handler, job *store.OutboxJob) (err error) {
	defer func() {
		if recover() != nil {
			err = errHandlerPanic
		}
	}()
	return handler(ctx, job)
}

func (w *Worker) fail(ctx context.Context, st store.LeasedOutboxStore, job *store.OutboxJob, reason string) error {
	now := w.nowTime()
	status := store.OutboxPending
	if job.Attempts >= job.MaxAttempts {
		status = store.OutboxDeadLetter
	}
	attempts := min(job.Attempts, 1000)
	next := now.Add(min(w.baseBackoff*time.Duration(attempts*attempts), w.maxBackoff))
	if status == store.OutboxDeadLetter {
		next = time.Time{}
	}
	return st.FailOutboxLease(ctx, job.ID, job.Attempts, now, status, next, reason)
}
