package outbox

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mwangigitau/kenya-compliance-vault/store"
)

type fakeOutbox struct {
	jobs       map[string]*store.OutboxJob
	enqueued   int
	reaped     int
	claimCalls int
}

func newFakeOutbox() *fakeOutbox { return &fakeOutbox{jobs: make(map[string]*store.OutboxJob)} }

func (f *fakeOutbox) EnqueueOutbox(_ context.Context, job *store.OutboxJob) error {
	f.enqueued++
	copy := *job
	f.jobs[job.ID] = &copy
	return nil
}

func (f *fakeOutbox) ClaimOutbox(_ context.Context, _ string, now time.Time, _ time.Duration, limit int) ([]*store.OutboxJob, error) {
	f.claimCalls++
	claimed := make([]*store.OutboxJob, 0)
	for _, job := range f.jobs {
		if job.Status == store.OutboxPending && !job.NextAttemptAt.After(now) && len(claimed) < limit {
			job.Status = store.OutboxRunning
			claimed = append(claimed, job)
		}
	}
	return claimed, nil
}

func (f *fakeOutbox) CompleteOutbox(_ context.Context, id string) error {
	if job := f.jobs[id]; job != nil {
		job.Status = store.OutboxDone
	}
	return nil
}

func (f *fakeOutbox) FailOutbox(_ context.Context, id string, status store.OutboxStatus, next time.Time, lastError string) error {
	if job := f.jobs[id]; job != nil {
		job.Status = status
		job.Attempts++
		job.NextAttemptAt = next
		job.LastError = lastError
	}
	return nil
}

func (f *fakeOutbox) ReapOutbox(_ context.Context, _ time.Time) (int, error) {
	f.reaped++
	return 0, nil
}

func testJob() *store.OutboxJob {
	return &store.OutboxJob{
		ID: "job-1", TenantID: "gck", Kind: "audit.append", MaxAttempts: 3,
		Status: store.OutboxPending, CreatedAt: time.Now().UTC(),
	}
}

func TestRunOnceCompletesJob(t *testing.T) {
	ctx := context.Background()
	st := newFakeOutbox()
	_ = st.EnqueueOutbox(ctx, testJob())
	w := New(st)
	called := 0
	if err := w.Register("audit.append", func(context.Context, *store.OutboxJob) error { called++; return nil }); err != nil {
		t.Fatal(err)
	}
	result, err := w.RunOnce(ctx)
	if err != nil || result.Processed != 1 || called != 1 {
		t.Fatalf("result=%+v called=%d err=%v", result, called, err)
	}
	if st.jobs["job-1"].Status != store.OutboxDone {
		t.Fatalf("expected DONE, got %s", st.jobs["job-1"].Status)
	}
}

func TestRunOnceRetriesWithBackoffThenDeadLetters(t *testing.T) {
	ctx := context.Background()
	st := newFakeOutbox()
	_ = st.EnqueueOutbox(ctx, testJob())
	w := New(st)
	w.baseBackoff = 10 * time.Millisecond
	handlerErr := errors.New("provider unavailable")
	if err := w.Register("audit.append", func(context.Context, *store.OutboxJob) error { return handlerErr }); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w.now = func() time.Time { return now }

	for i := 1; i <= 3; i++ {
		// move time past the scheduled retry between passes
		w.now = func() time.Time { return now.Add(time.Duration(i*i*100) * time.Millisecond) }
		result, err := w.RunOnce(ctx)
		if err != nil || result.Failed != 1 {
			t.Fatalf("pass %d: result=%+v err=%v", i, result, err)
		}
		job := st.jobs["job-1"]
		if job.Attempts != i {
			t.Fatalf("pass %d: attempts=%d", i, job.Attempts)
		}
	}
	if job := st.jobs["job-1"]; job.Status != store.OutboxDeadLetter {
		t.Fatalf("expected DEAD_LETTER, got %s", job.Status)
	}
	if job := st.jobs["job-1"]; job.LastError != handlerErr.Error() {
		t.Fatalf("last error not recorded: %q", job.LastError)
	}
}

func TestRunOnceFailsClosedOnMissingHandler(t *testing.T) {
	ctx := context.Background()
	st := newFakeOutbox()
	_ = st.EnqueueOutbox(ctx, testJob())
	w := New(st)
	result, err := w.RunOnce(ctx)
	if err != nil || result.Failed != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	job := st.jobs["job-1"]
	if job.Status != store.OutboxPending || !strings.Contains(job.LastError, ErrNoHandler.Error()) {
		t.Fatalf("missing handler must be retryable and explicit: %+v", job)
	}
	if job.LastError == "" {
		t.Fatal("no failure reason recorded")
	}
}

func TestPanickingHandlerIsContained(t *testing.T) {
	ctx := context.Background()
	st := newFakeOutbox()
	_ = st.EnqueueOutbox(ctx, testJob())
	w := New(st)
	if err := w.Register("audit.append", func(context.Context, *store.OutboxJob) error { panic("boom") }); err != nil {
		t.Fatal(err)
	}
	result, err := w.RunOnce(ctx)
	if err != nil || result.Failed != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if st.jobs["job-1"].LastError == "" {
		t.Fatal("panic reason not recorded")
	}
}

func TestRegisterRejectsInvalidAndDuplicate(t *testing.T) {
	w := New(newFakeOutbox())
	handler := func(context.Context, *store.OutboxJob) error { return nil }
	if err := w.Register("", handler); err == nil {
		t.Fatal("empty kind accepted")
	}
	if err := w.Register("kind", nil); err == nil {
		t.Fatal("nil handler accepted")
	}
	if err := w.Register("kind", handler); err != nil {
		t.Fatal(err)
	}
	if err := w.Register("kind", handler); !errors.Is(err, ErrDuplicateRegistration) {
		t.Fatalf("expected duplicate error, got %v", err)
	}
}

func TestRunStopsOnContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	w := New(newFakeOutbox())
	cancel()
	if err := w.Run(ctx, time.Millisecond); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
}
