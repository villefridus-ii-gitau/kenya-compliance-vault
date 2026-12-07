package audit

import (
	"context"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
)

func TestUnconfiguredLoggerDoesNotPanic(t *testing.T) {
	var l *Logger
	if _, err := l.Record(context.Background(), Event{Action: "x"}); err == nil {
		t.Fatal("expected error from nil logger")
	}
	if _, err := l.VerifyChain(context.Background(), "gck"); err == nil {
		t.Fatal("expected error from nil logger")
	}
	if _, err := NewLogger(nil).List(context.Background(), store.Filter{}); err == nil {
		t.Fatal("expected error from unconfigured logger")
	}
}

func TestRecordRejectsEmptyAndMistypedEvents(t *testing.T) {
	ctx := context.Background()
	l := NewLogger(nosql.NewMemoryStore())
	if _, err := l.Record(ctx, Event{Action: "x"}); err == nil {
		t.Fatal("empty tenant must be rejected")
	}
	if _, err := l.Record(ctx, Event{TenantID: "t1"}); err == nil {
		t.Fatal("empty action must be rejected")
	}
	if _, err := l.Record(ctx, Event{TenantID: "t1", Action: "x", Outcome: "succes"}); err == nil {
		t.Fatal("misspelled outcome must be rejected with a suggestion")
	}
	if _, err := l.Record(ctx, Event{TenantID: " t1 ", Action: " x ", Outcome: "OK"}); err != nil {
		t.Fatalf("trimmed/aliased event must record: %v", err)
	}
}
