package audit

import (
	"context"
	"testing"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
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
