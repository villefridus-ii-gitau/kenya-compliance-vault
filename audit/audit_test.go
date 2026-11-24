package audit

import (
	"context"
	"strings"
	"testing"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store/nosql"
)

func TestHashChainedAuditAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	st := nosql.NewMemoryStore()
	logger := NewLogger(st)

	e1, err := logger.Record(ctx, Event{
		TenantID: "gck", ActorID: "admin1", Action: "consent.grant",
		ResourceType: "consent", ResourceID: "con_1",
		Details: map[string]any{"full_name": "Jane Wanjiku", "phone": "0712345678", "purpose": "home_care"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if e1.RedactedDetails["full_name"] != "[REDACTED]" || strings.Contains(e1.RedactedDetails["phone"].(string), "0712") {
		t.Fatalf("expected PII scrubbed in audit entry, got %+v", e1.RedactedDetails)
	}

	if _, err := logger.Record(ctx, Event{
		TenantID: "gck", ActorID: "admin1", Action: "envelope.seal",
		ResourceType: "envelope", ResourceID: "env_1",
	}); err != nil {
		t.Fatal(err)
	}

	ver, err := logger.VerifyChain(ctx, "gck")
	if err != nil || !ver.Valid || ver.EntryCount != 2 {
		t.Fatalf("expected valid 2-entry chain, got %+v err=%v", ver, err)
	}

	// Simulate tampering with entry #1
	entries, _ := st.ListAudit(ctx, store.Filter{TenantID: "gck"})
	entries[0].Action = "tampered.action"
	_ = st.AppendAudit(ctx, entries[0])

	verBad, err := logger.VerifyChain(ctx, "gck")
	if err != nil || verBad.Valid || verBad.BrokenAtSequence != 1 {
		t.Fatalf("expected tamper detected at sequence 1, got %+v err=%v", verBad, err)
	}
}
