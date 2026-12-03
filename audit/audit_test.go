package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store/nosql"
)

func TestHashChainedAuditAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	cs := nosql.NewMemoryCollectionStore()
	st := nosql.NewStore("memory", cs)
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

	// Simulate tampering with entry #1. AppendAudit now rejects duplicate
	// sequences, so replace the stored document directly via the collection.
	entries, _ := st.ListAudit(ctx, store.Filter{TenantID: "gck"})
	key := fmt.Sprintf("%020d_%s", entries[0].Sequence, entries[0].ID)
	oldRaw, err := cs.Get(ctx, "audit_log", key)
	if err != nil {
		t.Fatal(err)
	}
	tampered := *entries[0]
	tampered.Action = "tampered.action"
	updatedRaw, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	swapped, err := cs.CompareAndSwap(ctx, "audit_log", key, oldRaw, updatedRaw)
	if err != nil || !swapped {
		t.Fatalf("failed to tamper with audit entry: swapped=%v err=%v", swapped, err)
	}

	verBad, err := logger.VerifyChain(ctx, "gck")
	if err != nil || verBad.Valid || verBad.BrokenAtSequence != 1 {
		t.Fatalf("expected tamper detected at sequence 1, got %+v err=%v", verBad, err)
	}
}
