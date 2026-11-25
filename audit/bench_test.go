package audit_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/audit"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store/nosql"
)

func BenchmarkRecordParallelTenants(b *testing.B) {
	st := nosql.NewMemoryStore()
	logger := audit.NewLogger(st)
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			tenant := fmt.Sprintf("tenant-%d", i%32)
			i++
			if _, err := logger.Record(ctx, audit.Event{
				TenantID: tenant, ActorID: "admin", Action: "bench.record",
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
