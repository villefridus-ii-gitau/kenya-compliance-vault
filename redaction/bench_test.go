package redaction

import "testing"

var benchText = []string{
	"Patient Jane Wanjiku attended the clinic on Tuesday for a routine check up.",
	"Call the facility on 0712345678 or email admin@facility.co.ke for the appointment.",
	"National ID 28374651 and KRA PIN A123456789Z were recorded in the register.",
	"No sensitive identifiers are present in this ordinary clinical note body.",
}

func BenchmarkRedactString(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, s := range benchText {
			_ = RedactString(s)
		}
	}
}
