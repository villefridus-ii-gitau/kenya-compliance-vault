package verify

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestVerificationReportFormatText(t *testing.T) {
	rep := &VerificationReport{
		TenantID:  "gck-clinic",
		Passed:    true,
		Total:     2,
		PassedCnt: 2,
		FailedCnt: 0,
		StoreInfo: "sqlite(prefix=kcv_)",
		Tables:    []string{"kcv_documents", "kcv_audit_log"},
		Checks: []CheckResult{
			{Name: "HTTP /health", Passed: true, Details: "status=ok"},
			{Name: "Audit Chain", Passed: true, Details: "4 entries valid"},
		},
	}
	txt := rep.FormatText()
	for _, want := range []string{"[PASS]", "gck-clinic", "kcv_documents", "HTTP /health", "4 entries valid"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("FormatText missing %q:\n%s", want, txt)
		}
	}

	failRep := &VerificationReport{
		TenantID: "gck-clinic",
		Passed:   false,
		Total:    1,
		FailedCnt: 1,
		Checks: []CheckResult{
			{Name: "DB Tables", Passed: false, Error: "missing table kcv_audit_log"},
		},
	}
	if !strings.Contains(failRep.FormatText(), "[FAIL]") || !strings.Contains(failRep.FormatText(), "x ERROR:") {
		t.Fatalf("expected [FAIL] and ERROR formatting, got:\n%s", failRep.FormatText())
	}
}

func TestRunnerRequiresTarget(t *testing.T) {
	r := NewRunner(Options{})
	if _, err := r.RunAll(context.Background()); err == nil {
		t.Fatalf("expected error when neither Handler nor BaseURL is configured")
	}

	// Handler missing vault routes returns failed checks rather than panicking.
	r2 := NewRunner(Options{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.NotFound(w, nil)
		}),
		TenantID: "t1",
	})
	rep, err := r2.RunAll(context.Background())
	if err != nil {
		t.Fatalf("RunAll unexpected error: %v", err)
	}
	if rep.Passed || rep.FailedCnt == 0 {
		t.Fatalf("expected failed report against 404 stub handler, got %+v", rep)
	}
}
