package decision

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func validInput() Input {
	return Input{
		TenantID: "gck", SubjectID: "sub-1", Operation: "consent.grant",
		Evidence: []Attestation{
			{Kind: "identity", Issuer: "smile-id", Reference: "job-1", TenantID: "gck", SubjectID: "sub-1", Valid: true},
			{Kind: "sanctions", Issuer: "internal", Reference: "screen-1", TenantID: "gck", SubjectID: "sub-1", Valid: true},
		},
	}
}

func TestEngineApprovesWhenAllGatesPass(t *testing.T) {
	gate := GateFunc{NameValue: "policy", Fn: func(context.Context, Input) (bool, []Reason, error) { return true, nil, nil }}
	engine, err := New(gate)
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Decide(context.Background(), validInput())
	if !result.Passed() || result.Outcome != Approved || len(result.Gates) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestEngineFailsClosed(t *testing.T) {
	pass := GateFunc{NameValue: "pass", Fn: func(context.Context, Input) (bool, []Reason, error) { return true, nil, nil }}
	fail := GateFunc{NameValue: "fail", Fn: func(context.Context, Input) (bool, []Reason, error) {
		return false, []Reason{{Code: "DECLINED", Severity: SeverityHigh, Message: "no"}}, nil
	}}
	engine, _ := New(pass, fail)
	result := engine.Decide(context.Background(), validInput())
	if result.Passed() || result.Outcome != Denied {
		t.Fatalf("expected denial: %+v", result)
	}
	if len(result.Gates) != 2 || !result.Gates[0].Passed || result.Gates[1].Passed {
		t.Fatalf("gate results not retained: %+v", result.Gates)
	}
	if len(result.Reasons) != 1 || result.Reasons[0].Code != "DECLINED" {
		t.Fatalf("reasons lost: %+v", result.Reasons)
	}
}

func TestEngineDeniesOnGateError(t *testing.T) {
	boom := errors.New("verifier unavailable")
	gate := GateFunc{NameValue: "kyc", Fn: func(context.Context, Input) (bool, []Reason, error) { return false, nil, boom }}
	engine, _ := New(gate)
	result := engine.Decide(context.Background(), validInput())
	if result.Passed() {
		t.Fatal("gate error must deny")
	}
	if strings.Contains(result.Reasons[0].Message, boom.Error()) || result.Reasons[0].Severity != SeverityCritical {
		t.Fatalf("gate error reason: %+v", result.Reasons)
	}
}

func TestEvidenceGateIgnoresUnscopedCandidatesWhenVerifiedEvidenceExists(t *testing.T) {
	gate, err := NewEvidenceGate("evidence", "identity")
	if err != nil {
		t.Fatal(err)
	}
	in := validInput()
	verified := in.Evidence[0]
	in.Evidence[0].TenantID = "another-tenant"
	passed, reasons, err := gate.Evaluate(t.Context(), in)
	if err != nil || passed || len(reasons) != 1 || reasons[0].Code != "EVIDENCE_TENANT_MISMATCH" {
		t.Fatalf("cross-tenant decision: passed=%t reasons=%v error=%v", passed, reasons, err)
	}
	in.Evidence = append(in.Evidence, verified)
	passed, reasons, err = gate.Evaluate(t.Context(), in)
	if err != nil || !passed || len(reasons) != 0 {
		t.Fatalf("verified decision: passed=%t reasons=%v error=%v", passed, reasons, err)
	}
}

func TestEngineDeniesWithoutGates(t *testing.T) {
	engine, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if engine.Decide(context.Background(), validInput()).Passed() {
		t.Fatal("empty engine must fail closed")
	}
}

func TestNewRejectsDuplicateAndNamelessGates(t *testing.T) {
	gate := GateFunc{NameValue: "same", Fn: func(context.Context, Input) (bool, []Reason, error) { return true, nil, nil }}
	if _, err := New(gate, gate); err == nil {
		t.Fatal("duplicate gate accepted")
	}
	if _, err := New(GateFunc{Fn: gate.Fn}); err == nil {
		t.Fatal("nameless gate accepted")
	}
	if _, err := New(nil); err == nil {
		t.Fatal("nil gate accepted")
	}
}

func TestEvidenceGateRequiresValidAttestations(t *testing.T) {
	gate, err := NewEvidenceGate("evidence", "identity", "sanctions")
	if err != nil {
		t.Fatal(err)
	}
	engine, _ := New(gate)
	if !engine.Decide(context.Background(), validInput()).Passed() {
		t.Fatal("expected approval with valid evidence")
	}

	in := validInput()
	in.Evidence[0].Valid = false
	result := engine.Decide(context.Background(), in)
	if result.Passed() {
		t.Fatal("invalid attestation must deny")
	}
	codes := map[string]bool{}
	for _, reason := range result.Reasons {
		codes[reason.Code] = true
	}
	if !codes["EVIDENCE_INVALID"] {
		t.Fatalf("missing reason: %+v", result.Reasons)
	}
}

func TestEvidenceGateChecksExpirySubjectAndMissingKinds(t *testing.T) {
	gate, _ := NewEvidenceGate("evidence", "identity", "consent")
	engine, _ := New(gate)

	in := validInput()
	in.Evidence[0].ExpiresAt = time.Now().Add(-time.Minute)
	result := engine.Decide(context.Background(), in)
	if result.Passed() {
		t.Fatal("expired attestation must deny")
	}

	in = validInput()
	in.Evidence[0].SubjectID = "someone-else"
	if engine.Decide(context.Background(), in).Passed() {
		t.Fatal("mismatched subject must deny")
	}

	in = validInput()
	in.Evidence = in.Evidence[:1]
	result = engine.Decide(context.Background(), in)
	if result.Passed() {
		t.Fatal("missing evidence kind must deny")
	}
	found := false
	for _, reason := range result.Reasons {
		if reason.Code == "EVIDENCE_MISSING" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing-kind reason not recorded: %+v", result.Reasons)
	}
}

func TestEvidenceGateRequiresIdentityBinding(t *testing.T) {
	gate, _ := NewEvidenceGate("evidence", "identity")
	engine, _ := New(gate)
	in := validInput()
	in.TenantID = ""
	if engine.Decide(context.Background(), in).Passed() {
		t.Fatal("missing tenant binding must deny")
	}
}

func TestNewEvidenceGateValidatesArguments(t *testing.T) {
	if _, err := NewEvidenceGate(""); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, err := NewEvidenceGate("evidence"); err == nil {
		t.Fatal("no required kinds accepted")
	}
}
