// Package decision implements fail-closed compliance decisions.
//
// Every gate must pass. A gate error, a missing verifier, or an expired
// attestation denies the operation and records a machine-readable reason;
// results retain individual gate outcomes and machine-readable reasons.
package decision

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"
)

// Outcome is the terminal result of a decision.
type Outcome string

const (
	Approved    Outcome = "APPROVED"
	Denied      Outcome = "DENIED"
	NeedsReview Outcome = "NEEDS_REVIEW"
)

// Severity of a decision reason.
type Severity string

const (
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Reason explains a gate result in a form SDK consumers can switch on.
type Reason struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
}

// Attestation is a minimal, claim-scoped piece of evidence. Sensitive values
// stay in the vault; only the claim name, issuer and reference are recorded.
type Attestation struct {
	Kind        string
	TenantID    string
	Issuer      string
	Reference   string
	SubjectID   string
	CollectedAt time.Time
	ExpiresAt   time.Time // Zero means the attestation does not expire.
	Valid       bool
}

// Input is the evidence available for one decision.
type Input struct {
	TenantID  string
	SubjectID string
	Operation string
	Evidence  []Attestation
}

// Gate is one required control.
type Gate interface {
	Name() string
	Evaluate(ctx context.Context, in Input) (passed bool, reasons []Reason, err error)
}

// GateFunc adapts a function to Gate.
type GateFunc struct {
	NameValue string
	Fn        func(context.Context, Input) (bool, []Reason, error)
}

func (g GateFunc) Name() string { return g.NameValue }
func (g GateFunc) Evaluate(ctx context.Context, in Input) (bool, []Reason, error) {
	if g.Fn == nil {
		return false, nil, errors.New("decision gate has no verifier")
	}
	return g.Fn(ctx, in)
}

// GateResult records the outcome and reasons of one gate.
type GateResult struct {
	Gate    string   `json:"gate"`
	Passed  bool     `json:"passed"`
	Reasons []Reason `json:"reasons,omitempty"`
}

// Result is the complete, auditable decision.
type Result struct {
	Outcome     Outcome      `json:"outcome"`
	Operation   string       `json:"operation"`
	TenantID    string       `json:"tenant_id"`
	SubjectID   string       `json:"subject_id"`
	Gates       []GateResult `json:"gates"`
	Reasons     []Reason     `json:"reasons,omitempty"`
	EvaluatedAt time.Time    `json:"evaluated_at"`
}

// Passed returns true only when the decision was approved.
func (r Result) Passed() bool { return r.Outcome == Approved }

// Engine evaluates all gates. An empty engine denies (fail closed).
type Engine struct {
	gates []Gate
	now   func() time.Time
}

// safeGateName returns a gate's name, recovering from a panicking or
// typed-nil gate implementation instead of crashing the decision.
func safeGateName(gate Gate) (name string) {
	defer func() {
		if recover() != nil {
			name = ""
		}
	}()
	if gate == nil || reflect.ValueOf(gate).Kind() == reflect.Pointer && reflect.ValueOf(gate).IsNil() {
		return ""
	}
	return gate.Name()
}

// safeEvaluate runs a gate converting any panic into an error so Decide
// stays fail-closed (deny) instead of crashing the caller.
func safeEvaluate(ctx context.Context, gate Gate, in Input) (passed bool, reasons []Reason, err error) {
	defer func() {
		if r := recover(); r != nil {
			passed, reasons, err = false, nil, errors.New("decision gate panicked")
		}
	}()
	return gate.Evaluate(ctx, in)
}

// New creates an engine. Gate names must be unique so results are unambiguous.
func New(gates ...Gate) (*Engine, error) {
	seen := make(map[string]bool, len(gates))
	for _, gate := range gates {
		name := safeGateName(gate)
		if name == "" {
			return nil, errors.New("decision gate requires a name")
		}
		if seen[name] {
			return nil, errors.New("duplicate decision gate: " + name)
		}
		seen[name] = true
	}
	return &Engine{gates: append([]Gate(nil), gates...), now: time.Now}, nil
}

// Decide runs every gate. A gate error or a failed gate denies the operation.
func (e *Engine) Decide(ctx context.Context, in Input) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now
	if e != nil && e.now != nil {
		now = e.now
	}
	result := Result{
		Outcome:     Denied,
		Operation:   in.Operation,
		TenantID:    in.TenantID,
		SubjectID:   in.SubjectID,
		Gates:       []GateResult{},
		EvaluatedAt: now().UTC(),
	}
	if e == nil || len(e.gates) == 0 {
		result.Reasons = []Reason{{Code: "NO_GATES", Severity: SeverityCritical, Message: "no decision gates are configured"}}
		return result
	}
	allPassed := true
	for _, gate := range e.gates {
		if ctx.Err() != nil {
			result.Reasons = append(result.Reasons, Reason{
				Code: "DECISION_CANCELLED", Severity: SeverityHigh, Message: "decision was cancelled",
			})
			return result
		}
		gateName := safeGateName(gate)
		passed, reasons, err := safeEvaluate(ctx, gate, in)
		if err != nil {
			passed = false
			reasons = []Reason{{
				Code: "GATE_ERROR", Severity: SeverityCritical,
				Message: gateName + " could not evaluate evidence",
			}}
		}
		if !passed && len(reasons) == 0 {
			reasons = []Reason{{Code: "GATE_FAILED", Severity: SeverityHigh, Message: gateName + " did not pass"}}
		}
		// A CRITICAL reason is a denial signal even if a buggy gate returned
		// passed=true alongside it; the bool alone must never approve.
		for _, r := range reasons {
			if r.Severity == SeverityCritical {
				passed = false
			}
		}
		result.Gates = append(result.Gates, GateResult{Gate: gateName, Passed: passed, Reasons: reasons})
		result.Reasons = append(result.Reasons, reasons...)
		if !passed {
			allPassed = false
		}
	}
	if ctx.Err() != nil {
		result.Reasons = append(result.Reasons, Reason{
			Code: "DECISION_CANCELLED", Severity: SeverityHigh, Message: "decision was cancelled",
		})
	} else if allPassed {
		result.Outcome = Approved
	}
	return result
}

// EvidenceGate requires named, valid, unexpired attestations for the subject.
type EvidenceGate struct {
	name     string
	required []string
	now      func() time.Time
}

// NewEvidenceGate creates a gate that requires all listed evidence kinds.
func NewEvidenceGate(name string, required ...string) (*EvidenceGate, error) {
	name = strings.TrimSpace(name)
	kinds := make([]string, 0, len(required))
	seen := make(map[string]bool, len(required))
	for _, kind := range required {
		kind = strings.TrimSpace(kind)
		if kind == "" {
			return nil, errors.New("evidence gate required kinds must not be empty")
		}
		if !seen[kind] {
			seen[kind] = true
			kinds = append(kinds, kind)
		}
	}
	if name == "" || len(kinds) == 0 {
		return nil, errors.New("evidence gate requires a name and at least one kind")
	}
	return &EvidenceGate{name: name, required: kinds, now: time.Now}, nil
}

// Name implements Gate.
func (g *EvidenceGate) Name() string {
	if g == nil {
		return ""
	}
	return g.name
}

// Evaluate implements Gate.
func (g *EvidenceGate) Evaluate(_ context.Context, in Input) (bool, []Reason, error) {
	if g == nil || len(g.required) == 0 {
		// A zero-value EvidenceGate must deny, never approve-by-omission.
		return false, []Reason{{Code: "GATE_NOT_CONFIGURED", Severity: SeverityCritical, Message: "evidence gate is not configured"}}, nil
	}
	if strings.TrimSpace(in.TenantID) == "" || strings.TrimSpace(in.SubjectID) == "" {
		return false, []Reason{{Code: "MISSING_IDENTITY", Severity: SeverityCritical,
			Message: "tenant and subject must be bound"}}, nil
	}
	nowFn := g.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	var reasons []Reason
	for _, kind := range g.required {
		var rejected []Reason
		matched := false
		for _, att := range in.Evidence {
			if att.Kind != kind {
				continue
			}
			switch {
			case att.TenantID != in.TenantID:
				rejected = append(rejected, Reason{Code: "EVIDENCE_TENANT_MISMATCH", Severity: SeverityCritical,
					Message: kind + " is not bound to this tenant"})
			case att.SubjectID != in.SubjectID:
				rejected = append(rejected, Reason{Code: "EVIDENCE_SUBJECT_MISMATCH", Severity: SeverityCritical,
					Message: kind + " is not bound to this subject"})
			case !att.Valid || strings.TrimSpace(att.Issuer) == "" || strings.TrimSpace(att.Reference) == "" || att.CollectedAt.IsZero() || att.CollectedAt.After(now):
				rejected = append(rejected, Reason{Code: "EVIDENCE_INVALID", Severity: SeverityHigh,
					Message: kind + " has invalid evidence metadata"})
			case !att.ExpiresAt.IsZero() && !now.Before(att.ExpiresAt):
				rejected = append(rejected, Reason{Code: "EVIDENCE_EXPIRED", Severity: SeverityHigh,
					Message: kind + " expired"})
			default:
				matched = true
			}
			if matched {
				break
			}
		}
		if !matched {
			if len(rejected) == 0 {
				rejected = []Reason{{Code: "EVIDENCE_MISSING", Severity: SeverityHigh, Message: kind + " was not supplied"}}
			}
			reasons = append(reasons, rejected...)
		}
	}
	return len(reasons) == 0, reasons, nil
}
