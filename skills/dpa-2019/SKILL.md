# DPA 2019 / ODPC workflow skill

## Trigger
Use when changing consent, DSAR, breach, transfer, retention, redaction, e-signing or audit behaviour.

## Workflow
1. Read `docs/odpc-kenya-dpa.md` and the relevant section of `docs/architecture.md`.
2. Bind tenant and actor at the API boundary; never trust caller-supplied tenant IDs.
3. Redact PII before hashing or writing audit evidence. Use `redaction.Tokenize` only for outbound calls that need restoration.
4. Add a machine-readable rule result (`decision/`) and an audit event with before/after evidence.
5. Add misuse tests, a happy-path test, and a concurrency test for new stores.
6. Run `go test ./...`, `go test -race ./...`, and `go run ./cmd/migrationguard migrations store/sql`.
7. Update `docs/audit-checklists/RELEASE_GATE.md` if a new invariant was introduced.

## References
- `docs/odpc-kenya-dpa.md`, `docs/architecture.md`, `docs/security.md`
- `docs/DESIGN-DOC-TEMPLATE.md`, `docs/audit-checklists/RELEASE_GATE.md`
- `decision/decision.go`, `redaction/tokenize.go`, `outbox/worker.go`
