# Design document template — kenya-compliance-vault

Copy this file to `docs/designs/<feature>.md` for every non-trivial change.
Keep the sections in this order. "Out of scope", "Tradeoffs" and "Bottlenecks"
are mandatory: a design without them is not reviewable.

## 1. Use cases

- Primary actor and the trigger.
- Expected outcome and the observable success signal.
- Who is *not* allowed to perform this action.

## 2. Out of scope

State explicitly what this change does not do. Examples: no KYC adjudication,
no signing-link delivery, no regulatory filing, no cross-tenant writes.

## 3. Constraints and assumptions

- Regulatory or statutory constraint (cite the section, e.g. DPA 2019 s.32).
- Volume assumptions: requests/day, record counts, payload sizes.
- Dependencies assumed available (Postgres, Redis, provider APIs).

## 4. High-level design

```text
[client] -> [transport] -> [usecase] -> [store]
                  |              |
              [audit]      [external adapter]
```

## 5. Core components (one subsection per use case)

For each use case: inputs, validation, state transitions, persistence,
idempotency key, and the audit event emitted.

## 6. Failure and resilience

- What happens when the database, cache or external provider is unavailable?
- Which errors are business outcomes (never retried) and which are outages?
- Retry policy, backoff, dead-letter path, reconciliation job.
- Fail closed: a missing verifier or provider must produce a failed check.

## 7. Security and tenancy

- Tenant/actor binding at every entry point.
- PII redaction before logging and before hashing audit evidence.
- Reversible tokenization only for outbound calls that need restoration.
- Secret storage, rotation, and webhook signature checks.

## 8. Observability

Golden signals (latency, traffic, errors, saturation), audit-chain head checks,
and the alert that tells an operator the control is broken.

## 9. Tradeoffs

What was given up and why. Name the rejected alternative.

## 10. Bottlenecks and next three months

Known bottleneck, evidence for it, and the change that would remove it.
