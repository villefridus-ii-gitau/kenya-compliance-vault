# Release audit checklist — kenya-compliance-vault

Use the same failure-mode question format as a security audit checklist.
Each item is a question whose answer must be demonstrated, not assumed.
Add a "Red flag — `<symbol>`" annotation when a concrete code symbol is involved.

## Correctness and idempotency

- [ ] Can the same request key be replayed without a duplicate write?
- [ ] Does a reused key with a different body return a conflict, not the old result?
- [ ] Can two replicas both execute the same logical operation?
- [ ] Are provider declines classified separately from provider outages?

## Tenancy and authorization

- [ ] Can actor A read or mutate tenant B's records through any endpoint?
- [ ] Is the tenant/actor identity bound at the API boundary and in the audit event?
- [ ] Are one-time configuration functions both one-shot *and* authorized?

## Audit and evidence

- [ ] Is PII redacted before it is hashed into the audit chain?
- [ ] Is the chain verified independently, including the trusted head?
- [ ] Are external decisions stored with rule/version, issuer, time and evidence reference?
- [ ] Can an audit entry be updated or deleted by application code?

## Money and thresholds (where applicable)

- [ ] Are amounts stored in integer minor units or exact decimals?
- [ ] Is the debit/credit or before/after invariant enforced at construction?
- [ ] Are row locks acquired in a deterministic order?

## External calls and webhooks

- [ ] Are webhook signatures verified over the raw body before unmarshalling?
- [ ] Is a missing provider config an explicit failure rather than a silent pass?
- [ ] Are timeouts, response-size limits and circuit breakers in place?

## Deployment

- [ ] Are migrations versioned and destructive DDL gated in CI?
- [ ] Are secrets external, rotated, and absent from the repository?
- [ ] Is there a CHANGEME list for regulator endpoints, keys and tenant IDs?

Record the reviewer, date and commit SHA when signing off a release.
