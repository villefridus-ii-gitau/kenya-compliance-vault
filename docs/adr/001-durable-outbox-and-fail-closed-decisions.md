# ADR-001: Durable outbox and fail-closed decisions

## Status
Accepted.

## Context
Compliance state changes must survive crashes, and external side effects must
not be silently skipped. A missing verifier or provider previously had no
single, machine-readable failure shape.

## Decision
- Write state changes and outbox jobs in one SQL transaction. SignuDoc
  delivery handling uses the primary transactional store and returns the
  original job ID on replay. Other producers can use `store.EnqueueTx`.
- Drain jobs with bounded retries, dead-lettering and lease reaping. Fence
  worker updates by the claimed attempt and lease deadline. Side effects
  use the job ID for idempotency.
- Model KYC/AML/transfer decisions as gates where every gate must pass;
  errors and missing evidence deny with a reason code. The HTTP integration
  obtains attestations from host-verified records bound to the tenant and subject.
- Keep one-way redaction for audit evidence; use reversible tokenization only
  for outbound calls that need restoration.

## Consequences
The HTTP API exposes these controls through `MountOptions`. Outbox
configuration requires a transactional primary store. Reversible tokenization
requires authenticated identity for both issuance and restoration.
