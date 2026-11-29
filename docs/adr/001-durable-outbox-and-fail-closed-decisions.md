# ADR-001: Durable outbox and fail-closed decisions

## Status
Accepted.

## Context
Compliance state changes must survive crashes, and external side effects must
not be silently skipped. A missing verifier or provider previously had no
single, machine-readable failure shape.

## Decision
- Write state changes and outbox jobs in one SQL transaction via `store.EnqueueTx`.
- Drain jobs with bounded retries (`attempts²`), dead-lettering and lease reaping.
- Model KYC/AML/transfer decisions as gates where every gate must pass;
  errors and missing evidence deny with a reason code.
- Keep one-way redaction for audit evidence; use reversible tokenization only
  for outbound calls that need restoration.

## Consequences
Stores that cannot run transactions fail closed instead of accepting an
unsafe enqueue. The HTTP API exposes these controls through optional
`MountOptions`, so existing embeddings are unchanged until configured.
