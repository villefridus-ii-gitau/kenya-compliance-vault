# Security and production deployment

## Authenticate HTTP requests

Mount the API with `RequireIdentity: true` and wrap it in middleware that
authenticates the caller and authorizes the operation. Bind the tenant and
actor from the authenticated principal with `cv.WithIdentity`.

```go
mux := http.NewServeMux()
_, err := cv.Mount(mux, v, cv.MountOptions{
    Prefix: "/api/compliance",
    RequireIdentity: true,
})
if err != nil {
    return err
}

handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    // Implement authorize in the host application. Check action and record
    // permissions as well as tenant membership.
    tenantID, actorID, allowed := authorize(r)
    if !allowed {
        http.Error(w, "access denied", http.StatusForbidden)
        return
    }
    mux.ServeHTTP(w, r.WithContext(cv.WithIdentity(r.Context(), tenantID, actorID)))
})
```

Use the wrapped handler as the integration entry point. Protected routes
return `401` without a valid identity and `403` when a request supplies a
different tenant. Trusted actor IDs take precedence over caller-supplied IDs.
The mount exposes health, the route catalogue, the UI, and HMAC-authenticated
webhooks to the surrounding host policy.

- Serve the API and signing pages over HTTPS. Configure HTTP timeouts,
  request concurrency and rate limits at the gateway.
- Apply CSRF protection when a browser authenticates with cookies. Authorize
  document downloads, portability exports, signing-token issuance, and
  administrative operations individually.
- The CLI listens on `127.0.0.1:8090` by default. Use an authenticated gateway
  for remote clients and restrict access to the listener. Non-loopback
  listeners require `--allow-remote`.

## Persist keys and data

- Load a 32-byte AES key and an Ed25519 private key from your secret manager.
  `Config.BlobDir` requires an explicit AES key. `Config.SigningPrivKey` can
  be supplied on its own and the engine derives the public key. Keep both
  keys available after restart and in your recovery procedure.
- Back up the SQL data and encrypted blobs together and practise restoring
  both. The SQL records contain document and signer metadata, consent evidence,
  and audit fields. Apply database and backup encryption and limit access to
  those records.
- Built-in vault blobs use AES-256-GCM with random nonces and a plaintext SHA-256
  digest. Local storage writes the digest and encrypted bytes in one file.
  Reads support files with legacy `.sha256` sidecars. Treat
  `storage.ErrBlobTampered` as an integrity incident.
- Rotate the AES key through a controlled re-encryption of existing blobs.
  Verification of old seals requires the public key used to create them.
  Preserve the signing key material and verify old seals before changing keys.
- Run migrations with a schema-owner account and use a restricted runtime role
  where possible. An upgrade on MySQL or MariaDB converts the audit tenant
  column and outbox tenant and idempotency columns to byte-exact identifiers.
  The migration also normalizes timestamps already stored in the outbox and
  adds a lease index. Stop old outbox writers and workers before running
  `migrate`, then restart them on the upgraded version. Allow a maintenance
  window for large databases.

## Protect signing and webhooks

- Treat signer tokens as bearer credentials. `SendEnvelope` returns plaintext
  tokens once and sets a seven-day expiry when the draft has no explicit
  deadline. Deliver them over HTTPS, use short expiry for sensitive workflows,
  and keep tokens out of logs and analytics. The signer application controls
  delivery and access to the document.
- For `otp`, `pin`, or `biometric`, supply `Config.VerifySigner` and validate
  the proof against the exact tenant, envelope, signer and method. Treat
  verification data as sensitive and apply retry and replay controls at the
  verifier. If the workflow runs in parallel, account for HTTP `409` when a
  competing signer commits first.
- `VerifySeal` validates the document, signing transcript, and signature
  against the engine's trusted public key. The host application assesses the
  signer identity, control of signature creation, and the applicable legal
  requirements. [KICA sections 83O–83P](https://new.kenyalaw.org/akn/ke/act/1998/2/eng%402017-05-04/source)
- Configure `SignuDocConfig.BaseURL` from trusted configuration and set
  `WebhookSecret` to a high-entropy secret. The webhook verifies the raw body
  with HMAC-SHA256. Keep the body and signature out of logs, and use network
  restrictions and replay controls appropriate to your provider. An ambiguous
  external envelope ID returns a conflict.

## Verify integration evidence and scope reversible data

Configure `MountOptions.ResolveTransferEvidence` when an evidence gate
depends on external records. Use request references to find the records and
verify their issuer, tenant, subject, applicability and freshness. Return an
attestation only after the host has verified it. The evidence gate checks the
tenant and subject on every required kind. A resolver outage returns
`503 EVIDENCE_UNAVAILABLE` and the transfer is left unevaluated.

Reversible tokenization always requires a trusted `WithIdentity` context.
Use one operation ID per outbound request and keep the handle in the
originating application. Send the tokenized text to the recipient. Mappings
are encrypted in process memory, expire after the configured TTL, and can be
used once. A restart discards them. Route restoration back to the process
that issued the handle and call `Tokenizer.Purge` periodically on long-running
instances. Text outside the identifier patterns may still contain sensitive
information.

## Verify tenant data and audit continuity

Item lookups match tenant IDs exactly. The empty ID can address legacy
empty-tenant data through Go. An empty `store.Filter.TenantID` in a list is a
cross-tenant query unless `ExactTenant` is set. Use explicit tenant filters in
the host application. The HTTP API requires a tenant on scoped endpoints.

The audit logger redacts sensitive keys and common Kenyan identifiers in
`Details`. Keep unnecessary personal data out of actor fields, opaque
identifiers, metadata and free text. Mutation events are recorded after the
main write and audit failures are logged as `compliance audit write failed`.
Monitor these messages alongside application and database metrics.

Run `Audit.VerifyChain(ctx, tenantID)` regularly. Save the verified sequence
count and head hash in an independently protected system and check later
verifications against that checkpoint. This adds detection of tail truncation
and rewrites that could otherwise leave the retained chain internally
consistent. Put the audit store under separate permissions if you need
append-only retention.

Exercise the verification suite against disposable data or use
`POST /v1/verify/run` for an isolated in-memory check. Monitor the readiness
findings, blob integrity failures and seal verification failures in
production.
