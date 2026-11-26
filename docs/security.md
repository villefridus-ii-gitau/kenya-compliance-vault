# Security and production checklist

This page explains how to deploy the library safely. It assumes you have read
[Getting started](getting-started.md) and [Architecture](architecture.md).

## 1. There is no built-in authentication

The HTTP server (`api.Server`) has **no authentication or authorisation**. Any
caller who can reach it can upload documents, grant consent, sign envelopes and
read audit entries. Before exposing it:

- Put it behind your own auth middleware, API gateway or reverse proxy.
- Terminate TLS in front of it (always use HTTPS for signing links).
- Restrict network access to trusted services where possible.
- Add rate limiting at the proxy; the library only limits body size.

`Mount(mux, v, MountOptions{Prefix: "/api/compliance"})` lets you mount the
handlers inside an already-authenticated router.

## 2. Encryption keys

- `Config.EncryptionKey` must be exactly 32 bytes. If omitted, a random key is
  generated **per process**; restarting loses access to all blobs.
- Load the key from a secret manager or KMS at startup. Do not commit it or log
  it. Keep a secure backup: losing it makes documents unrecoverable.
- Key rotation requires re-encrypting blobs (read with the old key, write with
  the new one); the library does not rotate automatically.
- Blobs are AES-256-GCM with a fresh random nonce each time, plus a plaintext
  SHA-256 sidecar checked on every read. A mismatch returns
  `storage.ErrBlobTampered`.

## 3. Signing keys and seals

- Supply an Ed25519 key pair via `SigningPrivKey`/`SigningPubKey`, or supply only
  the private key and let the library derive the public key.
- A malformed key or a public key that does not match the private key is
  rejected at `vault.New` so seals cannot be created with unusable keys.
- Keep the private key secret and stable. `VerifySeal` uses the engine's public
  key; replacing the key makes previously created seals unverifiable.
- The seal covers the document hash and a transcript of signer records. Any
  post-signing change to the document or signer data is detected.

## 4. Signing tokens and links

- `SendEnvelope` returns plaintext tokens **once**. Store them only as long as
  needed to deliver the link, in an encrypted/access-controlled store.
- A token is a bearer credential: possession allows signing as that signer.
  Use HTTPS, short `expires_days`, and never put tokens in logs, analytics or
  long-lived URLs in email subject lines.
- For stronger sole control use `otp`, `pin` or `biometric`; `Sign` then requires
  `verification_code`. The library does not deliver that code — your app must.
- Use `sequential` routing when ordering matters. `parallel` allows all signers
  to sign at any time.
- The library does not send email/SMS or host the signer page. Your
  recipient-facing page should apply your own authentication before accepting a
  token wherever possible.

## 5. Webhooks

- Configure `SignuDocConfig.WebhookSecret`. With no secret, webhooks return
  `503` and cannot change envelope state (fail-closed).
- Verify against the **exact raw body bytes**; the SDK/CLI helpers accept raw
  hex, `sha256=<hex>`, `SHA256=<hex>` and `sha256:<hex>` header forms.
- Restrict the webhook source at your proxy (IP allow-list) and use HTTPS.
- HMAC proves authenticity, not freshness. If replay is a concern for your
  workflow, deduplicate by event ID/envelope state in your own layer.
- Unknown events, unknown signer IDs and bad signatures are rejected.

## 6. Tenant isolation and data access

- Always set `tenant_id`. When it is empty, `Get*` calls skip the tenant filter
  and list calls return all tenants — acceptable only for single-tenant demos.
- Use a distinct tenant per customer/department; the audit chain, consent
  checks, readiness and DSAR deadlines are all scoped to it.
- Use a `TablePrefix` or dedicated schema in shared databases so compliance
  tables cannot collide with application tables.
- Consider `AuditDBDSN`/`SplitStore` so the audit log lives in an append-only or
  WORM database. Deleting or reordering audit rows breaks the chain and is
  detected by `VerifyChain`.

## 7. Redaction limitations

- Audit `Details` are redacted before hashing and storage. Patterns cover
  Kenyan phones, emails, KRA PINs, 8-digit national IDs and many sensitive keys
  (with spelling variants), but no redactor is exhaustive.
- Document `Metadata`, envelope `Metadata`, titles and descriptions are stored
  as supplied. Avoid putting unnecessary PII in them, or redact before passing.
- Do not rely on redaction as a substitute for access control or encryption.

## 8. Input and transport limits

- HTTP bodies are capped at 32 MiB (`MaxRequestBodyBytes`) and direct uploads at
  32 MiB (`MaxDocumentBytes`/`storage.MaxBlobBytes`).
- Malformed JSON with trailing data is rejected; invalid `days` values, wildcard
  mount prefixes and stray CLI arguments are refused.
- SDKs validate base URLs, identifiers, enum values, document sizes and URL path
  escaping locally. Configure `SignuDocConfig.BaseURL` from trusted config — an
  attacker-controlled URL could turn dispatch into SSRF.

## 9. Monitoring and verification

- Run `v.Audit.VerifyChain(ctx, tenantID)` on a schedule and alert on
  `valid: false`.
- Run `v.Readiness.Check(ctx, tenantID)` or CLI `compliance-check` regularly;
  exit code `2` means non-compliant.
- Run the CLI `verify` suite after deployments to check the full pipeline
  (health, consent guard, upload, KICA exclusion, signing, seal, transfer,
  audit chain, readiness).
- Monitor seal verification failures and blob integrity failures as security
  events.

## 10. Production checklist

- [ ] Persistent 32-byte `EncryptionKey` from a secret manager, with backup.
- [ ] Ed25519 signing key pair stored securely; public key kept stable.
- [ ] Dedicated or prefixed compliance tables; migrations run deliberately.
- [ ] `AutoMigrate` decided (on for simple deployments, off for managed schema).
- [ ] `BlobDir` on durable storage with restrictive filesystem permissions.
- [ ] `WebhookSecret` configured if SignuDoc is used; webhook source restricted.
- [ ] Authentication/TLS in front of the HTTP API.
- [ ] Meaningful `tenant_id` and `actor_id` on every operation.
- [ ] Document classification set correctly (especially `sensitive_health`).
- [ ] Expiry/retention policies and legal-hold procedures defined.
- [ ] Scheduled audit-chain verification and readiness checks.
- [ ] Signing-token delivery built with short-lived, HTTPS-only links.
- [ ] Full test suite passing in CI (`go vet`, race tests, TS and Python suites).
