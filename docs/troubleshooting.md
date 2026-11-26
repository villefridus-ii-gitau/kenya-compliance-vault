# Troubleshooting

Each row gives the error text you will actually see, the likely cause, and the
fix. Use `errors.Is(err, cv.Err...)` in Go where a sentinel is named.

## Configuration and startup

| Error / symptom | Cause | Fix |
|---|---|---|
| `invalid SQL dialect "mongo_db" (expected one of: postgres, mysql, sqlite, sqlserver, oracle) — did you mean ...` | Misspelled/unsupported provider | Use a canonical dialect or `cv.NormalizeDialect(name)` to validate config |
| `dsn is required for a dedicated SQL store (use ":memory:" ...)` | `Open` called with an empty DSN | Supply a DSN, or use `NewMemoryVault` / `":memory:"` |
| `nil *sql.DB` | `SharedSQLDB` is nil | Pass a real `*sql.DB` or omit it to use another mode |
| `invalid table prefix "..."` / `invalid schema name "..."` | Prefix/schema contains characters outside `[A-Za-z_][A-Za-z0-9_]*` | Use a safe identifier such as `kcv_` or `compliance` |
| `AES-256 key must be exactly 32 bytes` | Wrong `EncryptionKey` length | Supply 32 bytes or leave empty |
| `invalid Ed25519 signing key: ...` | Wrong key size or mismatched public/private pair | Use `GenerateSigningKeyPair`, or pass only the private key |
| `store backend is not configured` | `NewSplitStore`/`nosql.NewStore` received nil | Pass a real backend; nil is replaced by a stub that returns this error |
| `audit logger is not configured` | `NewLogger(nil)` used | Construct the logger with a store |
| `--db-dsn "..." is ignored with --db-dialect memory` | Contradictory CLI flags | Remove `--db-dsn` or choose a persistent dialect |
| `migrate requires a persistent --db-dialect` | `migrate --db-dialect memory` | Use sqlite/postgres/mysql |
| `unexpected argument(s): ...` | Stray CLI positional argument | Remove the extra argument |
| `--tenant must not be empty`, `--addr must not be empty`, `--envelope is required` | Blank required flag | Provide the value |
| `invalid mount prefix ...` | Prefix has `{}`, `?`, `*` or whitespace | Use a literal path like `/api/compliance` |

## Documents and blobs

| Error / symptom | Cause | Fix |
|---|---|---|
| `file_name and non-empty data are required` | Empty file name or data | Provide both |
| `invalid document classification` | Unknown classification | Use `public`/`internal`/`personal`/`sensitive_health` (aliases accepted) |
| `retention_days must not be negative` | Negative retention | Use a positive number or omit it |
| `document blob exceeds the maximum allowed size` | More than 32 MiB | Split the document or raise the limit in your own layer |
| `invalid empty blob key` | Direct `BlobStore.Put` with blank key | Supply a key |
| `document blob not found` | Missing blob or disposed document | Check the blob key/`disposed_at` |
| `document blob failed integrity verification` | Sidecar hash or GCM authentication failed | Treat as tampering; restore from backup |
| `record not found` | Unknown ID or wrong tenant | Check the ID and `tenant_id` |
| `document "..." has been disposed` | Download after disposal | Upload a new document |
| `document cannot be disposed while under active legal hold (reason: ...)` | Legal hold still active | Release the hold first |
| HTTP `413 request body too large` | Body over 32 MiB | Reduce the payload |
| HTTP `400 unexpected trailing JSON data` | Two JSON values in one request body | Send a single JSON object |

## Consent, DSAR, breach and transfer

| Error / symptom | Cause | Fix |
|---|---|---|
| `subject_id is required` / `purpose is required` / `policy_version is required` | Missing mandatory consent fields | Supply them |
| `Kenya DPA Section 33: minor consent requires guardian_id, guardian_name, and guardian_relation` | Minor consent without guardian proof | Add all three fields |
| `invalid DSAR right_type ... did you mean ...` | Misspelled right | Use an allowed right or alias |
| `rejection reason is required under ODPC regulations` | `Reject` called without reason | Provide a statutory justification |
| `breach title is required` / `affected_count must not be negative` | Invalid breach input | Fix the field |
| `invalid risk_level ...` | Unrecognized risk value | Use low/medium/high/critical |
| `destination_country is required` | Missing destination | Supply an ISO-like code |
| `cross-border transfer blocked under Kenya DPA Sections 48–49: ... DPIA ...` | Sensitive transfer without DPIA/adequacy | Supply `dpia_id` or change mechanism |
| `... requires a valid consent_id` | Explicit-consent mechanism without active consent | Grant consent and pass its ID |
| `unsupported or missing cross-border transfer mechanism` | Unknown mechanism (`telepathy`, etc.) | Use a documented mechanism |

## E-signatures

| Error / symptom | Cause | Fix |
|---|---|---|
| `document type is excluded from electronic signatures under KICA Section 83B` | Will, cheque, title deed, etc. | Use a non-excluded type or a wet-ink process |
| `envelopes support between 1 and 10 signers` | Wrong signer count | Use 1–10 signers |
| `title and document_id are required` | Missing envelope fields | Supply them |
| `signer[N] requires name and email` / `invalid email` | Bad signer details | Fix name/email |
| `duplicate signer id` | Two signers share an ID | Use unique IDs |
| `invalid routing_mode ...` | Misspelled routing mode | Use `sequential` or `parallel` (aliases accepted) |
| `invalid verification_method ...` | Misspelled verification method | Use link/otp/pin/biometric |
| `unsupported field type ...` | Bad field type | Use one of the eight documented types |
| `field ... references unknown signer_id` | Field points to a missing signer | Fix `signer_id` |
| `expires_days must not be negative` | Negative expiry | Omit or use a positive number |
| `envelope "..." has no signers and cannot be sent` | Empty signer list in stored envelope | Recreate the envelope correctly |
| `invalid or unauthorized signing token` | Wrong token, reused token, or not sent | Call `SendEnvelope`, use the exact token once |
| `signer cannot sign out of sequential order` | Earlier signer still pending | Let earlier signers sign, or use `parallel` |
| `KICA §83P sole-control verification (...) requires verification_code` | OTP/PIN/biometric without code | Supply `verification_code` |
| `required field "..." must be completed before signing` | Missing `field_values` | Provide values for all required fields |
| `signer "..." has already signed` | Duplicate sign attempt | No action needed; signing is complete for that signer |
| `envelope "..." has expired` | Past `expires_at` | Recreate with a longer expiry |
| `envelope is not sealed yet` | `VerifySeal` before completion | Wait for all signers |
| `document SHA-256 mismatch (document altered after sealing)` | Document bytes changed | Restore original document; never mutate sealed documents |
| `signing transcript SHA-256 mismatch (signer record tampered)` | Signer data changed | Restore the envelope; treat as tampering |
| `Ed25519 seal signature invalid` | Seal or signing key changed | Check key configuration; treat as tampering |

## SignuDoc webhooks and dispatch

| Error / symptom | Cause | Fix |
|---|---|---|
| `SignuDoc webhook secret is not configured; webhooks are disabled` (HTTP 503) | No `WebhookSecret` | Configure it |
| `invalid SignuDoc webhook HMAC-SHA256 signature` (HTTP 401) | Wrong secret or body changed in transit | Sign the exact raw bytes with the configured secret |
| `webhook missing envelope_id` | Malformed payload | Include the external envelope ID |
| `webhook references unknown signer_id ...` | Signer ID not in local envelope | Use the correct ID |
| `invalid webhook event ... did you mean ...` | Unknown/unsupported event | Use one of the four documented events |
| `SignuDoc BaseURL "..." must be an absolute http:// or https:// URL` | Relative or malformed URL | Supply a full `https://host` |
| `SignuDoc API HTTP ...` | Remote SignuDoc rejected the request | Check API key, endpoint and SignuDoc logs |

## SDK-specific errors

| Error / symptom | Cause | Fix |
|---|---|---|
| TypeScript `SDKValidationError` | Local payload/URL/enum validation failed | Read the message; it names the field and allowed values |
| Python `ValueError` from SDK helpers | Same local validation | Fix the argument before retrying |
| Python `RuntimeError: METHOD /path failed (422): ...` | Server rejected the request | Read the JSON body in the message |
| `content_base64 must be valid standard base64` | Wrong encoding (e.g. URL-safe) | Use standard base64 with padding |

## Still stuck?

1. Check the audit chain: `cv.VerifyAuditChain(ctx, v, tenantID)` or CLI
   `verify-audit`.
2. Run the end-to-end suite: CLI `verify` or `POST /v1/verify/run`. The failing
   check usually identifies the misconfigured layer.
3. Read [Concepts](concepts.md) for terminology and the relevant guide for the
   workflow: [Signing](esign-signudoc.md), [ODPC](odpc-kenya-dpa.md),
   [API](api-and-cli.md), [SDKs](sdks.md) or [Security](security.md).
