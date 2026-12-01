# HTTP API and CLI reference

This is the complete reference for the JSON API and the `kenya-compliance-vault`
command-line tool. Read [Concepts](concepts.md) first if a term is unfamiliar.

## Before you start

- In a host Go service, set `RequireIdentity: true` and bind tenant and actor
  IDs with `cv.WithIdentity` after authorization. The standalone CLI needs an
  authenticated gateway for remote clients. [Production deployment](security.md)
- All request bodies are limited to **32 MiB** (`MaxRequestBodyBytes`). A larger
  body returns `413` with `{"error":"request body too large"}`. JSON uploads
  fit slightly less than 24 MiB of binary data because of base64 and metadata.
  SignuDoc webhook bodies have a 1 MiB limit.
- Direct `UploadDocument` calls are limited to the same **32 MiB**
  (`MaxDocumentBytes`); oversized input returns `ErrDocumentTooLarge`.
- Errors are JSON objects: `{"error":"message"}`. A `404` for an unknown path
  also includes `available_routes_endpoint` and, when the path is close to a
  real one, a `suggestion`.
- All examples below assume the server is mounted at `/` (default). If you used
  `Mount(mux, v, MountOptions{Prefix: "/api/compliance"})`, prepend that prefix.
- `tenant_id` is supplied as a query parameter on GET requests and in the JSON
  body on POST requests unless middleware supplies the identity. A supplied
  tenant must match the bound identity. Collection lists take `limit` (default
  100, max 500) and `offset` (default 0).

## Starting the server

```bash
go build -o bin/kenya-compliance-vault ./cli
./bin/kenya-compliance-vault serve --db-dialect memory
curl http://127.0.0.1:8090/health
curl 'http://127.0.0.1:8090/v1/routes?category=esign'
```

In Go:

```go
_, err := cv.Mount(mux, v, cv.MountOptions{
    Prefix: "/api/compliance", RequireIdentity: true,
})
```

---

## Endpoint reference

### General

| Method | Path | Query / body | Response |
|---|---|---|---|
| `GET` | `/health` | – | `200 {"status":"ok","service":"kenya-compliance-vault","store":"..."}` |
| `GET` | `/v1/routes` | `category` (see below) | `200 {"routes":[...]}`; `400` unknown category |
| `GET` | `/v1/compliance/readiness` | `tenant_id` | `200` readiness report; `500` on store error |
| `GET` | `/ui/` | – | Embedded Compliance Studio HTML |
| any | unknown path | – | `404 {"error":..., "available_routes_endpoint":"/v1/routes", "suggestion":...}` |

`category` accepts `all` (default), `vault`, `esign`, `consent`, `dsar`, `breach`,
`transfer`, `retention`, `audit`, plus aliases such as `E-Sign`, `e_sign`,
`signature`, `dsars` and `audits`. A misspelling returns a "did you mean" hint.

A readiness report contains `tenant_id`, `generated_at`, `compliant`, `score`,
`audit_chain_valid`, `audit_entry_count`, `overdue_dsars`,
`unnotified_breaches`, `overdue_breaches_72h`, `expired_licenses`,
`expiring_licenses`, `documents_due_disposal`, `blocked_transfers` and
`findings` (each with `severity`, `code`, `reference`, `message`).

### Documents

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/documents` | List metadata. Query: `tenant_id`, `owner_id`, `category` |
| `POST` | `/v1/documents` | Upload a document (see below) |
| `GET` | `/v1/documents/{id}` | Download. Query: `tenant_id`, `actor_id` |
| `POST` | `/v1/documents/{id}/legal-hold` | Body: `tenant_id`, `reason`, `actor_id` |
| `POST` | `/v1/documents/{id}/dispose` | Body: `tenant_id`, `actor_id` |

Upload body (JSON):

```json
{
  "tenant_id": "gck",
  "owner_id": "patient-1",
  "category": "consent_form",
  "file_name": "care.pdf",
  "content_type": "application/pdf",
  "data_base64": "JVBERi0xLjQg...",
  "classification": "sensitive_health",
  "retention_days": 365,
  "actor_id": "admin",
  "metadata": {"visit": "2026-01-12"}
}
```

You can send `content` (plain text) instead of `data_base64`, or use
`multipart/form-data` with a `file` part and form fields `tenant_id`,
`owner_id`, `category`, `classification`.

Response `201` with document metadata. `400` for missing filename/data, invalid
classification, negative retention or bad base64; `413` for too-large input.
Download returns `200 {"document":{...},"data_base64":"..."}`, `404` if missing,
`409` if the blob fails integrity verification, or an error if disposed.
Legal hold returns `200` or `404`. Dispose returns `200`, `400`, or `409` with
`ErrLegalHoldActive`.

### E-signatures

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/envelopes` | List. Query: `tenant_id`, `status` |
| `POST` | `/v1/envelopes` | Create draft envelope |
| `GET` | `/v1/envelopes/{id}` | Get envelope. Query: `tenant_id` |
| `POST` | `/v1/envelopes/{id}/send` | Issue tokens. Body: `tenant_id`, `actor_id` |
| `POST` | `/v1/envelopes/{id}/sign` | Submit signature |
| `POST` | `/v1/envelopes/{id}/decline` | Body: `tenant_id`, `signer_id`, `token`, `reason` |
| `GET` | `/v1/envelopes/{id}/certificate` | Envelope evidence and seal verification result |
| `GET` | `/v1/envelopes/{id}/verify` | Re-verify the seal |
| `POST` | `/v1/webhooks/signudoc` | Signed SignuDoc webhook |

See [E-signatures & SignuDoc](esign-signudoc.md) for full payloads, status codes
and the token workflow.

With an outbox configured, a successful delivery includes `outbox_job_id`.
A replay returns the original ID. Standard Webhooks use the signed delivery
ID as the idempotency key. Reusing that ID with different content returns
`409`. Legacy HMAC deliveries deduplicate by the exact body. An unavailable
outbox returns `503` and the envelope transition is rolled back.

### Consent

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/consents` | List. Query: `tenant_id`, `subject_id`, `purpose`, `status` |
| `POST` | `/v1/consents` | Grant consent |
| `GET` | `/v1/consents/check` | Query: `tenant_id`, `subject_id`, `purpose` → `{"valid":true/false,"consent":...}` |
| `POST` | `/v1/consents/{id}/withdraw` | Body: `tenant_id`, `actor_id` |

Grant body:

```json
{
  "tenant_id": "gck", "subject_id": "patient-1", "subject_type": "patient",
  "is_minor": false, "purpose": "home_care", "lawful_basis": "consent",
  "policy_version": "v3", "scope": ["nursing"], "expires_in_days": 365,
  "proof_ip": "203.0.113.4", "proof_method": "explicit_affirmative",
  "actor_id": "admin"
}
```

Consent with `is_minor: true` or `subject_type: "child"` requires
`guardian_id`, `guardian_name` and `guardian_relation` (`422` otherwise).
Unknown `subject_type`, `lawful_basis` or `proof_method`
returns a "did you mean" error. Success: `201`.

### DSAR

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/dsar` | List. Query: `tenant_id`, `subject_id`, `status` |
| `POST` | `/v1/dsar` | Submit request |
| `POST` | `/v1/dsar/{id}/complete` | Body: `tenant_id`, `summary`, `export_payload`, `actor_id` |
| `GET` | `/v1/dsar/portability` | Query: `tenant_id`, `subject_id` → machine-readable JSON package |

Submit body: `{"tenant_id":"gck","subject_id":"patient-1","right_type":"access","details":"..."}`.
Rights: `access`, `rectification`, `erasure`, `objection`, `restriction`,
`portability` (aliases like `delete`, `rectify` and `ACCESS` are accepted).
Fulfillment deadlines are 7 days for access, 30 days for portability,
and 14 days for the other rights. A portability export requires a nonempty
`subject_id` (`400` otherwise). [DSAR workflow](odpc-kenya-dpa.md#2-dsar-rights)

### Breaches

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/breaches` | List. Query: `tenant_id`, `status` |
| `POST` | `/v1/breaches` | Report breach |
| `POST` | `/v1/breaches/{id}/notify-odpc` | Body: `tenant_id`, `actor_id` |
| `GET` | `/v1/breaches/{id}/odpc-notice` | Generate §43 notice |

Report body:

```json
{
  "tenant_id": "gck", "title": "Misdirected email", "description": "...",
  "reported_by_role": "processor", "data_categories": ["health"],
  "sensitive_data": true, "affected_count": 12, "risk_level": "high",
  "discovered_at": "2026-01-12T09:00:00Z", "actor_id": "admin"
}
```

`reported_by_role` accepts `controller`/`processor` aliases; `risk_level`
accepts `low`/`medium`/`high`/`critical` plus `moderate`/`severe`. Deadlines
`processor_notify_by` (+48h) and `odpc_notify_by` (+72h) are computed from
`discovered_at`. Success: `201`; invalid input: `422`.

### Transfers

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/transfers` | List. Query: `tenant_id` |
| `POST` | `/v1/transfers/evaluate` | Evaluate and record |

Body:

```json
{
  "tenant_id": "gck", "source_country": "KE", "destination_country": "US",
  "recipient_name": "Cloud Vendor", "subject_id": "patient-1",
  "sensitive_data": true, "mechanism": "scc", "dpia_id": "dpia-7",
  "consent_id": "con_1", "safeguards_reference": "confirmed-safeguards-7",
  "actor_id": "admin"
}
```

Mechanisms: `adequate_safeguards`, `standard_contractual_clauses` (`scc`),
`binding_corporate_rules` (`bcr`), `explicit_consent`, `contract_necessity`,
`public_interest`, `legal_claims`, `domestic`. An approved transfer returns
`200`; a blocked one returns `422` with
`{"error":"...","transfer":{...approved:false,rejection_reason:"..."}}`.
For sensitive outbound transfers, supply a confirmed safeguards reference
and a consent ID for the named subject. For `explicit_consent`, supply the
subject and active consent ID for any outbound transfer. Blocked decisions are
stored with their reason. [Transfer workflow](odpc-kenya-dpa.md#4-cross-border-transfers-dpa-4849)

When `MountOptions.DecisionEngine` is configured, its result is returned as
`decision`. A denial returns `422` before the transfer record is written.
Successful evaluations return `{"transfer":{...},"decision":{...}}`.
`ResolveTransferEvidence` supplies verified attestations for the authenticated
tenant and subject. The submitted `consent_id`, `dpia_id` and
`safeguards_reference` are lookup references. A resolver error returns
`503` with code `EVIDENCE_UNAVAILABLE`.

### Retention and licences

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/retention/policies` | List policies. Query: `tenant_id` |
| `POST` | `/v1/retention/policies` | Register policy |
| `GET` | `/v1/retention/due` | Query: `tenant_id` → documents past `retain_until` |
| `GET` | `/v1/licenses` | List licences. Query: `tenant_id` |
| `POST` | `/v1/licenses` | Register licence |
| `GET` | `/v1/licenses/expiring` | Query: `tenant_id`, `days` (non-negative integer, default 30) |

Policy body: `{"name":"care records","category":"consent_form","retention_days":365,"disposal_action":"delete","statutory_basis":"DPA §25"}`.
`disposal_action` accepts `delete`, `anonymize`, `archive` plus aliases
(`destroy`, `anonymise`, `retain`). Licence body requires `entity_id` and
`license_number`; expiry status is computed automatically. Success: `201`;
invalid input: `400`. A non-numeric `days` returns `400`.

### Audit and utilities

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/audit` | List redacted entries. Query: `tenant_id` |
| `GET` | `/v1/audit/verify` | Query: `tenant_id` → chain verification result |
| `POST` | `/v1/redact` | Body: `{"payload": <any JSON>, "text": "..."}` |
| `POST` | `/v1/verify/run` | Body: `{"tenant_id":"..."}` → verification report |

`POST /v1/redact` returns `redacted_payload` and/or `redacted_text`. `payload`
may be an object, array or scalar. `POST /v1/verify/run` runs the
end-to-end suite with a fresh in-memory vault. Both use `POST`.

With `MountOptions.Tokenizer`, send `{"tokenize":true,"operation_id":"op-1","text":"..."}`
to receive `tokenized_text`, `handle` and `tokens`. A response with an empty
handle has no substitutions to restore. Restore by sending
`{"restore":true,"operation_id":"op-1","handle":"...","text":"..."}` with the
same authenticated tenant and actor. Identity comes from `WithIdentity`.
Text is limited to 64 KiB before and after substitution, with up to 128
substitutions per tokenization. Expired, unknown and out-of-scope handles
return `403`. If the vault reaches its live mapping capacity, it returns `429`.

---

## CLI reference

### Commands and flags

| Command | Flags | Description |
|---|---|---|
| `routes` | `--category` | Print predefined routes as JSON |
| `migrate` | SQL flags | Create and upgrade compliance tables and indexes |
| `compliance-check` | SQL flags, `--tenant` | ODPC readiness report |
| `verify-audit` | SQL flags, `--tenant` | Verify audit hash chain |
| `verify-seal` | SQL flags, `--blob-dir`, `--tenant`, `--envelope` | Verify signing seal |
| `verify` | SQL flags, `--blob-dir`, `--base-url`, `--tenant`, `--json` | Run end-to-end suite |
| `serve` | SQL flags, `--addr`, `--allow-remote`, `--blob-dir`, `--auto-migrate` | Serve API and UI |

SQL flags are `--db-dialect`, `--db-dsn`, `--table-prefix`, and `--db-schema`.
The defaults are SQLite, `kcv_`, and the database's default schema.
`--db-dsn` takes precedence over `KCV_DB_DSN`. PostgreSQL and MySQL require a
DSN. With SQLite and no DSN, `serve` and `verify` use memory and `migrate`
uses `compliance.db`. Commands that inspect persisted data require the DSN.
The default address is `127.0.0.1:8090`. `verify-seal` uses `.vault-blobs`
by default and needs the original encryption key and signing seed. For a
SQLite in-memory DSN, use `serve --auto-migrate` to create the schema in the
running process.

Examples:

```bash
./bin/kenya-compliance-vault routes --category consent
./bin/kenya-compliance-vault migrate --db-dialect sqlite --db-dsn ./vault.db --table-prefix kcv_
./bin/kenya-compliance-vault verify --db-dialect memory --json
./bin/kenya-compliance-vault compliance-check --db-dialect sqlite --db-dsn ./vault.db --tenant gck
./bin/kenya-compliance-vault verify-audit --db-dialect sqlite --db-dsn ./vault.db --tenant gck
./bin/kenya-compliance-vault verify-seal --db-dialect sqlite --db-dsn ./vault.db --blob-dir .vault-blobs --tenant gck --envelope env_x
# Load KCV_ENCRYPTION_KEY_HEX and KCV_SIGNING_SEED_HEX before starting.
./bin/kenya-compliance-vault serve --db-dialect sqlite --db-dsn ./vault.db --blob-dir .vault-blobs
```

For persistent `serve`, load a 32-byte AES key as `KCV_ENCRYPTION_KEY_HEX`
and a 32-byte Ed25519 seed as `KCV_SIGNING_SEED_HEX`, each as 64 hex
characters. `KCV_SIGNING_KEY_ID` optionally labels the signing key. Run
`migrate` before serving or set `--auto-migrate`.

`verify --base-url` submits synthetic writes to the target service. Use a
disposable service or an isolated test tenant. For authenticated targets,
call the Go runner with `VerifyOptions.HTTPClient` configured for the host's
authentication.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Invalid flags/config, error, or unknown command |
| `2` | Compliance result failed: non-compliant report, invalid chain/seal, or failed verification suite |

### Flag validation (misuse is reported, not ignored)

- `--db-dialect` accepts canonical dialects plus aliases and common typos:
  `postgresql`/`pg`/`psql`/`postgress`/`postres`/`postgres_db`/`post_gres` →
  `postgres`; `maria`/`mariadb`/`my_sql`/`mysql_db` → `mysql`;
  `sqlite3`/`sqllite`/`sql_lite`/`sqlite_db` → `sqlite`.
  `memory` is a CLI option for ephemeral use.
  Unknown values exit `1` with a "did you mean" hint.
- `--category` aliases are described above.
- Stray positional arguments, blank `--tenant`, `--addr` or `--envelope` are rejected.
- `--db-dsn` with `--db-dialect memory` is rejected (it would be ignored).
- `migrate` refuses `--db-dialect memory` because memory cannot be migrated.
- Unknown flags are rejected by Go's flag parser.

Use `cv.NormalizeDialect(name)` in Go to apply the same provider rules
programmatically.

---

## Verification suite checks

`verify` (CLI) and `POST /v1/verify/run` perform these checks:

1. Health endpoint returns `200`.
2. A misspelled path (`/v1/consnt`) returns `404` suggesting `/v1/consents`.
3. Minor consent without guardian details is blocked.
4. Adult consent is granted.
5. A document is uploaded and encrypted.
6. A KICA §83B excluded document type is blocked.
7. An envelope is created, sent, signed and its Ed25519 seal verifies.
8. A sensitive cross-border transfer missing consent and safeguards evidence is blocked.
9. The audit chain is valid.
10. The ODPC readiness report says `compliant: true`.

A JSON report includes `passed`, `total`, `passed_count`, `failed_count`,
`store_info`, `tables` (for SQL stores) and per-check results.
