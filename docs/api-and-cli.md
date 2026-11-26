# HTTP API and CLI reference

This is the complete reference for the JSON API and the `kenya-compliance-vault`
command-line tool. Read [Concepts](concepts.md) first if a term is unfamiliar.

## Before you start

- The API has **no authentication**. Put it behind your own auth middleware or
  reverse proxy. Do not expose it directly to the internet.
- All request bodies are limited to **32 MiB** (`MaxRequestBodyBytes`). A larger
  body returns `413` with `{"error":"request body too large"}`.
- Direct `UploadDocument` calls are limited to the same **32 MiB**
  (`MaxDocumentBytes`); oversized input returns `ErrDocumentTooLarge`.
- Errors are JSON objects: `{"error":"message"}`. A `404` for an unknown path
  also includes `available_routes_endpoint` and, when the path is close to a
  real one, a `suggestion`.
- All examples below assume the server is mounted at `/` (default). If you used
  `Mount(mux, v, MountOptions{Prefix: "/api/compliance"})`, prepend that prefix.
- `tenant_id` is supplied as a query parameter on GET requests and in the JSON
  body on POST requests unless noted otherwise.

## Starting the server

```bash
go build -o bin/kenya-compliance-vault ./cli
./bin/kenya-compliance-vault serve --addr :8090 --db-dialect sqlite --db-dsn ./vault.db
curl http://localhost:8090/health
curl http://localhost:8090/v1/routes?category=esign
```

In Go:

```go
srv := api.NewServer(v)          // standalone handler
_, err := cv.Mount(mux, v, cv.MountOptions{Prefix: "/api/compliance"})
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
| `GET` | `/v1/envelopes/{id}/certificate` | KICA §83P certificate |
| `GET` | `/v1/envelopes/{id}/verify` | Re-verify the seal |
| `POST` | `/v1/webhooks/signudoc` | Signed SignuDoc webhook |

See [E-signatures & SignuDoc](esign-signudoc.md) for full payloads, status codes
and the token workflow.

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

Minor consent requires `guardian_id`, `guardian_name` and `guardian_relation`
(`422` otherwise). Unknown `subject_type`, `lawful_basis` or `proof_method`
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
Deadlines are computed automatically (7 days for access/objection, 14 for the
rest). Success: `201`; invalid right: `422` (or `400` from the API for a bad
value); unknown request ID: `404`.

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
  "consent_id": "con_1", "actor_id": "admin"
}
```

Mechanisms: `adequate_safeguards`, `standard_contractual_clauses` (`scc`),
`binding_corporate_rules` (`bcr`), `explicit_consent`, `contract_necessity`,
`public_interest`, `legal_claims`, `domestic`. An approved transfer returns
`200`; a blocked one returns `422` with
`{"error":"...","transfer":{...approved:false,rejection_reason:"..."}}`.
Sensitive transfers without DPIA/adequacy are blocked, and so is an unknown
mechanism (recorded for audit).

### Retention and licences

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/retention/policies` | Register policy |
| `GET` | `/v1/retention/due` | Query: `tenant_id` → documents past `retain_until` |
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
may be an object, array or scalar. `POST /v1/verify/run` runs the same
end-to-end suite as the CLI `verify` command. Both require `POST` (`405`
otherwise).

---

## CLI reference

### Commands and flags

| Command | Flags | Description |
|---|---|---|
| `routes` | `--category` | Print predefined routes as JSON |
| `migrate` | `--db-dialect`, `--db-dsn`, `--table-prefix`, `--db-schema` | Create compliance tables |
| `compliance-check` | `--db-dialect`, `--db-dsn`, `--table-prefix`, `--tenant` | ODPC readiness report |
| `verify-audit` | `--db-dialect`, `--db-dsn`, `--table-prefix`, `--tenant` | Verify audit hash chain |
| `verify-seal` | `--db-dialect`, `--db-dsn`, `--table-prefix`, `--blob-dir`, `--tenant`, `--envelope` | Verify KICA seal |
| `verify` | `--db-dialect`, `--db-dsn`, `--table-prefix`, `--blob-dir`, `--base-url`, `--tenant`, `--json` | Run end-to-end suite |
| `serve` | `--addr`, `--db-dialect`, `--db-dsn`, `--table-prefix`, `--db-schema`, `--blob-dir` | Serve API and UI |

Defaults: SQLite dialect, `kcv_` table prefix, `default` tenant, `:8090` address,
`.vault-blobs` blob dir for `verify-seal`. `--db-dsn` empty means in-memory.
`--base-url` empty for `verify` runs the checks in-process.

Examples:

```bash
./bin/kenya-compliance-vault routes --category consent
./bin/kenya-compliance-vault migrate --db-dialect sqlite --db-dsn ./vault.db --table-prefix kcv_
./bin/kenya-compliance-vault verify --db-dialect sqlite --db-dsn ./vault.db --tenant gck --json
./bin/kenya-compliance-vault compliance-check --db-dialect sqlite --db-dsn ./vault.db --tenant gck
./bin/kenya-compliance-vault verify-audit --db-dialect sqlite --db-dsn ./vault.db --tenant gck
./bin/kenya-compliance-vault verify-seal --db-dialect sqlite --db-dsn ./vault.db --blob-dir .vault-blobs --tenant gck --envelope env_x
./bin/kenya-compliance-vault serve --addr :8090 --db-dialect sqlite --db-dsn ./vault.db
```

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
  `sqlite3`/`sqllite`/`sql_lite`/`sqlite_db` → `sqlite`;
  `mssql`/`ms_sql`/`sql_server`/`sqlserverdb` → `sqlserver`;
  `ora`/`oracledb`/`oracle_db` → `oracle`. `memory` is a CLI-only option.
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
8. A sensitive cross-border transfer without a DPIA is blocked.
9. The audit chain is valid.
10. The ODPC readiness report says `compliant: true`.

A JSON report includes `passed`, `total`, `passed_count`, `failed_count`,
`store_info`, `tables` (for SQL stores) and per-check results.
