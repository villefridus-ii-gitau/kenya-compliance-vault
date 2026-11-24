# CLI & HTTP REST API Reference

## CLI (`kenya-compliance-vault`)

| Command | Description |
|---|---|
| `routes [--category all\|vault\|esign\|consent\|dsar\|breach\|transfer\|retention\|audit]` | Print predefined HTTP routes and statutory references. |
| `migrate --db-dialect sqlite\|postgres\|mysql --db-dsn <dsn> [--table-prefix kcv_]` | Create compliance tables in a shared or dedicated database. |
| `compliance-check --db-dialect ... --db-dsn ... --tenant <id>` | Run ODPC readiness check (exits `0` if compliant, `2` if non-compliant). |
| `verify-audit --db-dialect ... --db-dsn ... --tenant <id>` | Verify SHA-256 hash chain integrity of `audit_log` (exits `2` on tamper). |
| `verify-seal --db-dialect ... --db-dsn ... --blob-dir <dir> --envelope <id>` | Verify KICA §83P Ed25519 seal and encrypted PDF integrity. |
| `verify [--db-dialect ...] [--db-dsn ...] [--base-url ...]` | Run end-to-end HTTP + DB verification suite. |
| `serve --addr :8090 [--db-dialect ...] [--db-dsn ...] [--blob-dir ...]` | Start the REST API and embedded Compliance Studio UI. |

## HTTP Endpoints

- `GET /health`, `GET /v1/routes`, `GET /v1/compliance/readiness?tenant_id=...`
- `POST /v1/documents`, `GET /v1/documents`, `GET /v1/documents/{id}`, `POST /v1/documents/{id}/legal-hold`, `POST /v1/documents/{id}/dispose`
- `POST /v1/envelopes`, `GET /v1/envelopes`, `GET /v1/envelopes/{id}`, `POST /v1/envelopes/{id}/send`, `POST /v1/envelopes/{id}/sign`, `POST /v1/envelopes/{id}/decline`, `GET /v1/envelopes/{id}/certificate`, `GET /v1/envelopes/{id}/verify`
- `POST /v1/webhooks/signudoc`
- `POST /v1/consents`, `GET /v1/consents`, `GET /v1/consents/check`, `POST /v1/consents/{id}/withdraw`
- `POST /v1/dsar`, `GET /v1/dsar`, `POST /v1/dsar/{id}/complete`, `GET /v1/dsar/portability`
- `POST /v1/breaches`, `GET /v1/breaches`, `POST /v1/breaches/{id}/notify-odpc`, `GET /v1/breaches/{id}/odpc-notice`
- `POST /v1/transfers/evaluate`, `GET /v1/transfers`
- `POST /v1/retention/policies`, `GET /v1/retention/due`
- `POST /v1/licenses`, `GET /v1/licenses/expiring`
- `GET /v1/audit`, `GET /v1/audit/verify`
- `POST /v1/redact`, `POST /v1/verify/run`, `GET /ui/`
