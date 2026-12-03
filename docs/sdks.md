# SDKs: Go, TypeScript and Python

Integrate the Go package directly into a service. The TypeScript and Python
clients use HTTP and support a mounted URL prefix and application authentication
headers. Use HTTPS for deployed clients and pass the final endpoint URL.

## Go

You have two Go entry points:

1. **Module root** (`cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"`) —
   the recommended, highest-level facade. It registers SQL drivers and re-exports
   types/errors.
2. **`sdk/go`** — a second facade for vault construction and HTTP mounting.

### Module root quick reference

```go
import cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"
```

| Function | Purpose |
|---|---|
| `cv.New(cfg)` / `cv.NewVault(cfg)` | Build a vault from `cv.Config` (dialect, DSN, shared DB, keys, blob dir, services) |
| `cv.NewContext(ctx, cfg)` | Construct the vault with caller-controlled startup and migration deadlines |
| `cv.NewMemoryVault()` | Zero-config in-memory vault |
| `cv.OpenVault(dialect, dsn)` | Dedicated SQL metadata, auto-migration and in-memory blobs |
| `cv.OpenSharedVault(db, dialect, prefix)` | Reuse your `*sql.DB` with in-memory blobs |
| `cv.Mount(mux, v, opts)` | Mount the HTTP API and optionally require an authenticated identity |
| `cv.WithIdentity(ctx, tenantID, actorID)` | Bind the authenticated tenant and actor to a request |
| `cv.NewServer(v)` | Standalone `http.Handler` |
| `cv.NewVerifier(opts)` | End-to-end verification runner |
| `cv.VerifyAuditChain(ctx, v, tenantID)` | Verify the hash chain |
| `cv.NormalizeDialect(name)` / `cv.SupportedDialects()` | Validate database provider names |
| `cv.GenerateAESKey()` | Random 32-byte AES-256 key |
| `cv.Encrypt(key, plain)` / `cv.Decrypt(key, cipher)` | AES-256-GCM helpers |
| `cv.SHA256Hex(data)` | Hex digest |
| `cv.GenerateSigningKeyPair()` | Ed25519 key pair |
| `cv.Sign(priv, payload)` / `cv.SignChecked(priv, payload)` | Base64 signature; `Checked` reports bad keys |
| `cv.VerifySignature(pub, payload, sig)` | Constant-time signature check |
| `cv.SignWebhook(secret, body)` / `cv.VerifyWebhook(...)` | HMAC-SHA256 webhook helpers |
| `cv.RandomToken(nBytes)` / `cv.RandomID(prefix)` | Secure identifiers |
| `cv.RedactString`, `cv.RedactMap`, `cv.RedactJSON`, `cv.RedactValue` | Kenya PII/PHI redaction |

Common aliases: `cv.Vault`, `cv.Config`, `cv.UploadDocumentRequest`,
`cv.Document`, `cv.Envelope`, `cv.SignRequest`, `cv.SignuDocConfig`,
`cv.DialectPostgres/MySQL/SQLite/SQLServer/Oracle`,
`cv.ClassPublic/Internal/Personal/SensitiveHealth`,
`cv.MaxRequestBodyBytes`, `cv.MaxDocumentBytes`.

Error sentinels for `errors.Is`: `cv.ErrNotFound`, `cv.ErrConflict`, `cv.ErrBlobNotFound`,
`cv.ErrBlobTampered`, `cv.ErrBlobTooLarge`, `cv.ErrDocumentTooLarge`,
`cv.ErrInvalidKeySize`, `cv.ErrEncryptionKeyRequired`, `cv.ErrInvalidSigningKey`, `cv.ErrTokenTooLarge`,
`cv.ErrInvalidClassification`, `cv.ErrNotConfigured`,
`cv.ErrInvalidSigningToken`, `cv.ErrOutOfOrderSigner`,
`cv.ErrSignerVerificationFailed`, `cv.ErrSignerVerificationUnavailable`,
`cv.ErrKICAExcludedDocument`, `cv.ErrInvalidWebhookSignature`,
`cv.ErrWebhookNotConfigured`, `cv.ErrGuardianConsentRequired`,
`cv.ErrCrossBorderTransferBlocked`, `cv.ErrLegalHoldActive`.

Full example: `examples/go/import_package/main.go`. Validation examples are
covered by `values/values_test.go`, `vault/misuse_test.go` and friends.

### `sdk/go`

```go
import sdk "github.com/villefridus-ii-gitau/kenya-compliance-vault/sdk/go"

v, err := sdk.NewVault(sdk.Config{
    SharedSQLDB: hostDB,
    Dialect:     sdk.DialectPostgres,
    TablePrefix: "kcv_",
    AutoMigrate: true,
})
mux := http.NewServeMux()
_, err = sdk.Mount(mux, v, sdk.MountOptions{Prefix: "/api/compliance"})
runner := sdk.NewVerifier(sdk.VerifyOptions{Handler: api.NewServer(v), Vault: v, TenantID: "gck"})
```

It exports `sdk.NormalizeDialect`, `sdk.Vault`, `sdk.Config`,
`sdk.UploadDocumentRequest`, `sdk.MountOptions`, `sdk.RouteSpec`, `sdk.SQLDialect`,
`sdk.VerifyReport`, and the main error sentinels.

---

## TypeScript

Use `sdk/typescript/index.ts` in your application build. The examples also
run directly with maintained Node.js versions that support native TypeScript.

```ts
import {
  KenyaComplianceVaultClient,
  SDKValidationError,
  canonicalizeValue,
  normalizeChoice,
  KICA_EXCLUDED_DOCUMENT_TYPES,
  PREDEFINED_ROUTES,
} from './sdk/typescript/index.ts';

const api = new KenyaComplianceVaultClient('https://app.example/api/compliance', {
  headers: { Authorization: `Bearer ${accessToken}` },
  timeoutMs: 15_000,
});
```

### Client methods

| Method | Purpose |
|---|---|
| `health()` | Service health |
| `listRoutes()` | Route catalogue (use `listRoutes?category=...` on HTTP directly) |
| `uploadDocument({tenant_id, owner_id, file_name, content_base64, category?, classification?})` | Encrypt and store a document |
| `grantConsent(payload)` | Grant consent; requires `subject_id`, `purpose`, `policy_version` and guardian fields for minors |
| `checkConsent(tenantId, subjectId, purpose)` | Check active consent |
| `createEnvelope(payload)` | Create a draft envelope; requires `document_id`, `title`, 1–10 signers |
| `sendEnvelope(tenantId, envelopeId, actorId?)` | Issue one-time signer tokens |
| `signEnvelope(envelopeId, payload)` | Submit `signer_id`, `token`, `signature_text`, optional `field_values`/`verification_code` |
| `verifySeal(tenantId, envelopeId)` | Re-verify the KICA seal |
| `readinessCheck(tenantId)` | ODPC readiness report |
| `verifyAuditChain(tenantId)` | Audit chain verification |
| `runVerification(tenantId?)` | Full HTTP self-test |

Helper functions:
- `canonicalizeValue('Will-Codicil')` → `'will_codicil'`.
- `normalizeChoice(field, value, allowed, aliases?)` returns the canonical
  option or throws `SDKValidationError` with a suggestion.
- `KICA_EXCLUDED_DOCUMENT_TYPES` is a read-only set of blocked document types.

The client checks the HTTP URL, base64 syntax, JSON request size, enum values,
signer count, email syntax and built-in exclusions. It escapes path segments
and rejects dot-segment identifiers. Redirects return an error and the
default timeout is 15 seconds.

Examples: `examples/typescript/quickstart.ts`,
`examples/typescript/input_validation.ts`. Tests:
`sdk/typescript/index.test.ts`, `sdk/typescript/misuse.test.ts`.

---

## Python

Source: `sdk/python/kenya_compliance_vault`. Zero external dependencies.

```bash
pip install -e sdk/python        # optional; or set PYTHONPATH=sdk/python
```

```python
from kenya_compliance_vault import (
    ComplianceVaultClient,
    canonicalize_value,
    normalize_choice,
    redact_kenya_pii,
    KICA_EXCLUDED_DOCUMENT_TYPES,
    PREDEFINED_ROUTES,
    MAX_DOCUMENT_BYTES,
)
api = ComplianceVaultClient(
    "https://app.example/api/compliance",
    headers={"Authorization": f"Bearer {access_token}"},
    timeout=15,
)
```

### Client methods

| Method | Purpose |
|---|---|
| `health()` / `list_routes()` | Discovery |
| `upload_document(tenant_id, owner_id, file_name, content: bytes, category='general', classification='personal')` | Upload nonempty bytes within the JSON request limit |
| `grant_consent(payload)` | Requires `subject_id`, `purpose`, `policy_version`; minor guardian fields enforced |
| `check_consent(tenant_id, subject_id, purpose)` | Consent check |
| `create_envelope(payload)` | Requires `document_id`, `title`, 1–10 signers; KICA exclusions blocked locally |
| `send_envelope(tenant_id, envelope_id, actor_id='api')` | Issue tokens |
| `sign_envelope(envelope_id, payload)` | Submit signature |
| `verify_seal(tenant_id, envelope_id)` | Verify KICA seal |
| `submit_dsar`, `report_breach`, `evaluate_transfer` | ODPC workflows |
| `verify_audit_chain(tenant_id='')`, `readiness_check(tenant_id='')`, `run_verification(tenant_id='python-verify')` | Verification |

Helpers:
- `canonicalize_value(value)` mirrors the TS/Go canonicalization.
- `normalize_choice(field, value, allowed, aliases=None)` normalizes or raises
  `ValueError` with a "did you mean" hint.
- `redact_kenya_pii(payload)` recursively masks PII in dicts (including
  differently spelled keys), lists/tuples/sets and strings; cyclic structures
  are handled safely.
- `MAX_DOCUMENT_BYTES` is the vault's direct document limit. SDK JSON uploads
  fit slightly less than 24 MiB of binary data because of base64 and metadata.

Requests default to a 15-second socket timeout and reject redirects. Server
errors raise `RuntimeError` with the HTTP method, endpoint, status and a
bounded portion of the response.

Examples: `examples/python/quickstart.py`,
`examples/python/input_validation.py`. Tests: `sdk/python/tests/test_client.py`,
`sdk/python/tests/test_misuse.py`.

---

## Validation reference (all SDKs)

| Input | Accepted | Rejected / normalized |
|---|---|---|
| Base URL | Absolute `http://` or `https://` with a host | Relative URLs, wrong schemes, empty strings |
| `tenant_id`, `subject_id`, `envelope_id`, `signer_id`, `file_name` | Non-empty strings | Blank or non-string values |
| Document bytes / base64 | 1 byte … 32 MiB | Empty, oversized, invalid base64 |
| `classification` | `public`, `internal`, `personal`, `sensitive_health` | Aliases normalized; unknown rejected with suggestion |
| `routing_mode` | `sequential`, `parallel` | `seq`, `p`, `concurrent` normalized; typos rejected |
| `verification_method` | `link`, `otp`, `pin`, `biometric` | `sms`, `one_time_password`, `password`, `email_link` normalized |
| `field.type` | Eight SignuDoc field types | `sig`, `init`, `check`, `select`, `numeric` normalized |
| `document_type` | Any non-excluded type | §83B types blocked after canonicalization |
| Signer email | Single `@`, dotted domain | Missing `@`, trailing dot, blank |
| Guardian fields | Required when `is_minor` is true | Missing field rejected |
| URL segments | Encoded automatically | Raw spaces, `/`, `?` cannot alter routing |
