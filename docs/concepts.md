# Concepts and glossary

This page explains every term used by the library in plain language. Read it
once before using the API.

## Organisational concepts

### Tenant
A tenant is an isolated organisation or department. Pass the same `tenant_id`
on every record belonging to one client (for example `"gck"`). The audit chain,
consent checks, DSAR deadlines and readiness reports are all scoped to a tenant.

- The HTTP API requires a tenant ID from the request or authenticated context.
- Go item lookups match the exact tenant. An empty ID can address legacy
  empty-tenant records. A store list with an empty ID spans tenants unless
  `Filter.ExactTenant` is set.

### Actor
The human or system performing an action (`actor_id`, sometimes `created_by`).
It is written into the audit log so you can answer "who did what".

### Data subject
The person whose personal data is being processed. Identified by `subject_id`
(or `owner_id` on documents). Children (`is_minor: true`) require guardian
details under DPA §33.

### Controller / processor
A controller decides why and how personal data is processed; a processor acts
on the controller's instructions. A breach report records which role reported
it (`reported_by_role`) because the 48-hour processor deadline differs from the
72-hour ODPC deadline.

## Document storage concepts

### Document
Metadata about an uploaded file: ID, tenant, owner, category, file name,
content type, classification, blob key, SHA-256, size, retention dates and legal
hold state. The file bytes are **not** stored in the metadata record.

### Blob / blob key
A blob is the encrypted file bytes. Vault uploads derive the blob key
(`documents/doc_<hex>`) from a random document ID. The local BlobStore
confines access to its configured directory.

### AES-256-GCM encryption at rest
A 32-byte key encrypts every blob. A fresh random nonce is prepended to each
ciphertext, so encrypting the same file twice produces different bytes.
The vault requires a stable key for local filesystem storage and can generate
one for in-memory storage.

### SHA-256 digest
Each blob stores the SHA-256 of the plaintext. Reads decrypt the blob and
compare its digest. Vault downloads also compare the digest and byte length
against the SQL or NoSQL metadata. A mismatch returns `storage.ErrBlobTampered`.

### Classification
A DPA sensitivity label: `public`, `internal`, `personal` (default), or
`sensitive_health`. Common spellings are accepted (`PHI`, `health`, `pii`,
`confidential`, `open`) and normalized. An unknown label is rejected rather
than silently downgrading a sensitive record.

### Legal hold and disposal
`legal_hold: true` blocks disposal. `DisposeDocument` deletes the encrypted
blob and records `disposed_at`; the metadata row remains for the audit trail.
`retain_until` is computed from a retention policy or `retention_days`.

## E-signature concepts

### Envelope
The workflow object for signing one document. It holds the document ID and its
SHA-256, a title, routing mode, signers, fields, status, expiry, and (when
complete) a cryptographic seal. Providers are `native` (built-in) or
`signudoc` (dispatched externally).

### Signer
A recipient with an ID, name, email, optional phone/role, an order number, a
verification method and a status:
`pending` → `active`/`viewed` → `signed` or `declined`.

### Signing token
`SendEnvelope` generates a cryptographically random token per signer and stores
only its SHA-256 hash. The plaintext token is returned **once** in
`SendResult.SignerTokens[signerID]`. It is a bearer credential: anyone holding
it can sign as that person. Treat it like a one-time password.

### Verification method
The verification method describes the evidence checked before signing.

- `link` checks possession of the signing token. This is the default.
- `otp`, `pin`, and `biometric` check the token and validate the proof supplied
  as `verification_code` using the application's `Config.VerifySigner`.

Aliases such as `sms`, `one_time_password`, `password` and `email_link` are
accepted and normalized.

### Routing mode
`sequential` (default) means signers sign in ascending `order`; later signers
get `ErrOutOfOrderSigner` until earlier ones finish. `parallel` means all
signers are active immediately.

### Field
A fillable item on the document: `signature`, `initials`, `date`, `text`,
`number`, `checkbox`, `dropdown`, `radio`. A field has an ID, signer ID,
page/coordinates, `required` flag and optional value. Required fields must be
filled via `field_values` (or a signature/date default) before signing.

### Seal and transcript hash
When all signers finish, the library computes:
- `DocumentSHA256`: hash of the decrypted document bytes.
- `TranscriptSHA` hashes the completed envelope with the seal and persistence
  revision excluded.

The version 2 Ed25519 seal covers both digests and the seal metadata.
`VerifySeal` re-reads the blob, recomputes the hashes and verifies the signature
with the configured public key.

### KICA §83B exclusions
Wills/codicils, negotiable instruments (cheques, promissory notes, bills of
exchange) and documents of title cannot be e-signed under Kenyan law.
`CreateEnvelope` rejects these types, including spellings like `"Will Codicil"`
and `"title deed"`.

### SignuDoc
A separate open-source signing server (`NYLLON-SOFTWARE/SignuDoc`). This library
can **call** it, receive its signed webhooks and record them locally. It does
not start, embed or replace that server.

## ODPC / DPA concepts

### Consent
An explicit, specific, informed record with a purpose, policy version, lawful
basis and proof metadata. It can be granted, withdrawn or expire. Minor consent
requires `guardian_id`, `guardian_name` and `guardian_relation`.

### DSAR
Data subject request. Rights include access (7 days), portability (30 days),
and objection, rectification, erasure and restriction (14 days).
`BuildPortabilityExport` produces JSON for a named subject.
[DSAR workflow](odpc-kenya-dpa.md#2-dsar-rights)

### Breach
A personal-data breach report with discovery time and derived deadlines:
48 hours for processor→controller notification, 72 hours for controller→ODPC
notification. Risk level drives the high-risk subject-notification flag.

### Transfer
A cross-border transfer evaluation. Destinations outside Kenya need a lawful
mechanism (adequacy, SCC, BCR, explicit consent, contract necessity, public
interest or legal claims). Sensitive transfers require both active consent for
the subject and a reference to confirmed safeguards.

### Retention policy / licence
A retention policy says how long a category of data is kept and what happens at
disposal (`delete`, `anonymize`, `archive`). Licences track regulatory
credentials and flag expired or expiring ones.

### Readiness report
A score (0–100) and findings list summarising audit-chain integrity, overdue
DSARs, breach SLAs, licence expiry, disposal due dates and blocked transfers.

## Audit and infrastructure concepts

### Audit entry and hash chain
Every recorded action becomes an entry containing a sequence number, tenant,
timestamp, actor, action, resource, outcome and **redacted** details. Each
entry stores the previous entry's hash and `GENESIS` for the first one.
`VerifyChain` recomputes the retained chain and reports the first mismatch.
A trusted external checkpoint lets the operator check for truncation.

### Redaction
`RedactString`/`RedactMap`/`RedactJSON` mask Kenyan phone numbers, emails, KRA
PINs and 8-digit national IDs, plus sensitive keys such as "Full Name" or
"Phone Number" (spelling variants are recognised). Audit details are redacted
before they are hashed and stored.

### Store / BlobStore
`store.Store` is the database interface (SQL, NoSQL, split). `storage.BlobStore`
is the encrypted file interface (memory or local filesystem). They are
independent: you can use a SQL store with filesystem blobs, for example.

### Dialect
The SQL database provider: `postgres`, `mysql`, `sqlite`, `sqlserver`,
`oracle`. Aliases and common misspellings (`postgresql`, `pg`, `postgress`,
`MariaDB`, `sqlite3`, `sqllite`, `mssql`, ...) are accepted and normalized.
Unknown values fail with a suggestion instead of silently selecting a different
database.

### Prefix
The URL path under which the whole HTTP API is mounted, e.g.
`/api/compliance`. Pass it to `cv.Mount`. A prefix with wildcard characters or
whitespace is rejected before Go's HTTP mux can panic.

### Verification runner
`verify.Runner.RunAll` performs an end-to-end self-test: health, smart 404
suggestion, consent guard, upload, KICA exclusion, sign+seal, transfer guard,
audit chain and readiness. It can call a live URL or run in-process against a
handler.
