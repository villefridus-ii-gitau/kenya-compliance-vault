# Architecture and storage topologies

This page explains how the pieces fit together, where your data lives, and how
to choose a deployment shape.

## Big picture

```
 Your app / SDK / CLI
        |
        v
  api.Server (HTTP/JSON) ---> routes (catalogue + typo suggestions)
        |
        v
  vault.ComplianceVault  (the orchestrator)
   |    |     |      |      |       |       |        |
 Audit Consent DSAR Breach Transfer Retention Readiness ESign/SignuDoc
   |    |     |      |      |       |       |        |
   +----+-----+------+------+-------+-------+--------+
                     |
              store.Store interface
        (SQL / NoSQL / Split / memory)
                     |
              storage.BlobStore interface
           (local encrypted files / memory)
```

`vault.New(vault.Config)` constructs every service, wires them to the same
`store.Store` and `storage.BlobStore`, migrates tables when requested, and gives
you one object with fields `Store`, `Blobs`, `Audit`, `Consent`, `DSAR`, `Breach`,
`Transfer`, `Retention`, `Readiness`, `ESign` and `SignuDoc`.

Sub-packages remain importable if you need finer control; the module root is a
set of aliases and thin wrappers, not a duplicate implementation.

## What happens when you upload a document

1. `UploadDocument` validates file name, data size (≤32 MiB), classification and
   negative retention days.
2. A random ID (`doc_<hex>`) supplies the blob key (`documents/doc_<hex>`).
   Tenant and filename remain in the metadata record.
3. `Blobs.Put` encrypts the bytes with AES-256-GCM (random nonce prepended),
   and computes the plaintext SHA-256. Local storage writes the digest and
   data together through a temporary file and rename.
4. Metadata is saved via `Store.SaveDocument`.
5. The vault attempts to append an audit event after the metadata commit.
   It redacts sensitive fields in `Details` before hashing the entry.

`DownloadDocument` validates the tenant, decryption, digest and metadata,
then records an audit entry before returning plaintext.
The HTTP handler encodes the download in bounded chunks.

## What happens when you sign

1. `ESign.CreateEnvelope` checks KICA §83B exclusions, signer count (1–10),
   routing mode, verification methods, field types and references, then saves a
   `draft` envelope bound to the document SHA-256.
2. `ESign.SendEnvelope` generates one random token per signer, stores only
   SHA-256 hashes, activates the first signer (or all in `parallel`) and returns
   the plaintext tokens once.
3. `ESign.Sign` validates token, order, verification code and required fields,
   records the signature hash, advances the workflow, and on completion builds
   the Ed25519 seal over a versioned record containing the document hash,
   transcript hash, and key metadata.
4. `VerifySeal` re-reads the document blob, recomputes both hashes and verifies
   the signature with the configured public key.

See [E-signatures & SignuDoc](esign-signudoc.md) for the full walkthrough.

## Audit chain

Each `AuditEntry` contains a sequence number, tenant, timestamp (microsecond
precision), actor and role, action, resource type/id, outcome, IP address,
previous hash and redacted details. Version 2 hashes the JSON encoding of the
entry with `entry_hash` cleared. The first entry's `PrevHash` is `GENESIS`.
Each later entry links to its predecessor. The verifier also recognizes
legacy delimiter-based entries.

Each logger serializes writes through a fixed set of tenant locks. The SQL
audit migration creates a unique `(tenant_id, seq)` index, and the logger
retries sequence conflicts between processes.
`Audit.VerifyChain` walks all entries and reports the first broken sequence,
prev-hash mismatch or recomputed-hash mismatch. `Readiness.Check` and the
verification runner both use it. Persist a verified head separately to
monitor truncation and whole-chain rewrites. [Audit continuity](security.md#verify-tenant-data-and-audit-continuity)

## Persistence topologies

### 1. In-memory (zero setup)

```go
v, err := cv.NewMemoryVault()
```

Both the store and blob store are in-memory. Good for tests and demos; data and
the generated key disappear at process exit.

### 2. Shared application database

```go
v, err := cv.OpenSharedVault(hostDB, cv.DialectPostgres, "kcv_")
// or
v, err := cv.New(cv.Config{
    SharedSQLDB: hostDB, Dialect: cv.DialectPostgres,
    TablePrefix: "kcv_", SchemaName: "compliance", AutoMigrate: true,
})
```

Tables are prefixed (`kcv_documents`, `kcv_envelopes`, `kcv_consents`,
`kcv_dsar_requests`, `kcv_breaches`, `kcv_transfers`,
`kcv_retention_policies`, `kcv_licenses`, `kcv_audit_log`) so they coexist with
your `patients`/`orders` tables. On PostgreSQL you can additionally use a
schema. `v.Close()` never closes a `*sql.DB` you supplied.

### 3. Dedicated compliance database

```go
v, err := cv.OpenVault(cv.DialectSQLite, "/var/lib/kcv/vault.db")
```

`OpenVault` uses a dedicated connection, `kcv_` prefix, auto-migration, and
memory-backed blobs. For durable documents, use `cv.NewContext` with the
database, blob and key configuration described in the setup guide. PostgreSQL
and MySQL drivers are registered by the module root. Use `":memory:"` to
experiment with ephemeral SQLite. [Persistent setup](getting-started.md#4-persist-data)

Automatic migrations support SQLite, PostgreSQL and MySQL/MariaDB. Oracle and
SQL Server dialect options are available for callers supplying a driver and
their own schema. The migrations create indexes for tenant list queries,
subject lookups and external envelope IDs. A dedicated SQLite store allows
one open connection per database handle.

### 4. Split audit database

```go
v, err := cv.New(cv.Config{
    Dialect:        cv.DialectPostgres,
    DSN:            os.Getenv("COMPLIANCE_DATABASE_URL"),
    AuditDBDialect: cv.DialectPostgres,
    AuditDBDSN:     os.Getenv("AUDIT_WORM_DATABASE_URL"),
    AutoMigrate:    true,
})
```

Internally `store.NewSplitStore(primary, auditStore)` sends every operation to
`Primary` except `AppendAudit`, `GetLatestAudit` and `ListAudit`, which go to
`AuditStore`. This supports WORM/append-only audit storage.

### 5. NoSQL / document stores

Implement `nosql.CollectionStore`:

```go
type CollectionStore interface {
    Upsert(ctx context.Context, collection, id string, doc []byte) error
    Get(ctx context.Context, collection, id string) ([]byte, error)
    List(ctx context.Context, collection string) ([][]byte, error)
    Close() error
}
```

Wrap it with `nosql.NewStore("mongodb", cs)` and pass it as `Config.Store`.
`nosql.NewMemoryStore()` is the in-memory implementation used by tests.
For a generic backend, the adapter scans collections for list operations.
Use one writer for the generic backend. Implement an indexed `store.Store`
with conditional updates and atomic tenant/sequence uniqueness when multiple
processes write to the same records.

## Durable webhook follow-ups

With `MountOptions.OutboxStore` set to the vault's primary SQL store, a verified
SignuDoc delivery commits the envelope update and its follow-up job together.
`store.TransactionalOutbox(v.Store)` returns the correct primary when the vault
uses a split audit database. Custom adapters must implement
`store.TransactionalOutboxStore` and provide transaction-bound job reads and
writes. Audit entries still follow the vault's separate audit write policy.

Register `esign.WebhookFollowUpKind` on an `outbox.Worker` and run it as a
managed background task. The job payload contains the envelope ID, status,
event and body digest. Only those fields are persisted in the payload. The
worker claims each job immediately before calling its
handler. Retries use bounded backoff and count expired leases toward the
attempt limit. Workers use `store.LeasedOutboxStore` to reject updates from
expired and replaced claims.

Delivery can repeat if a worker stops after an external side effect. Use
`OutboxJob.ID` as the downstream idempotency key and honor the handler's
context deadline. Keep clocks synchronized across workers and alert on the
age of pending jobs, repeated lease expirations and `DEAD_LETTER` jobs.

## Blob storage

| Implementation | Notes |
|---|---|
| `storage/memory` | Thread-safe map; optional AES-256-GCM; SHA-256 verification |
| `storage/local` | `os.Root` confines access to `RootDir`. New files use mode `0o600` and contain a digest header followed by the blob. Reads also accept the older sidecar format |

Choose local storage with `BlobDir` or `--blob-dir`. Both implementations reject
empty keys and blobs larger than `storage.MaxBlobBytes` (32 MiB).

## Encryption keys and signing keys

- `Config.EncryptionKey` must contain 32 bytes when using `BlobDir`. An
  in-memory vault can generate its own key. Store persistent keys in your
  secret manager and re-encrypt existing blobs when rotating them.
- `Config.SigningPrivKey`/`SigningPubKey` are Ed25519. Supplying only the private
  key derives the public key. A wrong-sized key or mismatched pair is rejected
  at construction so seals are always verifiable.
- `SignuDocConfig.WebhookSecret` is required to accept webhooks. Without it all
  webhooks fail closed.

## Defensive input handling

The `values` package canonicalizes enum-like strings and produces typed errors
(`values.InvalidError`, wrapping `values.ErrInvalid`) with "did you mean"
suggestions. It is used for SQL dialects, DSAR rights, transfer mechanisms,
routing modes, verification methods, field types, classifications, disposal
actions, breach roles/risk levels and route categories.

Other guards:
- Nil stores/blob stores/loggers return `store.ErrNotConfigured` or a clear
  error instead of panicking (typed-nil interfaces are detected with reflection).
- `crypto.SignEd25519` never panics on a malformed key; use
  `crypto.SignEd25519Checked` for an error.
- HTTP bodies are capped at 32 MiB, trailing JSON is rejected, and invalid
  `days`/mount prefixes are refused.
- SDKs validate locally and escape URL segments.

## Verification runner

`verify.Runner.RunAll` either calls a live `BaseURL` or starts an in-process
`httptest` server around your handler. It checks health, typo suggestions,
consent guards, upload, KICA exclusion, sign+seal, transfer guard, audit chain
and readiness, then returns a structured report. The CLI `verify` command uses
it. The HTTP `POST /v1/verify/run` endpoint runs the suite against temporary
in-memory data.

## Building and testing

```bash
go vet ./...
go test -race -count=1 ./...
govulncheck ./...
node --test sdk/typescript/index.test.ts sdk/typescript/misuse.test.ts
(cd sdk/python && PYTHONPATH=. python3 -m unittest discover -s tests -v)
```

For database conformance, set `KCV_TEST_POSTGRES_DSN` or `KCV_TEST_MYSQL_DSN`
to a disposable database and run `go test -count=1 -v ./store`. The test
creates and removes prefixed tables. The MySQL test also covers migration from
a case-insensitive audit tenant column.
