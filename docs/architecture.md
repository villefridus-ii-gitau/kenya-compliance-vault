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
2. A random ID (`doc_<hex>`) and a sanitized blob key
   (`tenant/doc_ID_filename`) are created. A tenant like `"../escape"` becomes a
   harmless path component.
3. `Blobs.Put` encrypts the bytes with AES-256-GCM (random nonce prepended),
   computes the plaintext SHA-256, and writes a `.sha256` sidecar.
4. Metadata is saved via `Store.SaveDocument`.
5. An audit event is appended: PII in `Details` is redacted first, then hashed
   into the chain.

`DownloadDocument` reverses this and fails with `ErrBlobTampered` if decryption
or the sidecar hash check fails.

## What happens when you sign

1. `ESign.CreateEnvelope` checks KICA §83B exclusions, signer count (1–10),
   routing mode, verification methods, field types and references, then saves a
   `draft` envelope bound to the document SHA-256.
2. `ESign.SendEnvelope` generates one random token per signer, stores only
   SHA-256 hashes, activates the first signer (or all in `parallel`) and returns
   the plaintext tokens once.
3. `ESign.Sign` validates token, order, verification code and required fields,
   records the signature hash, advances the workflow, and on completion builds
   the Ed25519 seal over `documentSHA|transcriptSHA`.
4. `VerifySeal` re-reads the document blob, recomputes both hashes and verifies
   the signature with the configured public key.

See [E-signatures & SignuDoc](esign-signudoc.md) for the full walkthrough.

## Audit chain

Each `AuditEntry` contains a sequence number, tenant, timestamp (microsecond
precision), actor and role, action, resource type/id, outcome, IP address,
previous hash and redacted details. The entry hash is SHA-256 over a canonical
string of all those fields. The first entry's `PrevHash` is `GENESIS`; each
later entry links to the previous `EntryHash`.

Writes are serialised per tenant with a mutex, so concurrent tenants do not
block each other but entries within a tenant stay strictly ordered.
`Audit.VerifyChain` walks all entries and reports the first broken sequence,
prev-hash mismatch or recomputed-hash mismatch. `Readiness.Check` and the
verification runner both use it.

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

`OpenVault` uses a dedicated connection, `kcv_` prefix and auto-migration.
PostgreSQL and MySQL drivers are registered for you by the module root. An
empty DSN is rejected; use `":memory:"` if you explicitly want ephemeral
SQLite.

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
`nosql.NewMemoryStore()` is the in-memory implementation used by tests. A nil
backend is replaced with a stub returning `store.ErrNotConfigured` rather than
panicking.

## Blob storage

| Implementation | Notes |
|---|---|
| `storage/memory` | Thread-safe map; optional AES-256-GCM; SHA-256 verification |
| `storage/local` | `os.Root` confines all access to `RootDir`, including symlink targets; creates `0o600` files and a `.sha256` sidecar |

Choose local storage with `BlobDir` or `--blob-dir`. Both implementations reject
empty keys and blobs larger than `storage.MaxBlobBytes` (32 MiB).

## Encryption keys and signing keys

- `Config.EncryptionKey` must be exactly 32 bytes or empty (random key).
  Persist it in your secret manager; rotating it requires re-encrypting blobs.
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
it, as does `POST /v1/verify/run`.

## Building and testing

```bash
go vet ./...
go test -race -count=1 ./...
node --test sdk/typescript/index.test.ts sdk/typescript/misuse.test.ts
(cd sdk/python && PYTHONPATH=. python3 -m unittest discover -s tests -v)
```
