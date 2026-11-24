# Architecture & Database Topologies

`kenya-compliance-vault` separates cryptographic/statutory business logic from persistence and transport so it embeds cleanly into any Go, Python, or TypeScript stack.

## Four Supported Database Topologies

### 1. Shared Application Database (`SharedSQLDB`)
Pass your host application's existing `*sql.DB` (`PostgreSQL`, `MySQL`, `SQLite`, `SQL Server`, `Oracle`):

```go
v, err := sdk.NewVault(sdk.Config{
    SharedSQLDB: hostDB,
    Dialect:     sdk.DialectPostgres,
    TablePrefix: "kcv_",        // Creates kcv_documents, kcv_consents, kcv_audit_log, ...
    SchemaName:  "compliance",  // Optional PostgreSQL schema isolation
    AutoMigrate: true,
})
```
`v.Close()` will **not** close `hostDB`.

### 2. Separate Dedicated Compliance Database (`DSN`)
Run compliance data in an isolated database instance:

```go
v, err := sdk.NewVault(sdk.Config{
    Dialect:     sdk.DialectPostgres,
    DSN:         os.Getenv("COMPLIANCE_DATABASE_URL"),
    BlobDir:     "/var/lib/kenya-compliance-vault/blobs",
    AutoMigrate: true,
})
```

### 3. Hybrid Split Database (`SplitStore` / `AuditDBDSN`)
Keep operational compliance tables (`kcv_consents`, `kcv_envelopes`) in your primary database while writing immutable `audit_log` rows to a separate compliance/audit database:

```go
v, err := sdk.NewVault(sdk.Config{
    SharedSQLDB:    hostDB,
    Dialect:        sdk.DialectPostgres,
    AuditDBDialect: sdk.DialectPostgres,
    AuditDBDSN:     os.Getenv("AUDIT_WORM_DATABASE_URL"),
    AutoMigrate:    true,
})
```

### 4. NoSQL / Document Stores (`store/nosql`)
Implement `nosql.CollectionStore` (`Upsert`, `Get`, `List`, `Close`) for MongoDB, Redis JSON, or DynamoDB, or use `nosql.NewMemoryStore()` in unit tests.

## Security & Integrity Controls

- **AES-256-GCM at Rest**: Every document stored via `storage/local` or `storage/memory` is encrypted with a 32-byte key and verified via a `.sha256` sidecar on read (`storage.ErrBlobTampered`).
- **SHA-256 Hash-Chained Audit Log**: Each `AuditEntry` chains to the previous `EntryHash` (`GENESIS` -> `seq 1` -> `seq 2` ...). `Audit.VerifyChain` detects modified, deleted, or reordered rows.
- **Recursive Kenya PII/PHI Redaction**: Audit details automatically scrub Kenyan phone numbers (`+254`/`07`/`01`), email addresses, KRA PINs, 8-digit national IDs, and sensitive field keys before hashing or persisting.
