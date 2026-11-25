# kenya-compliance-vault — Kenya DPA 2019 / ODPC & SignuDoc E-Sign Vault

A modular, database-agnostic **Compliance Vault, ODPC Data Protection Engine, and Self-Hosted SignuDoc-Style E-Signature SDK** aligned with:

- **Kenya Data Protection Act, 2019 (DPA 2019)** & **Data Protection (General) Regulations, 2021**
- **Office of the Data Protection Commissioner (ODPC)** enforcement & reporting rules
- **Kenya Information and Communications Act (KICA) §§83B & 83P** (advanced electronic signatures & statutory exclusions)
- **SignuDoc (`NYLLON-SOFTWARE/SignuDoc`)** open-source agreement workflow & signed webhook interoperability

---

## Core Capabilities

| Capability | Statutory / Standard Alignment | Package |
|---|---|---|
| **Consent Capture & Withdrawal** (adult + minor guardian consent) | DPA §§2, 32, 33 | [`odpc/consent.go`](odpc/consent.go) |
| **Data Subject Access Requests (DSAR) & Portability** (7d/14d SLAs) | DPA §§26–36, Regs 2021 | [`odpc/dsar.go`](odpc/dsar.go) |
| **Breach Notification & ODPC Report** (48h processor / 72h ODPC SLAs) | DPA §43 | [`odpc/breach.go`](odpc/breach.go) |
| **Cross-Border Transfer Guard** (adequacy, SCC/BCR + DPIA, explicit consent) | DPA §§48–49 | [`odpc/transfer.go`](odpc/transfer.go) |
| **Retention, Legal Holds, Disposal & Licence Expiry Alerts** | DPA §25, Reg. 35 | [`odpc/retention.go`](odpc/retention.go) |
| **Self-Hosted E-Signatures + `NYLLON-SOFTWARE/SignuDoc` Adapter** (up to 10 sequential/parallel signers, Ed25519 + SHA-256 seal, §83B exclusions) | KICA §§83B, 83P | [`esign/`](esign/engine.go) |
| **AES-256-GCM Encrypted Document Blob Vault** (tamper-verified SHA-256 sidecars) | DPA §41 | [`storage/`](storage/blob.go) |
| **Immutable Hash-Chained Audit Log & Kenya PII/PHI Redactor** | DPA §§25, 41 | [`audit/`](audit/audit.go), [`redaction/`](redaction/redaction.go) |
| **Shared, Separate, Split-DB & NoSQL Persistence** | Data Sovereignty & Isolation | [`store/`](store/store.go) |

---

## Flexible Database Topologies (Your Choice of DB)

1. **Same Database as Your Main App (`store/sql.NewFromStdDB`)**: Pass your existing PostgreSQL, MySQL, or SQLite `*sql.DB`. Compliance tables use a configurable `TablePrefix` (default `kcv_`, or a dedicated PostgreSQL `SchemaName: "compliance"`) so they coexist safely alongside `patients`, `caregivers`, or `orders` without collisions.
2. **Separate Compliance Database (`store/sql.Open`)**: Isolate all compliance records in a dedicated compliance PostgreSQL/MySQL/SQLite instance.
3. **Hybrid Split Database (`store.SplitStore`)**: Keep operational records in your app DB while isolating immutable `audit_log` rows into a dedicated WORM/compliance database.
4. **NoSQL / In-Memory (`store/nosql`)**: Plug in MongoDB, Redis JSON, or DynamoDB via `nosql.CollectionStore`, or use `nosql.NewMemoryStore()` for zero-setup testing.

---

## Import as a Go package (no sub-packages required)

The module root is itself an importable package. Importing it registers the
PostgreSQL, MySQL and SQLite drivers, so you can call functions directly:

```go
import cv "github.com/kenya-compliance-vault/kenya-compliance-vault"

v, err := cv.NewMemoryVault()                 // zero setup; use OpenVault/OpenSharedVault in production
doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
    TenantID: "gck", FileName: "care.pdf", Data: pdfBytes,
})
_, data, err := v.DownloadDocument(ctx, "gck", doc.ID, "admin")

scrubbed := cv.RedactString("Call 0712345678")            // standalone helpers
ciphertext, err := cv.Encrypt(aesKey, []byte("secret"))   // AES-256-GCM
ok := cv.VerifyWebhook(secret, body, signature)           // constant-time HMAC
_, err = cv.Mount(mux, v, cv.MountOptions{Prefix: "/api/compliance"})
```

Runnable example: `go run ./examples/go/import_package`.
All sub-packages remain available for fine-grained use.

## Quick Start

```bash
# Run all tests with race detection
go vet ./...
go test -race -cover ./...

# Build CLI
go build -o bin/kenya-compliance-vault ./cli

# Migrate compliance tables into a SQLite or PostgreSQL database
./bin/kenya-compliance-vault migrate --db-dialect sqlite --db-dsn ./vault.db --table-prefix kcv_

# Run end-to-end compliance & API verification against SQLite
./bin/kenya-compliance-vault verify --db-dialect sqlite --db-dsn ./vault.db --tenant gck

# Start REST API & Compliance Studio UI on :8090
./bin/kenya-compliance-vault serve --addr :8090 --db-dialect sqlite --db-dsn ./vault.db
```

### Runnable Examples

- Shared App DB (`*sql.DB` + `patients` table + `kcv_*` tables): `go run ./examples/go/shared_db_app`
- Separate Compliance + Split Audit DB (with SQL tamper detection): `go run ./examples/go/separate_compliance_db`
- Sequential E-Sign + KICA §83B/§83P + SignuDoc API/Webhook: `go run ./examples/go/esign_workflow`
- Full Kenya DPA 2019 / ODPC Lifecycle: `go run ./examples/go/odpc_full_lifecycle`
- Python SDK: `cd sdk/python && PYTHONPATH=. python3 -m unittest discover -s tests -v`
- TypeScript SDK: `node --test sdk/typescript/index.test.ts`

---

## Documentation

- [Architecture & Database Topologies](docs/architecture.md)
- [Kenya DPA 2019 / ODPC Statutory Alignment](docs/odpc-kenya-dpa.md)
- [E-Signature Engine & SignuDoc Integration](docs/esign-signudoc.md)
- [CLI & HTTP REST API Reference](docs/api-and-cli.md)
- [Go, Python & TypeScript SDKs](docs/sdks.md)
