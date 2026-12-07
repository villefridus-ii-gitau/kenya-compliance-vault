# Kenya Compliance Vault

A Go library and HTTP service for **Kenya DPA 2019 / ODPC workflows** and
**electronic signing evidence**. It encrypts documents, records consent,
handles data-subject requests, tracks breaches and transfers, manages retention,
and writes a tamper-evident audit log. Signing can run in the Go application
or through a separately deployed SignuDoc server.

> This documentation assumes you know nothing about the project. Start with
> [Getting started](docs/getting-started.md), then use the other guides as a
> reference.

---

## When integrating into another project

Import the module root in a Go application or use the Python and TypeScript
SDKs against the HTTP API. For production, configure durable SQL and blob
storage, load stable keys, and bind authenticated tenant and actor IDs when
mounting the API. The host application handles operation permissions and
signing-link delivery. [Production deployment](docs/security.md)

---

## 60-second quick start (Go, zero setup)

```go
package main

import (
    "context"
    "fmt"

    cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"
)

func main() {
    ctx := context.Background()

    // In-memory vault. Nothing to configure; ideal for trying things out.
    v, err := cv.NewMemoryVault()
    if err != nil { panic(err) }
    defer v.Close()

    // Store an encrypted document. Classification defaults to "personal".
    doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
        TenantID: "gck", FileName: "care-agreement.pdf",
        Data: []byte("%PDF-1.4 ... agreement ... %%EOF"),
    })
    if err != nil { panic(err) }

    // Read back the document and verify its SHA-256 digest.
    _, data, err := v.DownloadDocument(ctx, "gck", doc.ID, "admin")
    if err != nil { panic(err) }

    // Scrub Kenyan PII from text and JSON.
    fmt.Println(cv.RedactString("Call 0712345678 or jane@example.co.ke"))

    // Check that the hash-chained audit trail is intact.
    chain, err := cv.VerifyAuditChain(ctx, v, "gck")
    if err != nil { panic(err) }
    fmt.Println("audit valid:", chain.Valid, "entries:", chain.EntryCount, "bytes:", len(data))
}
```

Run it with `go run ./examples/go/import_package`, or copy the code above into a
new module that requires this one.

---

## The link-based signing flow in five steps

1. **Upload** the contract with `UploadDocument`.
2. **Create an envelope** with `v.ESign.CreateEnvelope(...)` and one or more
   signers. Leave `verification_method` empty for link-based signing, or set
   `otp`/`pin`/`biometric` for stronger sole-control evidence.
3. **Send** it with `v.ESign.SendEnvelope(...)`. The result contains
   `SignerTokens[signerID]` — a **one-time plaintext token shown only once**.
4. **Build your own link** containing the envelope ID, signer ID and token, and
   deliver it to the recipient (your app/email/SMS system). The library does
   not send messages or host a signing page.
5. The recipient **submits** a signature to `POST /v1/envelopes/{id}/sign`
   (or `v.ESign.Sign` in Go). When everyone signs, the library seals the
   envelope with Ed25519 and you can verify it or download a certificate.

Full payloads, code in all three SDKs, security notes and failure cases:
[`docs/esign-signudoc.md`](docs/esign-signudoc.md).

---

## Choose a persistence setup

| Mode | When to use | How |
|---|---|---|
| In-memory | Tests, demos | `cv.NewMemoryVault()` or `vault.New(vault.Config{AutoMigrate: true})` |
| Dedicated SQLite | Single-service deployment | `cv.New` with `Dialect`, `DSN`, and durable blob and key configuration |
| Dedicated PostgreSQL or MySQL/MariaDB | Production database service | Same configuration with the corresponding dialect |
| Shared app database | Add prefixed compliance tables near app tables | `cv.New` with `SharedSQLDB`, `Dialect`, and durable blob and key configuration |
| Split audit DB | WORM/separate audit storage | `vault.Config{AuditDBDSN: ...}` (uses `store.SplitStore`) |
| NoSQL/MongoDB-like | Custom document store | `store/nosql.NewStore(driverName, collectionStore)` |

Set `BlobDir` and `EncryptionKey` to keep encrypted blobs on disk. The Go
convenience constructors `OpenVault` and `OpenSharedVault` open SQL metadata
storage with in-memory blobs and generated signing keys.

See [`docs/architecture.md`](docs/architecture.md) for diagrams, table layout
and key-management guidance.

---

## HTTP API and CLI

Start a local demo at `http://127.0.0.1:8090/ui/`.

```bash
go build -o bin/kenya-compliance-vault ./cli
./bin/kenya-compliance-vault serve --db-dialect memory
```

Mount it inside an existing Go HTTP service.

```go
mux := http.NewServeMux()
_, err := cv.Mount(mux, v, cv.MountOptions{
    Prefix: "/api/compliance", RequireIdentity: true,
})
```

Wrap the mux with application authentication and authorization middleware that
calls `cv.WithIdentity`. The HTTP body cap is 32 MiB, including JSON and base64
overhead. [HTTP API and CLI reference](docs/api-and-cli.md)

---

## SDKs

| Language | Package | Guide |
|---|---|---|
| Go (recommended) | module root `cv "..."` plus `sdk/go` | [`docs/sdks.md#go`](docs/sdks.md#go) |
| TypeScript | `sdk/typescript/index.ts` | [`docs/sdks.md#typescript`](docs/sdks.md#typescript) |
| Python | `sdk/python/kenya_compliance_vault` | [`docs/sdks.md#python`](docs/sdks.md#python) |

All SDKs validate input locally (base URLs, ids, base64, document size, enums,
KICA exclusions, guardian consent) before making a request.

---

## Documentation index

- [Getting started](docs/getting-started.md) — install, first vault, first API call, common first mistakes.
- [Concepts and glossary](docs/concepts.md) — every term explained in plain language.
- [E-signatures & SignuDoc](docs/esign-signudoc.md) — the complete link-signing walkthrough, seals, webhooks.
- [HTTP API & CLI](docs/api-and-cli.md) — every endpoint, flag, status code and error shape.
- [SDKs](docs/sdks.md) — Go, TypeScript and Python method-by-method usage.
- [Architecture & storage](docs/architecture.md) — data flow, encryption, store topologies, audit chain.
- [Kenya DPA / ODPC workflows](docs/odpc-kenya-dpa.md) — consent, DSAR, breach, transfer, retention, readiness.
- [Security & production checklist](docs/security.md) — keys, tokens, webhooks, tenant isolation, deployment.
- [Troubleshooting](docs/troubleshooting.md) — exact error messages, causes and fixes.
- [Remaining work & known limitations](docs/remaining-work.md) — everything not fixed, intentionally kept, or not yet verified.

---

## Verify the project

```bash
go vet ./...
go test -race -count=1 ./...
govulncheck ./...
node --test sdk/typescript/index.test.ts sdk/typescript/misuse.test.ts
(cd sdk/python && PYTHONPATH=. python3 -m unittest discover -s tests -v)
```

Use the Go 1.27.4 or newer toolchain pinned in `go.mod` (the `toolchain` directive guarantees a patched stdlib, e.g. for GO-2026-6859 in net/http). The storage conformance suite
accepts PostgreSQL and MySQL/MariaDB DSNs for disposable test databases.
[Build and test instructions](docs/architecture.md#building-and-testing)
