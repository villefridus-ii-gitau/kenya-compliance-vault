# Kenya Compliance Vault

A Go library and HTTP service for **Kenya DPA 2019 / ODPC compliance** and
**KICA §§83B/83P electronic signatures**. It encrypts documents, records consent,
handles data-subject requests, tracks breaches and transfers, manages retention,
and writes a tamper-evident audit log. It also includes a self-hosted
SignuDoc-style signing workflow and an optional adapter for a separate SignuDoc
server.

> This documentation assumes you know nothing about the project. Start with
> [Getting started](docs/getting-started.md), then use the other guides as a
> reference.

---

## What this is — and what it is not

| It **is** | It **is not** |
|---|---|
| An importable Go package, a CLI, and an HTTP/JSON API | A replacement for your whole application |
| A self-hosted e-signature engine (envelopes, links, tokens, seals) | A SignuDoc server, and it does not start one |
| An optional **client** for a separately deployed SignuDoc instance | An email/SMS sender or a recipient-facing signing website |
| An encrypted blob store with SHA-256 sidecars | A key-management service (you supply/protect the AES key) |
| An ODPC readiness/verification engine | Legal advice or a guarantee of regulatory compliance |

You can use **native signing with no SignuDoc at all**. See
[Link-based signing, step by step](docs/esign-signudoc.md#link-based-signing-step-by-step).

---

## 60-second quick start (Go, zero setup)

```go
package main

import (
    "context"
    "fmt"

    cv "github.com/kenya-compliance-vault/kenya-compliance-vault"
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

    // Read it back and verify its SHA-256 sidecar.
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
| Dedicated SQLite | Single-service production | `cv.OpenVault(cv.DialectSQLite, "./vault.db")` |
| Dedicated PostgreSQL/MySQL | Shared production infrastructure | `cv.OpenVault(cv.DialectPostgres, dsn)` |
| Shared app database | Add compliance tables next to your app tables | `cv.OpenSharedVault(db, dialect, "kcv_")` or `vault.Config{SharedSQLDB: db}` |
| Split audit DB | WORM/separate audit storage | `vault.Config{AuditDBDSN: ...}` (uses `store.SplitStore`) |
| NoSQL/MongoDB-like | Custom document store | `store/nosql.NewStore(driverName, collectionStore)` |

Filesystem blobs: set `BlobDir` (or `--blob-dir`) to keep encrypted blobs on
disk; otherwise memory is used. All filesystem access is confined to that
directory, including symlink targets.

See [`docs/architecture.md`](docs/architecture.md) for diagrams, table layout
and key-management guidance.

---

## HTTP API and CLI

Start the API and embedded Compliance Studio UI:

```bash
go build -o bin/kenya-compliance-vault ./cli
./bin/kenya-compliance-vault serve --addr :8090 --db-dialect sqlite --db-dsn ./vault.db
# open http://localhost:8090/ui/
```

Or mount it inside an existing Go HTTP service:

```go
mux := http.NewServeMux()
_, err := cv.Mount(mux, v, cv.MountOptions{Prefix: "/api/compliance"})
```

There is **no built-in authentication** — put the service behind your own auth
layer or reverse proxy. All request bodies are capped at 32 MiB. Misspelled
dialects and enum values are rejected with helpful "did you mean" errors.

Reference: [`docs/api-and-cli.md`](docs/api-and-cli.md).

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

---

## Verify the project

```bash
go vet ./...
go test -race -count=1 ./...
node --test sdk/typescript/index.test.ts sdk/typescript/misuse.test.ts
(cd sdk/python && PYTHONPATH=. python3 -m unittest discover -s tests -v)
```
