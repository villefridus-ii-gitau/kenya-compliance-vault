# Getting started

This guide takes you from "I have never used this library" to a working vault,
a running HTTP server, and a first signed contract link.

## 1. Requirements

- Go 1.26 or newer. Use the latest patch release for your Go series.
  [Go release history](https://go.dev/doc/devel/release)
- Optional: Node.js 22+ for the TypeScript SDK, Python 3.9+ for the Python SDK.
- Optional: PostgreSQL, MySQL or SQLite for persistent storage. SQLite needs no
  server; its driver is registered for you when you import the module root.

## 2. Add the library to your Go project

```bash
go get github.com/villefridus-ii-gitau/kenya-compliance-vault
```

For a deployed consumer, pin the module to the tag or commit you tested.

Import the module root. It registers the Postgres, MySQL and SQLite drivers, so
you do not need to import sub-packages just to connect:

```go
import cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"
```

## 3. Create your first vault (in memory)

```go
package main

import (
    "context"
    "fmt"

    cv "github.com/villefridus-ii-gitau/kenya-compliance-vault"
)

func main() {
    ctx := context.Background()
    v, err := cv.NewMemoryVault()
    if err != nil { panic(err) }
    defer v.Close()

    doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
        TenantID:    "gck",
        OwnerID:     "patient-1",
        Category:    "consent_form",
        FileName:    "admission.pdf",
        Data:        []byte("%PDF-1.4 ... %%EOF"),
        Classification: cv.ClassPersonal,
        ActorID:     "admin",
    })
    if err != nil { panic(err) }
    fmt.Println("stored:", doc.ID, doc.SHA256, doc.SizeBytes)

    _, data, err := v.DownloadDocument(ctx, "gck", doc.ID, "admin")
    if err != nil { panic(err) }
    fmt.Println("downloaded bytes:", len(data))
}
```

What happened behind the scenes:
1. A random 32-byte AES key was generated (in-memory only).
2. The bytes were encrypted with AES-256-GCM and stored in memory alongside
   their SHA-256 digest.
3. Metadata was saved in an in-memory store.
4. Two audit entries (upload, download) were appended to a hash chain.

**Important:** the generated key is lost when the process exits. Use a persistent
key (next section) if you need the documents later.

## 4. Persist data

### SQLite file and durable blobs

Load a stable 32-byte encryption key and Ed25519 private key from your
application's secret store. In this example `encryptionKey` and `signingKey`
are the loaded values.

```go
v, err := cv.NewContext(ctx, cv.Config{
    Dialect:       cv.DialectSQLite,
    DSN:           "./vault.db",
    AutoMigrate:   true,
    TablePrefix:   "kcv_",
    EncryptionKey: encryptionKey,
    SigningPrivKey: signingKey,
    BlobDir:       "./vault-blobs",
})
if err != nil { panic(err) }
defer v.Close()
```

`AutoMigrate: true` creates or upgrades the compliance schema. To use a
separate schema owner, run `migrate` with that role before starting the
application with `AutoMigrate: false`.

### Share your application's database

```go
v, err := cv.New(cv.Config{
    SharedSQLDB: hostDB, Dialect: cv.DialectPostgres, TablePrefix: "kcv_",
    BlobDir: "./vault-blobs", EncryptionKey: encryptionKey, SigningPrivKey: signingKey,
    AutoMigrate: true,
})
```

Compliance tables use the `kcv_` prefix so they coexist with your own tables.
You can also set `SchemaName: "compliance"` on PostgreSQL. The library never
closes a `*sql.DB` that you supplied.

### Keep audit logs in a separate database

```go
v, err := cv.New(cv.Config{
    Dialect:        cv.DialectPostgres,
    DSN:            appDSN,
    AuditDBDialect: cv.DialectPostgres,
    AuditDBDSN:     wormDSN,
    BlobDir:        "./vault-blobs",
    EncryptionKey: encryptionKey,
    SigningPrivKey: signingKey,
    AutoMigrate:    true,
})
```

This uses `store.SplitStore`: normal records go to the primary DB, audit rows
go to the audit DB.

### Use a custom store

```go
v, err := cv.New(cv.Config{
    Store:       nosql.NewStore("mongodb", myCollectionStore),
    BlobStore:   myBlobStore,
    AutoMigrate: true,
})
```

See [Architecture & storage](architecture.md) for all topologies and the store
interface.

## 5. Run the API server and UI

```bash
go build -o bin/kenya-compliance-vault ./cli
./bin/kenya-compliance-vault serve --db-dialect memory
```

- Health at `http://127.0.0.1:8090/health`
- Route catalogue at `http://127.0.0.1:8090/v1/routes`
- UI at `http://127.0.0.1:8090/ui/`

Mount into an existing HTTP service.

```go
mux := http.NewServeMux()
_, err := cv.Mount(mux, v, cv.MountOptions{
    Prefix: "/api/compliance", RequireIdentity: true,
})
```

Bind the authenticated caller with `cv.WithIdentity` in your host middleware
before serving the mux. Use the production guide to configure operation access
and persistent storage. [Production deployment](security.md)

## 6. Sign your first contract using a link

The shortest working example in Go:

```go
// 1. Create the envelope. "link" is the default verification method.
env, err := v.ESign.CreateEnvelope(ctx, esign.CreateEnvelopeRequest{
    TenantID:     "gck",
    DocumentID:   doc.ID,
    Title:        "Care Agreement",
    DocumentType: "care_agreement",
    Signers:      []store.Signer{{ID: "patient", Name: "Jane", Email: "jane@example.ke"}},
    CreatedBy:    "admin",
})
if err != nil { panic(err) }

// 2. Send it. Tokens are returned exactly once.
sent, err := v.ESign.SendEnvelope(ctx, "gck", env.ID, "admin")
if err != nil { panic(err) }
token := sent.SignerTokens["patient"]

// 3. YOUR app builds and delivers a URL such as:
//    https://your-app.example/sign?envelope=<env.ID>&signer=patient&token=<token>

// 4. The recipient's browser calls your backend, which calls:
_, err = v.ESign.Sign(ctx, esign.SignRequest{
    TenantID:      "gck",
    EnvelopeID:    env.ID,
    SignerID:      "patient",
    Token:         token,
    SignatureText: "Jane Wanjiku",
})
if err != nil { panic(err) }

// 5. Verify the seal and optionally issue a certificate.
ver, err := v.ESign.VerifySeal(ctx, "gck", env.ID)
if err != nil || !ver.Valid { panic("seal verification failed") }
cert, err := v.ESign.GetCertificate(ctx, "gck", env.ID)
_ = cert
```

Read the full walkthrough — including HTTP payloads, TypeScript/Python versions,
required fields, OTP verification, security rules and failure cases — in
[E-signatures & SignuDoc](esign-signudoc.md).

## 7. Use an SDK

### Python

```bash
PYTHONPATH=sdk/python python3 examples/python/quickstart.py
```

```python
from kenya_compliance_vault import ComplianceVaultClient, redact_kenya_pii
client = ComplianceVaultClient("http://localhost:8090")
print(client.health())
print(client.readiness_check("gck")["score"])
print(redact_kenya_pii({"full_name": "Jane", "phone": "0712345678"}))
```

### TypeScript

```bash
node --test sdk/typescript/index.test.ts
node examples/typescript/quickstart.ts
```

```ts
import { KenyaComplianceVaultClient } from './sdk/typescript/index.ts';
const client = new KenyaComplianceVaultClient('http://localhost:8090');
console.log(await client.health());
console.log(await client.readinessCheck('gck'));
```

## 8. Run the checks

```bash
go vet ./...
go test -race -count=1 ./...
node --test sdk/typescript/index.test.ts sdk/typescript/misuse.test.ts
(cd sdk/python && PYTHONPATH=. python3 -m unittest discover -s tests -v)
```

## 9. Common first mistakes

| Mistake | What happens | Fix |
|---|---|---|
| No persistent `EncryptionKey` | Data cannot be decrypted after restart | Supply a 32-byte key from a secret store |
| `Dialect: "postgress"` | Alias resolves to Postgres; if no server, connection fails clearly | Use a real DSN or `sqlite` |
| Unknown dialect like `mongo_db` | Error listing supported dialects | Use `cv.NormalizeDialect` to check config |
| Missing `tenant_id` on HTTP | The API requires a tenant unless host middleware binds it | Supply a tenant or use `cv.WithIdentity` |
| Excluded document type `"Will Codicil"` | `ErrKICAExcludedDocument` | Use a paper/wet-ink process for excluded categories |
| Signing before `SendEnvelope` | The envelope is still in draft | Send first, then sign |
| Configuring OTP without proof verification | `ErrSignerVerificationUnavailable` | Wire `Config.VerifySigner` and submit the recipient's proof |
| Expecting the library to email signers | Nothing is emailed | Send the link from your own application |
| Expecting a SignuDoc server to appear | It never does | Use native signing or deploy SignuDoc separately |

Continue with the [glossary](concepts.md), the [API reference](api-and-cli.md),
and the [production checklist](security.md).
