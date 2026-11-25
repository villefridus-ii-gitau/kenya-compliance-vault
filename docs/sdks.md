# Go, Python & TypeScript SDKs

## Go: importable package (recommended)

The module root is a ready-to-import package; no extra imports are needed to
register database drivers or use crypto/redaction helpers:

```go
import cv "github.com/kenya-compliance-vault/kenya-compliance-vault"

v, err := cv.NewMemoryVault()                       // or cv.OpenVault("sqlite", "./vault.db")
defer v.Close()
doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
    TenantID: "gck", FileName: "care.pdf", Data: pdfBytes,
})
scrubbed := cv.RedactString("Call 0712345678")
ciphertext, err := cv.Encrypt(key, []byte("patient data"))
```

Run `go run ./examples/go/import_package` for a complete program.

## Go SDK (`sdk/go`, lower-level facade)

```go
v, err := sdk.NewVault(sdk.Config{
    SharedSQLDB: hostDB,
    Dialect:     sdk.DialectPostgres,
    TablePrefix: "kcv_",
    AutoMigrate: true,
})
mux := http.NewServeMux()
_, err = sdk.Mount(mux, v, sdk.MountOptions{Prefix: "/api/compliance"})
```

## Python SDK (`sdk/python`)

Zero external dependencies:

```python
from kenya_compliance_vault import ComplianceVaultClient, redact_kenya_pii

client = ComplianceVaultClient("http://localhost:8090")
readiness = client.readiness_check("gck")
scrubbed = redact_kenya_pii({"full_name": "Jane Wanjiku", "phone": "0712345678"})
```

## TypeScript SDK (`sdk/typescript`)

Compatible with Node 22+/25+ native TypeScript execution and browsers:

```ts
import { KenyaComplianceVaultClient } from '../../sdk/typescript/index.ts';

const client = new KenyaComplianceVaultClient('http://localhost:8090');
const readiness = await client.readinessCheck('gck');
```
