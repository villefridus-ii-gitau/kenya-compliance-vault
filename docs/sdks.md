# Go, Python & TypeScript SDKs

## Go SDK (`sdk/go`)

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
