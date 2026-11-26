# Electronic signatures: native workflow and SignuDoc adapter

This is the complete guide to signing a document with this library. It assumes
you have read [Getting started](getting-started.md) and have a vault `v` and a
`ctx`.

## Native vs external SignuDoc — decide first

| | Native engine (`v.ESign`) | External SignuDoc adapter (`v.SignuDoc`) |
|---|---|---|
| Needs another server? | **No** | Yes, a separately deployed SignuDoc instance |
| Who creates the envelope? | This library | SignuDoc; this library records the external ID |
| Who holds signing tokens? | This library (hashes only) | SignuDoc |
| Signing link and page | You build/host it | SignuDoc provides its own workflow |
| Status updates | Direct `Sign` calls | Signed webhooks from SignuDoc |
| KICA §83P seal | Ed25519 seal created here | Sealing is SignuDoc's responsibility |
| Recommended when | You want self-hosted signing with no extra service | You already operate SignuDoc and need its workflow |

**This library does not start a SignuDoc server.** If you do not have one, use
the native engine. Leave `SignuDoc` config unset; incoming webhooks are then
rejected with `ErrWebhookNotConfigured`.

---

## Statutory rules enforced

- **KICA §83B — excluded documents.** Wills/codicils, negotiable instruments
  (cheques, promissory notes, bills of exchange) and documents of title cannot
  be e-signed. `CreateEnvelope` and `SendToSignuDoc` reject them with
  `ErrKICAExcludedDocument`. Spellings are canonicalized, so `"Will Codicil"`,
  `"WILL-CODICIL"`, `"Title Deed"` and `"Last Will and Testament"` are all
  blocked. The full exclusion set is:
  `will_codicil`, `will`, `codicil`, `last_will`, `will_and_codicil`,
  `negotiable_instrument`, `negotiable`, `promissory_note`, `bill_of_exchange`,
  `bill`, `cheque`, `cheques`, `document_of_title`, `title_deed`, `title_deeds`,
  `land_title`, `title`.
- **KICA §83P — advanced electronic signature.** Each signer is identified;
  signing requires a one-time token (and optionally a verification code); the
  completed record is sealed with Ed25519 so later changes are detectable.

---

## Link-based signing, step by step

### Step 1 — Upload the contract

```go
doc, err := v.UploadDocument(ctx, cv.UploadDocumentRequest{
    TenantID: "gck", FileName: "care-agreement.pdf",
    Data: pdfBytes, Classification: cv.ClassSensitiveHealth,
})
```

The envelope is bound to `doc.ID` and `doc.SHA256`. If the document bytes change
after sealing, verification will fail.

HTTP equivalent:

```http
POST /v1/documents
Content-Type: application/json

{"tenant_id":"gck","file_name":"care-agreement.pdf",
 "data_base64":"JVBERi0xLjQgLi4u", "classification":"sensitive_health"}
```

Response: `201` with the document metadata (including `id` and `sha256`).

### Step 2 — Create the envelope

```go
env, err := v.ESign.CreateEnvelope(ctx, esign.CreateEnvelopeRequest{
    TenantID:     "gck",
    DocumentID:   doc.ID,
    Title:        "Care Agreement",
    DocumentType: "care_agreement",
    // RoutingMode: store.RoutingSequential (the default)
    Signers: []store.Signer{
        {ID: "patient", Name: "Jane Wanjiku", Email: "jane@example.ke", Order: 1},
        {ID: "nurse",   Name: "Grace Mutua",  Email: "grace@gck.co.ke", Order: 2},
    },
    Fields: []store.SignatureField{
        {ID: "sig_patient", SignerID: "patient", Type: store.FieldSignature, Required: true},
        {ID: "ack",         SignerID: "patient", Type: store.FieldCheckbox, Required: true},
        {ID: "sig_nurse",   SignerID: "nurse",   Type: store.FieldSignature, Required: true},
    },
    ExpiresDays: 14, // optional
    CreatedBy:   "admin",
})
```

Validation performed for you:
- 1–10 signers, unique IDs, non-empty names and plausible emails.
- `document_type` checked against the §83B exclusion list after normalization.
- `routing_mode` accepts `sequential`/`parallel` and aliases (`seq`, `p`,
  `concurrent`); unknown values return an error with a suggestion.
- `verification_method` accepts `link` (default), `otp`, `pin`, `biometric`
  plus aliases (`sms`, `one_time_password`, `password`, `email_link`).
- Field types must be valid (`signature`, `initials`, `date`, `text`, `number`,
  `checkbox`, `dropdown`, `radio`); aliases like `sig` work.
- Every field must reference a known signer ID.
- Negative `expires_days` is rejected.

HTTP equivalent:

```http
POST /v1/envelopes
{"tenant_id":"gck","document_id":"doc_x","title":"Care Agreement",
 "document_type":"care_agreement","signers":[{"id":"patient","name":"Jane",
 "email":"jane@example.ke","order":1}], "created_by":"admin"}
```

`201` returns the envelope with status `draft`. Excluded document types return
`422`; other invalid input returns `400`.

### Step 3 — Send and collect one-time tokens

```go
sent, err := v.ESign.SendEnvelope(ctx, "gck", env.ID, "admin")
tokenForJane := sent.SignerTokens["patient"]
```

HTTP:

```http
POST /v1/envelopes/env_x/send
{"tenant_id":"gck","actor_id":"admin"}
```

Response `200`:

```json
{
  "envelope": {"id": "env_x", "status": "sent", "...": "..."},
  "signer_tokens": {"patient": "96-char-hex-token", "nurse": "another-token"}
}
```

Important facts about tokens:
- Only the **hash** is stored (`TokenHash = SHA256(token)`).
- The plaintext is returned **once** by this call. There is no endpoint to read
  it again. Store it temporarily in your signing-link database, or generate and
  deliver the link immediately.
- A token is a bearer credential. Anyone with the URL can sign. Use HTTPS,
  short expiry (set `ExpiresDays`), and do not log tokens or put them in
  analytics.
- An envelope with zero signers cannot be sent and returns a clear error.

### Step 4 — Build and deliver the signing link

The library does not send email/SMS and does not host a signing page. Your
application creates a route like:

```
https://your-app.example/sign?envelope=env_x&signer=patient&token=<token>
```

That page should:
1. Identify the signer (in real systems, also require your own login or an OTP).
2. Show the document (download it via `GET /v1/documents/{id}` if needed).
3. Render required fields for that signer.
4. Submit the signature to your backend, which calls the sign endpoint below.

For `otp`/`pin`/`biometric` verification methods, collect a
`verification_code` through a channel you control — the library does not send
it.

### Step 5 — The recipient signs

Go:

```go
signed, err := v.ESign.Sign(ctx, esign.SignRequest{
    TenantID:         "gck",
    EnvelopeID:       env.ID,
    SignerID:         "patient",
    Token:            tokenForJane,
    VerificationCode: "", // required only for otp/pin/biometric
    FieldValues:      map[string]any{"ack": true},
    SignatureText:    "Jane Wanjiku",
    IPAddress:        "203.0.113.4",
    UserAgent:        "Mozilla/5.0",
})
```

HTTP:

```http
POST /v1/envelopes/env_x/sign
{"tenant_id":"gck","signer_id":"patient","token":"<token>",
 "signature_text":"Jane Wanjiku","field_values":{"ack":true},
 "ip_address":"203.0.113.4","user_agent":"Mozilla/5.0"}
```

What the engine checks, in order:
1. Envelope exists and is not completed/declined/voided.
2. Not expired (`expires_at`); if expired, status becomes `expired`.
3. Signer belongs to the envelope.
4. Token matches the stored hash (constant-time comparison).
5. Signer has not already signed.
6. Sequential order: the signer must be `active` or `viewed`.
7. `verification_code` present when required.
8. Required fields assigned to this signer are filled. A signature-type field
   can be filled from `signature_text`; a date field is filled automatically.

On success the signer's status becomes `signed`, `signed_at`/`verified_at` are
recorded, and a `signature_hash` is computed. If all signers are done the
envelope becomes `completed`, `completed_at` is set and the seal is built;
otherwise the next pending signer in order becomes `active`.

Status codes: `200` success, `401` invalid token, `422` other rule violation
(out of order, missing verification code, required field, already signed).

### Step 6 — Decline or let it expire

```http
POST /v1/envelopes/env_x/decline
{"tenant_id":"gck","signer_id":"patient","token":"<token>","reason":"changed mind"}
```

This marks the signer `declined` and the envelope `declined`. Expired envelopes
reject further signing.

### Step 7 — Verify and get a certificate

```go
ver, err := v.ESign.VerifySeal(ctx, "gck", env.ID)
// ver.DocumentMatch, ver.TranscriptMatch, ver.SignatureValid, ver.KICACompliant, ver.Valid
cert, err := v.ESign.GetCertificate(ctx, "gck", env.ID)
```

```http
GET /v1/envelopes/env_x/verify?tenant_id=gck
GET /v1/envelopes/env_x/certificate?tenant_id=gck
```

The seal contains the algorithm (`Ed25519-SHA256`), key ID, base64 public key,
document hash, transcript hash, signature, sealed-at time and
`kica_compliant: true`. `VerifySeal` re-reads the encrypted blob, recomputes the
transcript, and verifies the signature with the engine's public key. It returns
`valid: false` with a `reason` if the document or signer record changed after
sealing.

### Status reference

| Envelope status | Meaning |
|---|---|
| `draft` | Created, not sent; tokens not generated |
| `sent` | Tokens issued; initial signer(s) active |
| `in_progress` | At least one signer signed, others remain |
| `completed` | All signers signed and sealed |
| `declined` | A signer declined |
| `expired` | Passed `expires_at` |
| `voided` | Cancelled by an administrator |

Signer statuses: `pending`, `active`, `viewed`, `signed`, `declined`.

---

## SDK examples for the same flow

### TypeScript

```ts
import { KenyaComplianceVaultClient } from './sdk/typescript/index.ts';

const api = new KenyaComplianceVaultClient('http://localhost:8090');
await api.uploadDocument({
  tenant_id: 'gck', owner_id: 'patient-1', file_name: 'care.pdf',
  content_base64: Buffer.from(pdfBytes).toString('base64'),
  classification: 'PHI',
});
const envelope = await api.createEnvelope({
  tenant_id: 'gck', document_id: docId, title: 'Care Agreement',
  document_type: 'care_agreement',
  signers: [{ id: 'patient', name: 'Jane', email: 'jane@example.ke' }],
});
const sent = await api.sendEnvelope('gck', envelope.id as string);
const token = (sent.signer_tokens as Record<string, string>).patient;
await api.signEnvelope(envelope.id as string, {
  tenant_id: 'gck', signer_id: 'patient', token, signature_text: 'Jane Wanjiku',
});
console.log(await api.verifySeal('gck', envelope.id as string));
```

The TS SDK validates the payload before sending, escapes IDs in URLs, blocks
excluded document types locally and times out requests after 15 seconds.

### Python

```python
from kenya_compliance_vault import ComplianceVaultClient

api = ComplianceVaultClient('http://localhost:8090')
api.upload_document('gck', 'patient-1', 'care.pdf', pdf_bytes, classification='PHI')
envelope = api.create_envelope({
    'tenant_id': 'gck', 'document_id': doc_id, 'title': 'Care Agreement',
    'document_type': 'care_agreement',
    'signers': [{'id': 'patient', 'name': 'Jane', 'email': 'jane@example.ke'}],
})
sent = api.send_envelope('gck', envelope['id'])
token = sent['signer_tokens']['patient']
api.sign_envelope(envelope['id'], {
    'tenant_id': 'gck', 'signer_id': 'patient', 'token': token,
    'signature_text': 'Jane Wanjiku',
})
print(api.verify_seal('gck', envelope['id']))
```

The Python SDK applies the same local validation, URL escaping and readable
HTTP error messages.

---

## External SignuDoc adapter (only if you have a SignuDoc server)

### Configure

```go
sd := &esign.SignuDocConfig{
    BaseURL:       "https://sign.hospital.co.ke", // absolute http(s) URL
    APIKey:        "sdk_live_...",                 // Bearer token
    WebhookSecret: "whsec_...",                     // required to accept webhooks
    Timeout:       15 * time.Second,                // default if zero
}
v, err := cv.New(cv.Config{AutoMigrate: true, SignuDoc: sd})
```

A relative/malformed `BaseURL` is rejected when dispatching. Without
`WebhookSecret`, every webhook is refused (fail-closed).

### Dispatch

```go
env, err := v.SignuDoc.SendToSignuDoc(ctx, "gck", doc, pdfBytes,
    "Care Consent", "consent_form", signers, fields, "admin")
```

The client POSTs multipart data to `{BaseURL}/api/v1/envelopes` with
`Authorization: Bearer <APIKey>` and an `Idempotency-Key`. The response body may
contain `id` or `envelope_id`; if neither is present a local `sd_...` ID is
generated. A local envelope is saved with `external_provider: "signudoc"` and
that external ID. Responses larger than 1 MiB are rejected.

### Receive webhooks

Point SignuDoc at:

```
POST /v1/webhooks/signudoc
X-SignuDoc-Signature: sha256=<hex hmac>
```

`X-Webhook-Signature` is also accepted. Raw hex and the `sha256=`,
`SHA256=` and `sha256:` prefixes are supported. Supported events:

| Event | Effect on local envelope |
|---|---|
| `envelope.viewed` | `sent` → `in_progress` |
| `signer.signed` | Marks the named signer `signed`, sets `signed_at` |
| `envelope.completed` | Sets `completed`, `completed_at` |
| `envelope.declined` | Sets `declined` |

Unknown events, unknown signers, bad signatures and missing envelope IDs are
rejected. Every accepted webhook is written to the audit chain.

HTTP responses: `200` accepted, `401` bad signature, `422` malformed/unknown
event, `503` webhook secret not configured, `405` wrong method.

---

## API endpoint summary

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/envelopes` | List envelopes (`tenant_id`, `status`) |
| `POST` | `/v1/envelopes` | Create draft envelope |
| `GET` | `/v1/envelopes/{id}` | Get envelope |
| `POST` | `/v1/envelopes/{id}/send` | Issue tokens and activate signers |
| `POST` | `/v1/envelopes/{id}/sign` | Submit a signature |
| `POST` | `/v1/envelopes/{id}/decline` | Decline |
| `GET` | `/v1/envelopes/{id}/certificate` | KICA §83P completion certificate |
| `GET` | `/v1/envelopes/{id}/verify` | Re-verify the seal |
| `POST` | `/v1/webhooks/signudoc` | Ingest signed SignuDoc webhook |

Full request/response details and status codes are in [HTTP API & CLI](api-and-cli.md).

---

## Runnable examples

```bash
go run ./examples/go/esign_workflow
node examples/typescript/input_validation.ts
PYTHONPATH=sdk/python python3 examples/python/input_validation.py
```

The Go example shows the native flow, the KICA exclusion guard, and an external
SignuDoc dispatch with a signed webhook.

## Signing troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ErrKICAExcludedDocument` | §83B category | Use a different process; exclusions are intentional |
| `ErrInvalidSigningToken` | Wrong/reused token, or envelope not sent | Send first; use the exact token once |
| `ErrOutOfOrderSigner` | Sequential routing and earlier signer still pending | Let earlier signers sign first or use `parallel` |
| `verification_code` required | Method is `otp`, `pin` or `biometric` | Collect and pass the code, or use `link` |
| `required field ... must be completed` | Field assigned to signer has no value | Pass `field_values` or `signature_text` |
| `seal verification failed` | Document or signer record changed after sealing | Do not mutate sealed documents/envelopes |
| Webhook returns `503` | No `WebhookSecret` configured | Configure the secret |
| Webhook returns `401` | HMAC mismatch | Sign the exact raw body bytes with the same secret |
