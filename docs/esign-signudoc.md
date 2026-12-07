# Electronic signatures: native workflow and SignuDoc adapter

This is the complete guide to signing a document with this library. It assumes
you have read [Getting started](getting-started.md) and have a vault `v` and a
`ctx`.

## Signing workflows

| | Native engine (`v.ESign`) | External SignuDoc adapter (`v.SignuDoc`) |
|---|---|---|
| Needs another server? | **No** | Yes, a separately deployed SignuDoc instance |
| Who creates the envelope? | This library | SignuDoc; this library records the external ID |
| Who holds signing tokens? | This library (hashes only) | SignuDoc |
| Signing link and page | You build/host it | SignuDoc provides its own workflow |
| Status updates | Direct `Sign` calls | Signed webhooks from SignuDoc |
| Integrity evidence | Ed25519 seal over the document and signing record | SignuDoc's signed PDF and audit certificate |
| Recommended when | You want self-hosted signing with no extra service | You already operate SignuDoc and need its workflow |

Native signing runs inside the vault. Dispatch and webhooks use the separately
configured SignuDoc instance.

---

## Legal scope and signing evidence

- **KICA §83B — excluded documents.** Wills/codicils, negotiable instruments
  (cheques, promissory notes, bills of exchange) and documents of title cannot
  be e-signed. `CreateEnvelope` and `SendToSignuDoc` reject them with
  `ErrKICAExcludedDocument`. Spellings are canonicalized, so `"Will Codicil"`,
  `"WILL-CODICIL"`, `"Title Deed"` and `"Last Will and Testament"` are all
  blocked. Built-in exclusions include
  `will_codicil`, `will`, `codicil`, `last_will`, `will_and_codicil`,
  `negotiable_instrument`, `negotiable`, `promissory_note`, `bill_of_exchange`,
  `bills_of_exchange`, `cheque`, `cheques`, `document_of_title`, `title_deed`, `title_deeds`,
  `land_title`, `title`.
- The host establishes signer identity and controls delivery of token and
  verification challenges. The service's Ed25519 key seals the signing record
  so later changes are detectable. Assess suitability for the document and
  collect evidence of signer control under the applicable rules.
  [KICA sections 83B and 83O–83P](https://new.kenyalaw.org/akn/ke/act/1998/2/eng%402017-05-04/source)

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
- An explicit `expires_days` is measured from creation. If omitted, sending
  the draft sets a seven-day expiry.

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
  "signer_tokens": {"patient": "<48-character hex token>", "nurse": "<another token>"}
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

For `otp`, `pin` and `biometric`, collect proof through a channel you
control and pass it as `verification_code`. Configure `cv.Config.VerifySigner`
to validate that proof for the tenant, envelope, signer and method.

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
 "signature_text":"Jane Wanjiku","field_values":{"ack":true}}
```

What the engine checks, in order:
1. The native envelope is sent or in progress.
2. The envelope deadline is still in the future.
3. Signer belongs to the envelope.
4. Token matches the stored hash (constant-time comparison).
5. Signer has not already signed.
6. Sequential order: the signer must be `active` or `viewed`.
7. Required fields assigned to the signer are filled. Use `signature_text`
   for a signature field or pass its value in `field_values`. Date fields
   can be filled automatically. The signer supplies signature and initials.
8. The application verifier accepts the proof for OTP, PIN or biometric
   methods. HTTP records the connected peer address and User-Agent header.

On success the signer's status becomes `signed`, `signed_at`/`verified_at` are
recorded, and a `signature_hash` is computed. If all signers are done the
envelope becomes `completed`, `completed_at` is set and the seal is built;
otherwise the next pending signer in order becomes `active`.

HTTP returns `200` on success, `401` for a rejected token or proof,
`409` for a concurrent write, `422` for workflow errors such as a missing
required field, and `503` when the required verifier is unavailable.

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
// Check ver.Valid for the result of document, transcript and signature verification.
cert, err := v.ESign.GetCertificate(ctx, "gck", env.ID)
```

```http
GET /v1/envelopes/env_x/verify?tenant_id=gck
GET /v1/envelopes/env_x/certificate?tenant_id=gck
```

The seal contains the algorithm (`Ed25519-SHA256`), key ID, base64 public key,
document hash, transcript hash, signature and sealed-at time. `VerifySeal`
re-reads the encrypted blob, recomputes the transcript, and verifies the
signature with the engine's public key. The legacy `kica_compliant` field is
false in new seals and verification responses. Consumers should use `valid`
for cryptographic integrity and assess legal suitability in the host workflow.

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

## External SignuDoc adapter

### Configure

```go
sd := &esign.SignuDocConfig{
    BaseURL:       "https://sign.hospital.co.ke",
    APIKey:        "sdk_live_...",                 // Bearer token
    WebhookSecret: webhookSecret,                  // whsec_ from SignuDoc
    Timeout:       15 * time.Second,                // default if zero
}
v, err := cv.New(cv.Config{AutoMigrate: true, SignuDoc: sd})
```

Configure an HTTPS URL and store the API key and webhook secret securely.
Local development can use a loopback HTTP URL. The webhook returns `503`
until its secret is configured.

### Dispatch

```go
env, err := v.SignuDoc.SendToSignuDoc(ctx, "gck", doc, pdfBytes,
    "Care Consent", "consent_form", signers, fields, "admin")
```

Confirm the provider's permitted-use requirements before calling
`SendToSignuDoc`. Give each signer a signature field and supply the page and
fractional coordinates. Signer IDs become SignuDoc references and the `otp`
method uses SignuDoc email verification.

The client sends multipart `file` and `data` parts to
`{BaseURL}/api/v1/envelopes` and requests immediate sending. A successful
response must contain an external envelope ID. The adapter persists that
mapping after dispatch. If dispatch yields an uncertain result, reconcile
the envelope in SignuDoc before starting a new request. Each call generates
its own idempotency key. Check the provider's multipart limits for your
deployment. [SignuDoc API guide](https://github.com/NYLLON-SOFTWARE/SignuDoc/blob/main/docs/api.md#a-first-envelope-in-one-call)

### Receive webhooks

Point SignuDoc at:

```
POST /v1/webhooks/signudoc
Webhook-Id: <delivery ID>
Webhook-Timestamp: <Unix seconds>
Webhook-Signature: v1,<base64 HMAC>
```

The verifier checks the ID and timestamp with the raw body, and accepts
deliveries within five minutes of the server clock. The provider's
`webhook.test` receives `204`. [SignuDoc webhook protocol](https://github.com/NYLLON-SOFTWARE/SignuDoc/blob/main/docs/api.md#webhooks)

| Event | Effect on local envelope |
|---|---|
| `envelope.sent` | Confirms the recorded sent state |
| `signer.viewed` | `sent` → `in_progress` |
| `signer.signed` | Marks the named signer `signed`, sets `signed_at` (rejected if an earlier sequential signer has not signed yet) |
| `envelope.completed` | Sets `completed` and records `completed_at`; rejected unless every signer is signed (locally or in the signed snapshot) — send `signer.signed` per signer first |
| `envelope.declined` | Sets `declined` |
| `envelope.voided` | Sets `voided` |
| `envelope.expired` | Sets `expired` |

Repeated events that have already been applied leave the state at its
recorded revision. State changes attempt to append an audit entry. A
legacy custom provider can use a secret without the `whsec_` prefix and
send a hex raw-body HMAC via `X-SignuDoc-Signature` or `X-Webhook-Signature`.

HTTP returns an envelope ID and status on `200`. Errors include `401` for
invalid signatures, `409` for a concurrent update or ambiguous envelope ID,
`422` for a malformed event or missing mapping, and `503` for an
unconfigured secret.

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
| `GET` | `/v1/envelopes/{id}/certificate` | Envelope evidence and seal verification result |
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
