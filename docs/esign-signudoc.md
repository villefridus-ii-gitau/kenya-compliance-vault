# Electronic Signatures (KICA §§83B/83P & SignuDoc Integration)

`kenya-compliance-vault` provides both a **built-in self-hosted SignuDoc-style e-signature engine** and an **HTTP/webhook adapter for `NYLLON-SOFTWARE/SignuDoc`**.

## KICA Statutory Compliance

- **Section 83B Exclusions (`esign.ErrKICAExcludedDocument`)**: Kenyan law excludes wills/codicils, negotiable instruments (cheques, promissory notes, bills of exchange), and documents of title from electronic signatures. `CreateEnvelope` blocks these categories automatically.
- **Section 83P Advanced Electronic Signatures**:
  - **Unique Linkage & Identification**: Each signer has a dedicated ID, email/phone, role, and SHA-256 hashed one-time signing token.
  - **Sole Control**: Supports `verification_method` (`link`, `otp`, `pin`, `biometric`) requiring `verification_code` attestation during `Sign`.
  - **Tamper-Detectability**: On completion, `esign.Engine` computes `DocumentSHA256` + `TranscriptSHA256` and signs both with **Ed25519**. `VerifySeal` and `GET /v1/envelopes/{id}/verify` re-read the encrypted blob and verify both hashes + signature.

## External `NYLLON-SOFTWARE/SignuDoc` Integration

When connecting a standalone SignuDoc deployment:
1. Configure `esign.SignuDocConfig{BaseURL, APIKey, WebhookSecret}` in `vault.Config`.
2. Call `v.SignuDoc.SendToSignuDoc(...)` to upload the PDF to `POST /api/v1/envelopes` with `Authorization: Bearer sdk_...` and `Idempotency-Key`.
3. Point SignuDoc webhooks to `POST /v1/webhooks/signudoc`. `VerifyAndIngestWebhook` checks the HMAC-SHA256 signature (`X-SignuDoc-Signature`) and updates the local envelope and audit chain.
