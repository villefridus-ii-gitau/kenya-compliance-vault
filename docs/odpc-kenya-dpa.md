# Kenya DPA 2019 / ODPC workflows

This guide explains each compliance workflow, what the library stores, and what
it computes for you. It is an engineering reference, not legal advice.

## Statutory alignment at a glance

| Capability | Legal basis | Service / endpoint |
|---|---|---|
| Consent capture and withdrawal | DPA §§2, 32, 33 | `v.Consent`, `POST /v1/consents` |
| Data subject requests and portability | DPA §§26–36, Regs 2021 | `v.DSAR`, `/v1/dsar` |
| Breach reporting and ODPC notice | DPA §43 | `v.Breach`, `/v1/breaches` |
| Cross-border transfer guard | DPA §§48–49 | `v.Transfer`, `/v1/transfers/evaluate` |
| Retention, legal holds, disposal, licence alerts | DPA §25, Reg. 35 | `v.Retention`, `/v1/retention/*` |
| Immutable audit trail | DPA §§25, 41 | `v.Audit`, `/v1/audit` |
| PII/PHI redaction | DPA §25, §41 | `redaction` package, `POST /v1/redact` |
| E-signatures | KICA §§83B, 83P | `v.ESign`, `/v1/envelopes` |
| Overall readiness score | DPA 2019 / ODPC | `v.Readiness`, `GET /v1/compliance/readiness` |

---

## 1. Consent (DPA §§32–33)

An explicit consent record proves that processing was lawful. Required fields:
`subject_id`, `purpose`, `policy_version`. Defaults: `subject_type: "patient"`,
`lawful_basis: "consent"`, `proof_method: "explicit_affirmative"`.

```go
rec, err := v.Consent.Grant(ctx, odpc.GrantConsentRequest{
    TenantID: "gck", SubjectID: "patient-1", Purpose: "home_care",
    PolicyVersion: "v3", LawfulBasis: "consent",
    ProofIP: "203.0.113.4", ProofMethod: "esign", ActorID: "admin",
})
```

For a child (`IsMinor: true`), `GuardianID`, `GuardianName` and
`GuardianRelation` are mandatory; otherwise `ErrGuardianConsentRequired` is
returned (`422` over HTTP). Negative `expires_in_days` is rejected.

Check and withdraw:

```go
ok, rec, err := v.Consent.HasValidConsent(ctx, "gck", "patient-1", "home_care")
_, err = v.Consent.Withdraw(ctx, "gck", rec.ID, "admin")
```

`HasValidConsent` only returns `true` for an active, unexpired grant; it marks
expired records as `expired` as it encounters them. Every grant/withdrawal is
audited with the actor, subject, purpose and policy version (PII-redacted).

---

## 2. DSAR rights (DPA §§26–36)

| Right | Value | Deadline |
|---|---|---|
| Access | `access` | 7 days |
| Objection | `objection` | 7 days |
| Rectification | `rectification` | 14 days |
| Erasure | `erasure` | 14 days |
| Restriction | `restriction` | 14 days |
| Portability | `portability` | 14 days |

Aliases such as `delete`, `rectify`, `object`, `restrict` and `ACCESS` are
normalized; unknown rights are rejected with a suggestion.

```go
req, err := v.DSAR.Submit(ctx, odpc.SubmitDSARRequest{
    TenantID: "gck", SubjectID: "patient-1", RightType: store.RightAccess,
})
// req.DueAt is computed automatically.

_, err = v.DSAR.Complete(ctx, "gck", req.ID, "export provided", nil, "admin")
_, err = v.DSAR.Reject(ctx, "gck", req.ID, "statutory exemption applies", "admin")

pkg, err := v.DSAR.BuildPortabilityExport(ctx, "gck", "patient-1")
overdue, err := v.DSAR.ListOverdue(ctx, "gck", time.Now().UTC())
```

The portability package is a map with `schema: "ke.odpc.data-portability.v1"`,
`generated_at`, `tenant_id`, `subject_id`, `consents`, `documents` and
`dsar_history`. Statuses: `received`, `in_review`, `completed`, `rejected`.
Overdue open requests reduce the readiness score.

---

## 3. Breach notification (DPA §43)

```go
inc, err := v.Breach.Report(ctx, odpc.ReportBreachRequest{
    TenantID: "gck", Title: "Misdirected email", Description: "Care plan sent to wrong address",
    ReportedByRole: "processor", SensitiveData: true, AffectedCount: 12,
    RiskLevel: "high", ActorID: "admin",
})
_, err = v.Breach.NotifySubjects(ctx, "gck", inc.ID, "admin")
_, err = v.Breach.NotifyODPC(ctx, "gck", inc.ID, "admin")
notice, err := v.Breach.GenerateODPCNotice(ctx, "gck", inc.ID)
```

Deadlines derived from `discovered_at`:
- `processor_notify_by` = discovery + 48 hours.
- `odpc_notify_by` = discovery + 72 hours.

`reported_by_role` accepts `controller`/`processor` plus `data_controller`/
`data_processor`. `risk_level` accepts `low`, `medium`, `high`, `critical` and
aliases `moderate`/`severe`; capitalised values like `"HIGH"` are normalized so
the high-risk notification flag works correctly. Negative `affected_count` is
rejected.

The generated notice includes the authority, statutory basis, incident ID,
nature of breach, data categories, affected count, risk level, discovery time,
the 72-hour deadline, whether notification was within SLA, and the high-risk
subject-notice requirement. Unnotified and overdue breaches appear in the
readiness report.

---

## 4. Cross-border transfers (DPA §§48–49)

```go
tr, err := v.Transfer.EvaluateAndRecord(ctx, odpc.EvaluateTransferRequest{
    TenantID: "gck", DestinationCountry: "US", RecipientName: "Cloud Vendor",
    SensitiveData: true, Mechanism: store.MechanismSCC, DPIAID: "dpia-7",
    ActorID: "admin",
})
```

If the destination is `KE`, the mechanism becomes `domestic` and the transfer is
approved. Otherwise:

| Mechanism | Value | Extra requirement |
|---|---|---|
| Adequate safeguards / ODPC adequacy | `adequate_safeguards` | None |
| Standard contractual clauses | `standard_contractual_clauses` (`scc`) | DPIA for sensitive data |
| Binding corporate rules | `binding_corporate_rules` (`bcr`) | DPIA for sensitive data |
| Explicit consent | `explicit_consent` | Active `consent_id` |
| Contract necessity | `contract_necessity` | DPIA for sensitive data |
| Public interest | `public_interest` | DPIA for sensitive data |
| Legal claims | `legal_claims` | DPIA for sensitive data |

A blocked transfer is still **saved with `approved: false` and a
`rejection_reason`** and returns `ErrCrossBorderTransferBlocked`. This keeps an
audit trail of attempted non-compliant transfers; the readiness report lists
them as informational findings.

---

## 5. Retention, legal holds and licences (DPA §25 / Reg. 35)

```go
pol, err := v.Retention.RegisterPolicy(ctx, &store.RetentionPolicy{
    TenantID: "gck", Name: "care records", Category: "consent_form",
    RetentionDays: 365, DisposalAction: "anonymize",
})

_, err = v.Retention.PlaceLegalHold(ctx, "gck", doc.ID, "litigation", "admin")
due, err := v.Retention.ListDueForDisposal(ctx, "gck", time.Now().UTC())
_, err = v.Retention.DisposeDocument(ctx, "gck", doc.ID, "admin") // fails while held
_, err = v.Retention.ReleaseLegalHold(ctx, "gck", doc.ID, "admin")
```

`disposal_action` accepts `delete`, `anonymize`, `archive` plus aliases
(`destroy`, `anonymise`, `retain`). Policies require a name and positive
`retention_days`. Disposal deletes the encrypted blob and records
`disposed_at`; it refuses while `legal_hold` is true (`ErrLegalHoldActive`).

Licences:

```go
_, err = v.Retention.RegisterLicense(ctx, &store.ComplianceLicense{
    TenantID: "gck", EntityType: "facility", EntityID: "gck-main",
    LicenseType: "facility_licence", LicenseNumber: "LIC-123",
    IssuingAuthority: "Ministry of Health", ExpiresAt: expiry,
})
expiring, err := v.Retention.ListExpiringLicenses(ctx, "gck", 30, time.Now().UTC())
```

Status is computed as `active`, `expiring_soon` (within the warning window) or
`expired`. Revoked licences are skipped.

---

## 6. Audit trail and redaction

Every service writes to `v.Audit`. Details are passed through
`redaction.RedactMap` before being hashed and stored, so phone numbers, emails,
KRA PINs, national IDs and sensitive keys (including `"Full Name"` and
`"full-name"`) never enter the log. Verify with:

```go
chain, err := v.Audit.VerifyChain(ctx, "gck")
// chain.Valid, chain.EntryCount, chain.HeadHash, chain.BrokenAtSequence, chain.Reason
entries, err := v.Audit.List(ctx, store.Filter{TenantID: "gck"})
```

See [Architecture & storage](architecture.md) for the hash-chain construction.

---

## 7. Readiness report

`v.Readiness.Check(ctx, tenantID)` produces:

- `score` starting at 100, reduced for problems.
- `compliant: false` when a serious problem exists.
- `findings` with `severity` (`error`, `warning`, `info`), `code`, statutory
  `reference` and human-readable `message`.
- Counts: audit entries, overdue DSARs, unnotified/overdue breaches, expired and
  expiring licences, documents due for disposal, blocked transfers.

| Finding code | Trigger |
|---|---|
| `AUDIT_CHAIN_BROKEN` | Any chain verification failure (−40) |
| `DSAR_SLA_OVERDUE` | Open requests past due date (−10 each, max −25) |
| `BREACH_72H_OVERDUE` | Unnotified breaches past 72 h (−30) |
| `BREACH_PENDING_ODPC_NOTICE` | Open unnotified breaches (−5) |
| `REGULATORY_LICENSE_EXPIRED` | Expired licences (−10 each, max −20) |
| `REGULATORY_LICENSE_EXPIRING` | Licences expiring within 30 days (−5) |
| `RETENTION_DISPOSAL_DUE` | Documents past retention (−5) |
| `BLOCKED_TRANSFERS_RECORDED` | Blocked transfers (info) |

The score is clamped at 0. CLI `compliance-check` exits `2` when
`compliant: false`.

---

## HTTP examples

```http
POST /v1/consents
{"tenant_id":"gck","subject_id":"patient-1","purpose":"home_care","policy_version":"v3"}

POST /v1/dsar
{"tenant_id":"gck","subject_id":"patient-1","right_type":"access"}

POST /v1/breaches
{"tenant_id":"gck","title":"Misdirected email","sensitive_data":true,"risk_level":"high"}

POST /v1/transfers/evaluate
{"tenant_id":"gck","destination_country":"US","recipient_name":"Vendor",
 "sensitive_data":true,"mechanism":"scc","dpia_id":"dpia-7"}

GET /v1/compliance/readiness?tenant_id=gck
```

Full status codes and response shapes are in [HTTP API & CLI](api-and-cli.md).
