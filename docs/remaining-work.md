# Remaining work and known limitations

This document records everything the misuse-resistance audits found that was
**not** fixed, was fixed only partially, or is intentionally kept behaviour.
It is the honest backlog behind the hardening commits: if an item surprises
you, it should be written down here first.

Categories:

- **Intentional behaviour** — decided on purpose; changing it would break a
  documented contract. Listed so nobody "fixes" it by accident.
- **Known limitation** — a real gap with a bounded blast radius.
- **Not verified** — no test coverage exists today (locally or in CI).
- **Future work** — improvements worth doing, not defects.

## Intentional behaviour (decided, documented in code)

| Area | Behaviour | Why |
|---|---|---|
| Consent defaults | Empty `lawful_basis` defaults to `consent`; empty `subject_type` defaults to `patient` | The consent service's purpose is capturing consent; `proof_method` no longer defaults (recorded honestly as `unspecified`) |
| Retention registration | `RegisterPolicy` always activates the policy (`Active=true`) | A `bool` cannot distinguish "unset" from "explicitly false" for Go callers. The HTTP API rejects client-supplied `active`/`created_at`/`id` outright, so this is unreachable from the wire |
| Disposal | Calling `DisposeDocument` directly on a document with no schedule (`RetainUntil == nil`, no policy) deletes it immediately | A direct call is an explicit operator instruction. Scheduled sweeps (`ListDueForDisposal`) never select unscheduled documents |
| JSON case policy | JSON field names match case-insensitively (`SUBJECT_ID` accepted, Go stdlib behaviour); query parameters, routes and status filters are case-sensitive (status values are canonicalised) | Inherited stdlib leniency for bodies; strictness where silent wrong results were possible |
| `RandomToken(0)` | 0 silently defaults to 24 bytes; negative sizes now error | Zero-as-default is documented on the facade |
| Redaction depth cap | Structures nested >~256 deep truncate to `nil` | Privacy-safe direction (PII can never leak through the cap); harmless data below the depth is also dropped. Documented on `RedactValue` |
| `store.Filter` pagination | `Limit <= 0` means unlimited; negative `Offset` clamps to 0 | Long-standing semantics across all three store backends; changing them would silently truncate existing callers' result sets |
| Attestation expiry | `ExpiresAt` zero means "does not expire" | Some evidence kinds legitimately never expire. Zero `CollectedAt` **is** rejected as invalid evidence |
| SignuDoc dispatch signers | Locally stored signers stay `pending` after dispatch (envelope is `sent`) | The provider drives signer state via webhooks; there is no local activation step to mirror |
| Break: bare `envelope.completed` | A completed event is now rejected unless every signer is signed (locally or in the signed snapshot) | Security posture over backward compatibility: legacy providers that send only a bare completed event (no `signer.signed`, no snapshot) will be rejected with a 422 naming the unsigned signer. Send per-signer events first |
| Key/signature encodings | AES keys accept hex/base64 forms; Ed25519 verification accepts std/raw/URL-safe base64 and hex; webhook HMAC accepts base64 | These encodings are unambiguous (raw sizes differ), but note the same signature/key bytes now have multiple valid string forms — verification is lenient by design |
| KICA fuzzy rejection | Document types within edit distance 2 of an excluded type (or containing `will`/`codicil`/`testament`/`cheque`/`negotiable`/`promissory` tokens) are refused | Fail-closed reading of §83B. Exotic legitimate types near those words (e.g. a hypothetical `wills_portfolio`) will be refused and must be renamed |

## Known limitations

| Area | Limitation | Impact |
|---|---|---|
| Breach validation | `affected_count: 0` is accepted (only negative is rejected); no upper sanity cap | An ODPC notice can report 0 affected subjects for a sensitive breach if the caller omits/zeroes the count. Description and title are required |
| Transfer consent scope | Scope/category coverage is only enforced when the consent has a non-empty `Scope` **and** the request supplies `DataCategories`; purpose coverage only when the caller states `Purpose` | A scope-less consent still covers any category-bearing sensitive transfer (tenant/subject/lawful-basis/expiry are always checked) |
| DSN inference | Scheme-less DSNs are assumed SQLite | A keyword-style PostgreSQL/MySQL DSN (`host=… dbname=…`) with no explicit dialect is treated as an SQLite path and fails at ping with a confusing error. Set `Dialect` explicitly for keyword DSNs |
| Dialect coverage | Only postgres/mysql/sqlite have built-in drivers; `sqlserver`/`oracle` work via a caller-supplied `*sql.DB`; redshift/cockroach/etc. are rejected | Users on those engines must wire their own driver and accept the portable-fallback paths (see below) |
| Convenience constructors | `OpenVault`/`OpenSharedVault` use in-memory blobs and generated signing keys | Records survive in the DB but blobs/signing identity do not survive restart. Documented in the README; still a trap for skimmers |
| Tenant format | Any non-blank tenant up to 128 bytes is accepted (including `../escape`-style strings) | Tenant IDs are opaque store keys, never filesystem paths, so this is safe — but there is no format policy to lean on for routing rules |
| HTTP `actor_id` on lists | List endpoints accept `actor_id` in the whitelist but ignore it (no per-actor filtering exists) | A caller filtering by actor gets an unfiltered list rather than an error. Unknown parameters are rejected; this one known-but-unused parameter is tolerated for symmetry with `tenant_id` |
| SQLServer/Oracle paths | Portable fallback upsert, `OFFSET/FETCH` paging and DDL restrictions are code-reviewed only | Automatic migration is unavailable for these dialects; behaviour against real servers is unverified (below) |
| `migrationguard` scope | CI scans only the `migrations` and `store/sql` trees | Destructive SQL in `.sql` files elsewhere in the repo is not gated by default |

## Not verified (no coverage today)

| Area | Gap |
|---|---|
| SQLServer / Oracle | No live-server tests anywhere; only SQLite/PostgreSQL/MariaDB run in CI |
| Postgres/MySQL outbox | The SQL outbox (claim/lease/unique-violation paths) is unit-tested on SQLite only; CI's Postgres/MariaDB job covers the core store conformance suite (`./store`), not the outbox dialect specifics |
| Fuzzing | No fuzz targets exist. JSON decoding, webhook ingestion, redaction and DSN parsing are hand-tested only |
| Stress/load | No load, soak, or chaos testing. CI runs a 100× benchmark *smoke* (`audit`, `redaction`) plus unit tests; behaviour with very large audit chains / document counts is extrapolated from the indexed queries, not measured |
| Race detector breadth | `-race` runs only on the Linux + Go 1.27 CI leg; Windows/macOS legs never race-test |
| Static analysis breadth | staticcheck and govulncheck run only on the Linux + Go 1.27 leg (govulncheck's result is toolchain/dependency-based, so single-leg is sufficient there) |
| Go version breadth | Only Go 1.27.x is matrixed now. The `go 1.26.0` directive in `go.mod` says the language level is 1.26-compatible, but no 1.26 toolchain exercises it (the pinned `toolchain go1.27.4` plus `GOTOOLCHAIN: local` in CI make a 1.26 leg unbuildable) |
| Examples | The five Go examples run in CI (Linux only). The Python and TypeScript examples under `examples/` are never executed in CI |
| Embedded UI | The Studio UI (`ui/`) has no automated tests beyond being served; its fetch calls are covered only indirectly by the API suites |
| Browsers / Python versions | TypeScript SDK is tested on Node 24 only (the browser claim in its docstring is unverified); Python SDK on the runner's system Python only |
| Coverage | No coverage collection or gate anywhere in CI |

## Future work (improvements, not defects)

| Item | Notes |
|---|---|
| Fuzz targets + CI fuzz smoke | For `decodeBody`, webhook ingestion (`esign`), `redaction`, and DSN/dialect parsing (`values`, `store/sql`) |
| Nightly stress workflow | Longer benchmarks, full `-race` on all OSes, SQLite+Postgres soak with large audit chains; separate from the per-push 15-minute budget |
| Coverage gate | `go test -cover` with a floor, reported as an artifact/PR comment |
| Release/CD workflow | Tag-triggered release building the CLI for linux/darwin/windows with checksums (and ideally signing/SBOM). Library consumers currently rely on the module proxy; no binaries are published |
| OpenAPI drift check | Handlers are strict about unknown fields now, but the API docs are maintained by hand; generating/verifying an OpenAPI spec against the route catalog would prevent doc drift |
| Strict-proof mode for consent | An opt-in vault setting to require a real `proof_method` (reject `unspecified`) for deployments that want zero-evidence-free consent records |
| Tenant ID format policy | Optional allow-list pattern for tenant IDs for hosts that mint them from untrusted input |

## Recently closed (for context)

These were the headline audit findings and are fixed; kept here so the
history above is not re-litigated without new evidence:

- Nil contexts/receivers and zero-value structs panicking across public APIs
- Misspelled JSON fields silently defaulting (including a DPA §33 guardian-guard bypass)
- Misspelled dialects silently falling back to in-memory/SQLite storage
- Panicking decision gates crashing `Decide`; CRITICAL reasons overridden by `passed=true`
- KICA §83B evasion via plurals/rephrasings; unsigned `envelope.completed` sealing
- Cross-tenant policy/license ID overwrite; disposal pending-flag policy bypass
- `http.MaxBytesReader` header race (GO-2026-6859) — internal bounded reader + pinned toolchain
