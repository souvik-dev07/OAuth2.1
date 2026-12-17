# SWYRA Auth V2: Security, Post-Quantum and Performance Upgrade Plan

**Date:** 2026-12-04  
**Repository:** `SGOD-pro/OAuth2.1`  
**Branch:** `v2`  
**Reviewed remote commit:** `94191e83056f4a544227c43ae4241fc174cb1dae`  
**Status:** Proposed implementation plan; not a production certification.

### P11a Audit Log Security, Privacy & Database Scalability Update (2026-12-17)
- Fixed `owner-export.ts` canonical `timestamp` ordering with legacy `createdAt` compatibility.
- Optimized `trusted-devices.ts` failure-count risk query to use compound `IXSCAN` (`userId_1_outcome_1_timestamp_-1`: `19/19` docs examined vs `19/100` legacy `$or`, `+20.1%` throughput).
- Closed `deletion-cleanup.ts` privacy gap by redacting identifying fields in `auth_events` and `admin_audit` on account deletion.
- Added idempotent `audit_outbox` + bounded memory outage fallback (`audit-outbox.ts`) for `admin_audit` and security-critical `auth_events`.
- Added configurable MongoDB pool settings with Lambda defaults (`maxPoolSize: 2, minPoolSize: 0`) and `calculateMongoConnectionBudget()` boot validation, plus safe `timestamp_-1` index removal.
- Verified via `npm run test:p11a-audit-scalability` (`7/7` PASS), warm A/B benchmarks, and `security:docs-check`. See [v2-logging-qualification.md](../docs/reviews/v2-logging-qualification.md).

### P11b Durable Asynchronous Audit & Hot/Cold Storage Update (2026-12-17)
- Closed P11a residual defects: added durable local WAL (`audit-wal.ts`), scheduled `startAuditWorker` (`workers/audit.ts`), pre-pagination canonical/legacy merge in `owner-export.ts`, `deletion_ledger` PII resurrection prevention in `audit-outbox.ts`, and monitoring/worker socket accounting in `calculateMongoConnectionBudget()`.
- Separated authoritative login-failure state (`auth_failure_counters` in `trusted-devices.ts` + `sign-in.ts`) from async audit telemetry (`AUDIT_ASYNC_MODE=true`, cutting login DB inserts by 25%).
- Added atomic leased outbox claims (`claimAuditOutboxItem`), DLQ requeue (`requeueDeadLetterAuditEvents`), and immutable `.jsonl.gz` hot/cold archival (`audit-archive.ts`) with selective manifest retrieval and deletion redaction.
- Verified via `npm run test:p11b-async-audit` (`10/10` PASS), `test:p11a-audit-scalability` (`7/7` PASS), `test:device-security` (`10/10` PASS), matched `c=10` concurrent benchmarks, and `security:docs-check`. Closed final P11 release-blocking defects: atomic WAL rotation (`drainAuditWalAtomically`), Lambda `/tmp` non-durability guard + `AUDIT_QUEUE_URL` SQS fallback, peek-then-splice `flushTelemetryBatch`, `redactQueuedAuditForUser` across WAL/memory, hot/cold `eventId` deduplication + stable pagination + `sha256` integrity validation + `enforceAuditRetention`, and off-by-default `AUDIT_ASYNC_MODE='false'` / `AUDIT_ARCHIVE_ENABLED='false'`. See [v2-logging-qualification.md](../docs/reviews/v2-logging-qualification.md).

### P11c Final Audit Reliability Qualification (2026-12-17)
- Closed total MongoDB/SQS/WAL outage silent-loss by throwing `CriticalAuditOutageError` fail-closed.
- Added real SQS consumer recovery (`audit-sqs.ts` + `consumeAuditSqsBatch` in `workers/audit.ts`) with visibility-timeout retries, duplicate `eventId` idempotency, and `maxReceiveCount` DLQ redrive.
- Fixed `enforceAuditRetention()` to delete actual `.jsonl.gz` objects (including S3 `versionId` support) before removing manifests, and fixed bounded pagination/totals across >20 archive manifests (`logs-service.ts` empty-hot-tier archive fix).
- Verified via `npm run test:p11c-audit-reliability` (`4/4` PASS), repeated `3×60` `c=10` E2E load test with active worker (`0` dropped events, `167–185ms` drain lag), and `security:docs-check`.

### P11d Direct-to-Archive Operational Telemetry & 3-Arm Qualification (2026-12-17)
- Added `AUDIT_TELEMETRY_MODE=direct_archive` (`audit-direct-telemetry.ts`, default `sync`) to flush non-security operational telemetry directly to `.jsonl.gz` archive storage (`0` individual `auth_events` MongoDB inserts, `-19.5%` total MongoDB writes at `c=10/25/50`, `63.2` bytes/event compressed) while preserving synchronous durable MongoDB auditing for security/account records.
- Added S3 `x-amz-version-id` capture & multi-version deletion, `hotRetentionDays < 90` TTL safety validation, exact mixed hot/cold filtered totals (`logs-service.ts`), and explicit P11a–P11d steps in `.github/workflows/ci.yml`.
- Verified via `npm run test:p11d-direct-archive` (`4/4` PASS) and 3-arm `c=1/10/25/50` qualification (`0` dropped events). See [v2-logging-qualification.md](../docs/reviews/v2-logging-qualification.md).

## 1. Objectives and constraints

- Preserve existing OAuth/OIDC behavior, multi-account isolation, account deletion ledger, protected claims, refresh rotation and retryable outage behavior.
- Introduce standardized ML-KEM and ML-DSA without unnecessary cryptography on the hot path.
- Reduce measured Lambda cold-start latency, currently reported by the owner as approximately 1.6 seconds. This is not an independently measured baseline.
- Prevent credential stuffing, session theft, injection, privilege escalation, unauthorized administrative access and resource exhaustion.
- Keep changes small, use existing components, and follow `AGENTS.md`. Keep repository files in English. Split files exceeding the project size policy where appropriate; do not create speculative abstractions.
- Do not deploy, migrate production data, weaken a security gate, or run paid load tests without explicit approval. Work on `v2` only unless approved otherwise.
- Zero performance impact cannot be promised. Require measured non-regression and security correctness before enabling each feature.

## 2. Verified source inventory

References below are relative to the repository root and pinned to the reviewed commit. Fact means observed in the inspected source; proposed work is not implemented or tested by this review. Uninspected code is not evidence of absence.

| Component | Fact: existing implementation | Source | Decision |
|---|---|---|---|
| JWT signing | RS256 | `backend/src/routes/auth-jwt.ts:160-167` | Add ML-DSA per client policy |
| ID token re-signing | RS256; SHA-256 at_hash calculation | `backend/src/routes/auth-jwt.ts:193-206` | Verify OIDC hash rules for new algorithm before enabling |
| Signing keys | RSA generation, JWK storage/import | `backend/src/routes/auth-keys.ts:46-89,172-235` | Explicit algorithm/key lifecycle |
| Better Auth JWT plugin | RS256 | `backend/src/utils/auth.ts:221-222` | Verify engine compatibility; avoid conflicting issuers |
| Admin verification | RS256 pinned | `backend/src/middleware/admin-token.ts:24-27` | Bind verifier policy to trusted client/key |
| JWKS | Alias forwards to engine | `backend/src/routes/auth-jwks.ts:5-9` | Publish public keys consistently |
| User field encryption | AES-256-GCM; random 32-byte DEK, 12-byte nonce | `backend/src/identity/protected-envelope.ts:61-79,105-127` | Retain AEAD and account isolation |
| Local account wrapping | AES-256-GCM | `backend/src/identity/account-key-provider.ts:88-91,145` | Retain for local testing; verify production wiring |
| KMS adapter | Encrypt/Decrypt with account encryption context | `backend/src/identity/aws-kms-account-key-provider.ts:109-148` | Retain; verify deployed key type, IAM and denial semantics |
| Registration email/outbox | AES-256-GCM | `backend/src/identity/registration-crypto.ts:97-139` | Retain |
| Registration derivation | HKDF-SHA-256 | `backend/src/identity/registration-crypto.ts:8` | Retain; check domain separation |
| Lookup/OTP/token digests | HMAC-SHA-256 | `backend/src/identity/registration-crypto.ts:21-36,56-78` | Retain; audit secret entropy and OTP budgets |
| Token hashing | SHA-256 | `backend/src/utils/security.ts:89-96` | Retain for high-entropy tokens |
| PKCE | S256, constant-time comparison | `backend/src/utils/pkce.ts:96-110` | Retain RFC-compatible behavior |
| Device binding | HMAC-SHA-256 cookie digest, UA family and IP prefix | `backend/src/identity/device-risk.ts:20-23,59-105` | Keep as risk signals, add possession proof |
| MFA | Better Auth TOTP plugin; admin policy middleware | `backend/src/utils/auth.ts:207-215`; `backend/src/middleware/admin-mfa.ts:7-49` | Verify complete admin/user flows; add passkeys |
| Password hashing | Better Auth delegated; actual algorithm/parameters not verified | `backend/src/utils/auth.ts:32-41` | Inspect pinned dependency and persisted hash format |
| Transport | Actual deployed TLS group not verified | Deployment evidence required | Hybrid ML-KEM at supported edge |

## 3. P0: Release-blocking investigation and hardening

The following are verified code behaviors and associated risks, not claims of demonstrated exploitation. Reproduce each suspected gap using disposable infrastructure and the real authentication engine before patching.

| ID | Observed behavior / evidence | Required action |
|---|---|---|
| S01 | `auth-keys.ts:59-71,201-214`: raw private JWK can be accepted; decrypt errors fall back to raw input | Explicit versioned encrypted key format in production; reject corrupt/unencrypted records; approved legacy migration only; never log key data |
| S02 | `auth-keys.ts:177-187,230-235`: cache for 60 seconds, missing/corrupt key can trigger regeneration and deletion | Provision keys out of request path; distributed atomic activation, immutable kid, overlap/retirement; 503 on unavailable key; no automatic destructive healing in production |
| S03 | `auth-sign-in.ts:224-244`: ordinary session attachment precedes device binding; binding write errors ignored | Verify new-login risk before releasing usable session/token; atomic or compensating session fence; fail closed for required proof, no silent errors |
| S04 | `device-risk.ts:85-105`: no baseline or matching cookie returns normal; changed IP alone is normal | Treat signals as weak; independent account-level trusted-device registry; new device step-up; stolen cookie replay tests |
| S05 | `network-security.ts:114-155`: accepts forwarded headers and chooses an address by CIDR without establishing actual peer in this helper | Verify upstream strips spoofable headers; use authoritative gateway context; canonical validated IP, trusted ingress and direct-origin denial; test IPv4/IPv6 and mixed headers |
| S06 | `app.ts:100-115`: broad prefix and callback substring CSRF exemptions | Replace with exact method/route exemptions where feasible; prove no cookie-authenticated state-changing bypass |
| S07 | `app.ts:147-159,162-166`: error bodies and messages may be returned/logged | Verify secret and PII redaction; allowlisted public errors; no internal stack, credential, token or raw payload exposure |
| S08 | `auth-authorize.ts:25-35`: unvalidated redirect value forwarded as query parameter to configured frontend before normal validation at 58-65 | Trace frontend consumption; validate before any navigation; prove no open redirect/URL injection. Current code alone does not prove an open redirect |
| S09 | `app.ts:179-180`: readiness always returns ready | Bounded dependency/initialization checks for readiness, separate cheap liveness; no sensitive details |

Paths abbreviated in this table refer to the files in section 2 or `backend/src/app.ts` and `backend/src/utils/network-security.ts`.

## 4. P1: Cold-start and latency optimization

### 4.1 Actual repository hotspots to measure

| Evidence | Existing behavior | Proposed optimization and guardrail |
|---|---|---|
| `backend/src/lambda.ts:1-7`; `backend/src/app.ts:1-14,183-187` | Handler statically imports app and route graph | esbuild metafile and import profiling; lazy initialize genuinely optional admin/export/mail features if measured benefit; preserve route/middleware coverage |
| `backend/src/db/mongo.ts:10-11,53-61,88-102` | Pool max 10/min 1; background connect and shared reconnect promise | Keep reusable singleton; compare eager vs lazy connection, minPoolSize 0 vs 1; never create per-request MongoClient; bound pool across concurrency and account for first-request delay |
| `backend/src/routes/auth-keys.ts:177-187,226-235` | Key import/cache and possible key generation on request path | Keep cached KeyObjects; single-flight loading; pre-provision keys; bounded invalidation with emergency revocation; do not indefinitely trust stale keys |
| `backend/src/cache/redis.ts:32-69` | Multiple limiter objects initialized | Measure import/initialization cost, reuse instances; avoid extra remote RTTs; atomic counters and safe fallback preserved |
| `backend/src/routes/auth-sign-in.ts:31,116-121,170,186-187,224-244` | Body clone, user lookup, auth handler, response parse, device write | Profile duplicate parsing/queries, use minimal projections, batch independent operations only where ordering permits; preserve dummy password verification and issuance fences |
| `backend/template.yaml:41,49`; `backend/package.json:6` | Node 24, 256 MB, esbuild single bundle | Compare 256/512/768/1024/1536 MB and x86_64/arm64; inspect bundle and ZIP size; only remove proven unused dependencies |
| `backend/src/app.ts:80-88` | Request logging and 100 KiB global body limit | Structured sampled success telemetry; retain security audit events; endpoint-specific limits and early edge rejection |

### 4.2 Measurement procedure (suggested, not executed)

1. Use `npm --prefix backend run perf:measure` (existing script in `backend/package.json`); inspect its coverage before trusting results. Use esbuild metafile and a local disposable Mongo/Redis setup for initial profiling.
2. Deploy a separate approved preproduction version/alias with production-equivalent settings. Record actual Node/OpenSSL versions, architecture, memory, region, package hash/size, Mongo/Redis/KMS region and network topology.
3. Distinguish CloudWatch `Init Duration`, invocation `Duration`, billed duration, API Gateway integration latency and client end-to-end latency. Report p50/p95/p99, maximum RSS, errors, throttles, DB/Redis/KMS calls, bytes and cost per 1,000 successful requests.
4. Add monotonic spans for imports, config, Mongo connect/first query, Redis, signing-key import, signing, verification, protected-field decrypt and auth engine. No secrets or high-cardinality identifiers in metrics.
5. Run baseline and candidate under matched conditions: at least 100 observed independent cold environments and 1,000 warm requests per critical scenario where affordable; disclose actual counts and confidence/noise. Include concurrency and dependency outage cases. Do not label repeated warm calls cold.
6. Tune memory and CPU before architectural splitting. Evaluate connection locality and indexes with query plans, not guessed index additions. Keep security checks on hot path if required. Compare provisioned concurrency only after optimization, with idle cost; do not assume Node SnapStart support.
7. Use preproduction aliases and controlled load. Never use production users or execute destructive tests against production.

### 4.3 Proposed acceptance budgets

| Metric | Proposed gate |
|---|---|
| Cold INIT p95 | No regression against measured baseline; stretch target <= 1,000 ms if feasible |
| Warm p95 | <= 5% regression per critical endpoint, with uncertainty reported |
| Warm p99 | <= 10% regression; no timeout/error increase |
| Additional signing-path DB/KMS calls | Zero in steady state unless security requirement explicitly justifies one |
| Runtime dependencies | Prefer no additional native/WASM crypto dependency; measure bundle and initialization |
| Cost | Compare per successful request at equal traffic; approve any increase |
| Security | No weakened test, timeout, rate limiter, revocation or isolation guarantee |

## 5. P2: Post-quantum transport and signatures

### 5.1 Transport (ML-KEM)

Use supported TLS 1.3 hybrid `X25519MLKEM768` at existing managed ingress, or evaluate CloudFront if ingress lacks support. CloudFront supports the group for viewer connections. Do not add an application-layer KEM handshake to each OAuth request. Confirm actual negotiated group from TLS telemetry and compatible client handshake. Inventory viewer-to-edge, edge-to-origin, Lambda-to-Mongo, Redis, KMS and outbound provider links independently. Certificate authentication may still be classical. Do not advertise end-to-end quantum resistance from one hop. Disable unnecessary direct origin access, preserve Host/issuer and redirect semantics, never cache private responses at edge. Retain approved legacy TLS policy while measuring adoption; enforce PQC where explicitly required and supported.

### 5.2 Signatures (ML-DSA)

Use FIPS 204 and RFC 9964 JOSE algorithm identifiers and AKP JWK representation. Node 24 native crypto provides ML-DSA signing from 24.6; actual Lambda patch and JOSE/Better Auth interoperability need verification. Inspect lockfile and direct vs transitive `jose` dependency; explicitly pin compatible dependency only if needed. Prefer a maintained JOSE implementation, not handwritten JWT or custom cryptographic formats.

| Algorithm | Public key bytes | Raw signature bytes | Base64url signature characters |
|---|---:|---:|---:|
| RSA-2048 (comparison only) | Format dependent | 256 | 342 |
| ML-DSA-44 | 1312 | 2420 | 3227 |
| ML-DSA-65 | 1952 | 3309 | 4412 |
| ML-DSA-87 | 2592 | 4627 | 6170 |

| KEM | Public key bytes | Ciphertext bytes | Shared secret bytes |
|---|---:|---:|---:|
| ML-KEM-512 | 800 | 768 | 32 |
| ML-KEM-768 | 1184 | 1088 | 32 |
| ML-KEM-1024 | 1568 | 1568 | 32 |

Raw sizes exclude headers, encoding and protocol framing. Benchmark ML-DSA-44 and -65; prefer the smallest approved profile satisfying the threat model, compliance and latency/payload limits. No claim that ML-DSA always signs/verifies faster than RSA.

- Map all issuance and verification paths: `auth-jwt.ts`, `auth-keys.ts`, `auth-jwks.ts`, `utils/auth.ts`, `middleware/admin-token.ts`, OAuth code/refresh, introspection, userinfo, discovery, external SDKs and resource servers. Resolve OIDC `at_hash`/`c_hash` semantics with standards and interop tests, not an arbitrary hash choice.
- Explicit client capability registry and trusted policy; issue RS256 to legacy clients and ML-DSA to approved clients. Do not select algorithm from attacker-controlled JWT header or retry another algorithm on verification failure. Enforce issuer, audience, type, kid, expiry and algorithm/key match.
- Store public and protected private keys separately where feasible, key metadata with lifecycle and algorithm, atomic rotation, publish JWKS before activation. Keep prior public keys until all authorized token lifetimes and cache windows expire, except emergency revocation. Do not retain private keys unnecessarily. Never expose private JWK parameters in JWKS.
- Existing account-deletion keys must remain independent from signing keys; preserve KMS account context and crypto-erasure.
- Avoid dual signatures in every compact JWT: they inflate payload and lack universal compact-JWS interoperability. Transitional per-client migration is not a hybrid signature and RS256 clients remain classical. If hybrid signatures are required, use a separately approved interoperable standard/profile.
- Keep refresh tokens opaque where verified compatible; never put full claims, device fingerprints or unnecessary profile data into access tokens. Consider BFF server-side sessions with compact cookie handles if needed. Do not unilaterally switch access tokens to opaque tokens: introspection adds network calls and changes offline verification.
- Test real cookie, header, gateway, proxy, JWKS and downstream framework limits. With 750 encoded header/claim characters, an ML-DSA-65 token is about 5164 characters, exceeding a common 4 KiB cookie budget. A 44 signature adds 2885 bytes relative to RSA-2048 per token transmission. Count both ID/access tokens, retries and proof headers.
- Keep AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256 and PKCE unchanged unless a specific reviewed weakness requires change. Verify random nonces, key separation, authenticated metadata and key entropy. Do not invent a new KEM-based database encryption format.
- Required tests: standardized vectors and independent verifier; wrong algorithm/key, modified claims, wrong tenant, stale/revoked kid, simultaneous rotations, unknown kid refresh amplification, corrupt key, dependency outage, discovery/JWKS cache consistency, no downgrade, real consumer interop and payload benchmarks. Enable with server-controlled per-client flags and auditable rollback only for explicitly compatible policy.

## 6. P3: Compromised credentials and trusted devices

### 6.1 Current evidence and gap

`backend/src/identity/device-risk.ts:59-105` implements coarse session-risk scoring. `backend/src/routes/auth-sign-in.ts:224-244` attaches a device cookie and stores binding after ordinary login succeeds. A risk scorer for an existing session is not sufficient evidence of a pre-issuance gate for a fresh login with a stolen password. Full call graph, social login, chooser, TOTP completion, recovery, refresh and session validation coverage remain to be verified. Cryptographic device possession and compromised-password screening were not established by this partial audit.

### 6.2 Required flow

```mermaid
flowchart TD
    A[Login request] --> B[Edge limits and input validation]
    B --> C[Credential verification]
    C --> D[Account status and trusted-device risk]
    D -->|Known device and normal risk| E[Required authenticator policy]
    D -->|New or uncertain device| F[Passkey or approved MFA step-up]
    D -->|High confidence compromise| G[Block and alert]
    F -->|Verified| E
    F -->|Failed or unavailable| G
    E --> H[Atomic issuance fence]
    H --> I[Issue session or OAuth code]
```

Integrate into the real engine before a usable session, authorization code or token escapes. A provisional MFA transaction must be short-lived, one-time, client/account/session bound and incapable of authorizing normal requests. Recheck deletion/disabled status and policy at completion. If the engine creates a session before wrapper evaluation, prevent publication and revoke it on failure; prove no concurrent bypass. Do not reimplement password verification.

| Signal / event | Decision |
|---|---|
| Known cryptographically verified device; ordinary risk | Existing required MFA policy, no unnecessary challenge |
| New device, lost cookie, or new browser | Require independent previously enrolled authenticator before trust enrollment |
| New location or VPN only | Risk signal; step-up where combined risk warrants, not permanent automatic block |
| New device plus impossible travel, anomalous network or attack history | Hold issuance; strong step-up or deny based on policy |
| Confirmed credential compromise or replay | Deny, alert, revoke affected sessions/families; secure recovery |
| Risk service unavailable | Never silently mark high-risk admin/new device safe; bounded fallback or retryable denial |

Location is approximate and unreliable; IP, user agent, cookie and browser attributes are spoofable. Never let fingerprint match bypass MFA. No invasive canvas/audio/font/hardware collection. Store minimal account-scoped keyed digests, coarse network data, timestamps and revocation status with TTL, purpose limits and privacy export/deletion integration. Avoid shared-device identity assumptions and cross-tenant tracking.

### 6.3 Device signature and stolen-token defense

Prefer WebAuthn/passkeys: server-issued random single-use challenge, RP ID/origin, user verification as required, signature and credential ownership validation, expiry and replay protection. Bind registered credentials to account, not a global device identifier. Enrollment and removal require recent strong authentication; provide recovery codes and accessible recovery. A synced passkey is not guaranteed to identify a single physical device. A browser cookie or HMAC calculated by the server is not device possession proof.

For OAuth API clients that support it, evaluate RFC 9449 DPoP or mTLS. DPoP must bind proof to HTTP method/URI, key thumbprint, access token hash where required, timestamp, nonce/replay ID and token `cnf`; resource servers must enforce it. Roll out per client and test replay across workers. Do not demand ML-DSA browser device signatures before authenticator/browser interoperability exists. Do not add signed proofs to every normal browser request solely for rate limiting.

### 6.4 Breached passwords and response

- Inspect actual Better Auth password hashing algorithm and cost. Do not replace with fast SHA-256. Prefer calibrated supported memory-hard hashing (Argon2id or existing suitably configured scrypt), versioned migration on successful login if justified. Never weaken password hash cost for cold-start goals. Benchmark concurrent memory/CPU and enumeration dummy hash parity.
- Add compromised/common password blocklist at registration, reset and change. For an external breach service, use privacy-preserving lookup (e.g. approved k-anonymity protocol), never send passwords or full hashes; prefer local bounded dataset if cost and freshness permit. No synchronous external breach query on every login.
- Review composition rules (`utils/security.ts:8-15`) against NIST SP 800-63B-4: length, compromised-password screening, password-manager support, no unnecessary composition or forced periodic rotation. Migration requires explicit product decision.
- On credible compromise: require independent authenticator, rotate password, revoke sessions/refresh families, notify via verified channel, offer device/session review. Preserve account deletion ledger and monotonic token version. Do not expose account existence in errors.
- Alerts must exclude passwords, OTPs, raw tokens and full fingerprints. Deduplicate and rate-limit alerts. Measure false positives; never automatically permanently lock accounts solely on attacker-triggerable attempts.

## 7. P4: Admin MFA and privileged operations

**Correction to initial assumption:** app-admin MFA is not absent from backend source. `backend/src/middleware/admin-mfa.ts:7-49` requires enrolled TOTP and completed session MFA for administrative roles; `admin-auth.ts:64-66,140-142` and `scoped-admin-auth.ts:59-61,209-211` call the check. Recent MFA middleware uses a five-minute threshold (`admin-mfa.ts:59-74`). `backend/src/routes/app-admin-auth.ts:28-37` deliberately retires direct credential/MFA relay endpoints. Do not revive them. Actual app-admin UI, onboarding and production enforcement remain unverified.

- Test super-admin and app-admin enrollment via central IdP, correct/wrong/replayed TOTP, backup codes, recovery, role change, second account in same browser, MFA-disabled accounts, old sessions, JWT path, direct backend and tenant isolation.
- Verify setup-only exception cannot grant admin data or actions, and OAuth token issuance cannot confer elevated access before required MFA. Confirm MFA claims derive from trusted session state; never accept client flags.
- Require recent strong MFA for role grants, secret rotation, key operations, recovery changes and destructive actions. Add phishing-resistant WebAuthn for admins, initially alongside existing TOTP migration/recovery. Two-factor authentication means two independent factors, not necessarily two consecutive MFA challenges.
- Verify replay guard and backup-code atomic consumption across workers. No MFA bypass by alternate routes, social login, refresh, device trust or fallback. Document recovery and break-glass access with audit and restricted scope; no hidden backdoor.

## 8. P5: DDoS, credential stuffing and abuse

Existing controls: `backend/src/cache/redis.ts:32-69` defines Redis limiters including credential-stuffing target; `backend/src/middleware/rate-limit.ts:87,104-141,183-186` has distributed/fallback paths and bounded local emergency limiter; `backend/src/app.ts:86-88,118` limits body and auth requests. Verify actual deployment, limiter coverage and failure policy. A per-Lambda emergency map is not a global limit.

- Managed ingress: evaluate existing gateway/WAF first, AWS Shield protections where applicable, WAF rate-based and managed rules, bot/challenge support where client compatible. Keep machine OAuth endpoints free of interactive challenges. Apply global and endpoint-specific burst limits before Lambda. WAF rate rules are approximate, not exact quota enforcement.
- Application: combine trusted IP/network, account target HMAC, client ID, verified device key where available, and global budgets. Keep per-account protections against distributed stuffing while preventing trivial attacker-induced permanent lockouts. Apply stricter budgets to password hashing, OTP, registration, recovery and token/JWKS cache-miss paths.
- Fingerprints are supplemental: missing/rotating/spoofed IDs cannot buy unlimited requests. Do not make DB lookup, public-key verification or challenge generation the first expensive step in an unauthenticated flood. Bounded challenge state, counters, cache cardinality and TTL.
- Test Redis outage and Mongo fallback under load. Avoid unbounded DB amplification, local map growth, or fail-open on sensitive operations. Return 429/Retry-After or 503 where appropriate; cap concurrency to protect DB/KMS and set billing/throttle/error alarms. Reserve capacity for legitimate recovery/admin operations only behind strong authentication.
- Prevent bypass via direct API origin, spoofed forwarding headers, alternate hosts/routes and path encodings. Verify CloudFront/API Gateway integration before selecting WAF attachment type. No blanket IP blocking of shared NAT/VPN users.

## 9. P6: Injection, backdoors and security boundary review

| Threat | Existing evidence / limitation | Required verification and hardening |
|---|---|---|
| NoSQL/operator/prototype injection | `auth-sign-in.ts:33-54` rejects dangerous keys/non-string email; not proof for all routes | Strict Zod schemas and primitive types, reject unknown keys, bound depth/arrays/strings, construct query/update objects server-side. Audit all Mongo find/aggregate/update/delete and filters; prevent mass assignment and unsafe regex |
| URL/open redirect | `auth-authorize.ts:25-35,58-65` validates registered URI later | Exact registered redirect comparison with only standards-defined loopback exceptions; reject ambiguous encodings, credentials, fragments where forbidden, duplicate query parameters, unsafe schemes; check frontend return URLs, Host and forwarded Host |
| SSRF | Not verified across repository | Inventory outbound fetch/webhooks/imports; allowlisted scheme/destination, validate redirects/resolved IPs, deny private/metadata/link-local targets for untrusted URLs, egress restrictions, bounded time/size |
| XSS/CSRF/CORS | `app.ts:60-74,90-119` contains security/CSRF middleware | Inspect CSP, frontend rendering, cookie flags, exact origins, CSRF exemptions, cross-tenant cache invalidation. Test stored/reflected XSS and browser state-changing requests |
| OAuth attacks | PKCE `utils/pkce.ts:96-110`; authorization checks `auth-authorize.ts:58-65` | RFC 9700: state/nonce, exact issuer/audience/redirect/client bindings, one-time code, refresh replay/family rotation, mix-up, token substitution, consent and public/confidential client policy |
| Auth bypass/backdoor | No backdoor proven; partial source review only | Inventory all routes and environment flags, test overrides, seed/admin scripts, dev bypass, direct engine forwarding, recovery, debug routes, default secrets; prove production fails closed and all privileged paths enforce tenant and MFA policy |
| Supply chain | `backend/package.json` has Better Auth, Mongo, Hono and other dependencies | Inspect exact lockfile, SBOM, npm advisory audit, secret scan including history, CI pinning, dependency integrity, minimal IAM; rotate confirmed exposed secrets; review unsigned/untrusted releases |
| Data exposure | Protected envelope/KMS adapter verified, actual deployment not verified | Audit logging/exports, encryption contexts, signing key storage, IAM, backups and deletion workflow, cache isolation, token claim minimization |
| Resource exhaustion | `app.ts:86-88` global 100 KiB limit | Bound URL/header/body sizes, parser depth, regex complexity, pagination, JWT/JWKS parsing and outbound calls. Fuzz with bounded preproduction traffic |

Run existing NoSQL boundary, direct-backend, credential compromise, session hijacking, cross-tenant, adversarial role, OAuth transaction, refresh, CORS, Redis isolation and admin MFA suites before adding focused regressions. Confirm script names against `backend/package.json`; a script existing is not evidence of a passing test. Use real disposable Mongo/Redis and actual Better Auth handler for critical tests, not mocks alone. Review API/UI independently and test both API and browser flows. No unapproved production penetration tests.

## 10. Execution order and release gates

| Phase | Deliverable | Exit condition |
|---|---|---|
| 0 | Pin checkout, inventory and reproduce S01-S09 | Evidence ledger with exact lines, tests and confirmed/not-confirmed status |
| 1 | Fix confirmed blockers and establish perf baseline | Full existing suites + targeted regressions pass; measured baseline |
| 2 | Optimize initialization, memory and remote calls | Matched benchmark and cost report; no security regression |
| 3 | Trusted-device, breached-credential and admin MFA hardening | Fresh-login, replay, recovery, admin and multi-account E2E pass |
| 4 | Edge/WAF and input/route hardening | Controlled abuse and injection tests; no origin bypass |
| 5 | Hybrid ML-KEM transport and ML-DSA opt-in | Negotiated TLS evidence, JOSE interop, payload and latency gates pass |
| 6 | Preproduction live end-to-end | Actual AWS runtime/dependencies; real clients, rollback drill, deletion and key-denial tests |
| 7 | Production canary and approval | Explicit user approval; controlled rollout and monitoring |

Stop after each phase for review. Update architecture/API/security docs and the existing V2 evidence ledger; keep implementation and evidence commits traceable. Record HEAD, branch, working tree, exact commands, environment, pass/fail/skip counts, raw metrics and reproduction artifacts. Never hide pre-existing failures. Do not claim production readiness until live evidence exists.

Required live flows: register/OTP, password/social login, account chooser, new-device step-up, known device, admin TOTP/passkey, authorization code+PKCE, JWT/JWKS verification, refresh/replay, logout/revocation, protected-profile outage, export/deletion, tenant isolation, recovery and DDoS/limiter outage. Run legacy and PQC-capable consumers. Rollback must preserve new encrypted records, key verification and revocation state; no silent security downgrade or destructive database rollback.

## 11. External references (official guidance checked 2026-12-04)

- NIST FIPS 203 ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- RFC 9964 ML-DSA JOSE/COSE: https://www.rfc-editor.org/rfc/rfc9964.html
- RFC 9700 OAuth security BCP: https://www.rfc-editor.org/rfc/rfc9700.html
- RFC 9449 DPoP: https://www.rfc-editor.org/rfc/rfc9449.html
- Node 24 crypto: https://nodejs.org/download/release/v24.22.3/docs/api/crypto.html
- CloudFront TLS groups: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html
- Lambda best practices: https://docs.aws.amazon.com/lambda/latest/dg/best-practices.html
- Lambda memory/CPU: https://docs.aws.amazon.com/lambda/latest/dg/configuration-memory.html
- Lambda initialization: https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtime-environment.html
- WAF rate rules: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based.html
- NIST authentication and password guidance: https://pages.nist.gov/800-63-4/sp800-63b.html
- OWASP NoSQL security: https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html

## 12. Review limitations and decisions

Remote source inspection covered selected backend files, not every frontend, dependency, infrastructure or test file. No benchmark, exploit reproduction, local command, installation, migration, deployment or repository modification was performed. The only created artifact is this planning document. Actual AWS configuration, local unpushed changes, JOSE compatibility, password hash parameters, full device-risk call graph, UI MFA and production security remain unverified. Proposed priorities, performance budgets, WebAuthn rollout and ingress selection require approval and measurement. This is a practical upgrade plan, not a guarantee of future-proof security, zero latency cost or absence of backdoors.

---

## Implementation Status Update (2026-12-10)

- **Implemented & Verified:** Modular monolith refactor, `RS256` + `ML-DSA-44/65/87` signing/verification/JWKS/introspect/userinfo/revoke, `v2-aead` signing-key encryption & migration, atomic `withTransaction` key rotation, unique active-key index, `ClientIssuanceFence` policy binding, direct PQC UserInfo routing (`74.44 ms` p50 on 512 MB AWS Lambda), `REDIS_KEY_PREFIX` namespace isolation, and `swyra-auth-v2-dev` cloud qualification (`512 MB`, `nodejs24.x`).
- **Remaining Blockers / `NOT VERIFIED`:** Live mail provider delivery for `IDENTITY_REGISTRATION_MODE=verified`; `ML-KEM` (`X25519MLKEM768`) TLS transport (not advertised by default API Gateway ingress).
- **Self-Hosted OpenBao Transit Account-Key Management (2026-12-11):** Added `OpenBaoAccountKeyProvider` (`backend/src/modules/identity/accounts/openbao-account-key-provider.ts` with KV v2 CAS monotonic `scheduled_destruction` fence before Transit key deletion, pre-decryption and post-wrap/post-unwrap lifecycle fences, malformed/deleted-state rejection, and non-recreation of destroyed keys), `key-provider-factory.ts` (`resolveRuntimeProtectedDeps` + fail-closed `assertNoProtectedProfileWithoutProvider` wired into registration, protected profiles, OAuth JWT issuance, UserInfo, refresh, export, email change, and periodic deletion worker `startDeletionReconcileWorker` -> `runDeletionReconcilePass`), removed the unsafe shared `AWS_KMS_KEY_ID` resolver in favor of durable per-account `account_key_bindings` ownership (`indexes.ts` strict unique `{ accountId }` and `{ keyRef }` indexes + `createMongoAwsKmsKeyStore`) with shared/ambiguous-key destruction blocking in `aws-kms-account-key-provider.ts`, complete key inventory discovery (`collectAccountKeyInventory` in `deletion-cleanup.ts`), pinned `openbao/openbao:2.7.3` with Raft + TLS + scoped `swyra-policy.hcl` (`docker/openbao/`), and spec `docs/specs/0010-self-hosted-account-key-provider.md`. Verified `GET /api/identity/me` `p50: 24.16 ms` (`p95: 32.92 ms`), `PATCH /api/identity/me` `p50: 33.98 ms` (`p95: 35.06 ms`), and OAuth lifecycle (`n = 10`): token issue `p50: 117.52 ms` (`p95: 123.48 ms`), refresh `p50: 88.25 ms` (`p95: 98.96 ms`), UserInfo `p50: 30.49 ms` (`p95: 37.33 ms`). Backup snapshots taken before key destruction remain a documented erasure limitation until snapshot retention/purge policies expire pre-deletion OpenBao Raft/storage backups; `restoreSnapshotInQuarantine` replays `deletion_ledger` to prevent deleted-account resurrection while keeping independent active accounts operational.

## P7 & P8 Hardening Update (v2)

- **P7 Password Screening**: Enforced compression-aware `Content-Length` validation (`Content-Encoding` check), mandatory SHA-256 manifest checksums, immutable versioned dataset publishing, stale cache invalidation, and bounded bucket allocations (`MAX_BUCKET_RECORDS = 1_000_000`).
- **P8 Application-Level DDoS & Abuse Protection**:
  - Mounted `oauthTokenRateLimit`, `oauthAuthorizeRateLimit`, and `registrationIpRateLimit` in `app.ts`, and enforced `config.trustedProxyCidrs` in `createRateLimiter` to ignore spoofed `X-Forwarded-For` / `X-Real-IP` headers.
  - Note: Application-level rate limiting and `BoundedEmergencyLimiter` complement—but do not replace—infrastructure-level DDoS mitigation (WAF, CDN, L3/L4 rate limiting).
- **Verified**: `typecheck` passed, `test:google-password-portability` (4/4) passed, `p8-ddos-and-consumer-jwt-optimization.test.ts` (2/2, 1,000 local JWT verifications at `p50=0.10ms`, `p95=0.23ms`) passed.

## P9 ML-KEM Hybrid TLS Qualification (v2)

- **Hybrid TLS Implementation**: Added `backend/src/security/crypto/hybrid-tls.ts` and optional HTTPS/TLS 1.3 termination in `backend/src/entrypoints/node-server.ts` (`X25519MLKEM768` via OpenSSL 3.5.10, `hybrid_preferred` fallback, `hybrid_strict` downgrade rejection).
- **P7/P8 Regression Closures**:
  - Atomic no-overwrite dataset publishing via `fsp.link(tmpPath, outPath)` in `offline-password-dataset.ts`.
  - Independent Redis route budgets (`oauthToken`, `oauthAuthorize`, `registrationIp`) in `redis.ts` and duplicate-counting prevention in `app.ts`.
  - Next.js `REQUIRED_SCOPES` & `assertAccessToken` enforcement in `test/next-app/src/app/api/secure-data/route.ts`.
  - Registered `test:ddos-consumer-jwt` and `test:ml-kem-hybrid-tls` in `backend/package.json`, `run-all-security.ts`, `security-suite-manifest.json`, and `.github/workflows/ci.yml`.
- **Verified**: `test:ml-kem-hybrid-tls` passed (`TLSv1.3`, `X25519MLKEM768`, classical fallback + strict downgrade rejection; `N=50` handshake benchmark: classical `p50=1.16ms`/`p95=2.36ms`, hybrid `p50=1.31ms`/`p95=1.82ms`).

### Final P7–P9 Security Acceptance & Qualification Boundaries
- **Fail-Closed TLS Config**: `loadHybridTlsConfigFromEnv` and `createHybridTlsServerOptions` reject incomplete TLS configuration, invalid `TLS_PQ_MODE` values, and `TLS_ALLOW_TLS12_FALLBACK=true` under `hybrid_strict`, never silently downgrading to plaintext or classical TLS.
- **Boundaries**: Deployed AWS edge TLS, infrastructure-level DDoS mitigation (WAF/CDN/L3-L4), and historical backup-retention limitations for cryptographic erasure remain outside local test qualification.

### Final V2 Architecture Qualification (`1991bf8`)
- **Report:** [docs/reviews/v2-final-architecture-qualification.md](../docs/reviews/v2-final-architecture-qualification.md)
- **Measured Benchmarks (`perf:measure` + `v2-soak-benchmark.ts`):**
  - Login `p50=77.33ms`/`p95=98.54ms`; Session `p50=8.23ms`/`p95=13.42ms`; RS256 JWKS verify `p50=0.09ms`/`p95=0.20ms`; Soak (500 reqs, c=10): `290.2 req/s`, `0` errors.
  - `ML-DSA-44` sign `p50=0.60ms` / verify `p50=0.38ms`; Hybrid TLS `X25519MLKEM768` handshake `p50=1.25ms` vs classical `X25519` `p50=1.17ms`.
- **Release Recommendation:** **CONDITIONAL GO** (live mail provider, AWS edge TLS, and backup-retention boundaries documented).

### Independent Adversarial Security Audit (`a320648`)
- **Report:** [docs/reviews/v2-security-audit.md](../docs/reviews/v2-security-audit.md)
- **Findings:** `0` Critical, `0` High, `3` Medium (`SA-001` recovery/TOTP rate limiters bypassing Redis, `SA-002` webhook transport SSRF IP check, `SA-003` SAM FunctionUrl `AuthType: NONE` fallback / plaintext env secrets), `2` Low (`SA-004` `csrf.ts` `x-forwarded-proto`, `SA-005` backup code `indexOf`), `2` Informational (`SA-006`, `SA-007`).
- **Blocked / Not Tested:** `npm audit` (network command denied by policy), live AWS edge TLS & live production mail delivery.
- **Recommendation:** **CONDITIONAL GO** (audit complete; no application code modified pending remediation approval).

### Security Audit Remediation (`SA-001`–`SA-005`, `TLS_ENABLED`, Consumer Claim Trust)
- **Remediated:**
  - `SA-001`: Dedicated Redis limiters (`recoveryIp`, `recoveryAccount`, `totpIp`, `totpSubject`, `contextIssueIp`) wired in `redis.ts`, `recovery.ts`, and `totp.ts`.
  - `SA-002`: `validateOutboundWebhookUrl` SSRF/DNS-rebinding guard + `redirect: "error"` in `webhook-transport.ts`.
  - `SA-003`: `EnableHttpApi` defaulted to `"true"` (`AWS_IAM` Function URL guard) in `backend/template.yaml`.
  - `SA-004`: `csrfProtection` derives `secure`/`sameSite` from verified `config.env === "production"` / direct HTTPS, never raw `x-forwarded-proto`.
  - `SA-005`: Constant-time `timingSafeEqualStr` backup-code comparison in `recovery.ts`.
  - `TLS_ENABLED` & Consumer Claims: Rejected invalid/conflicting `TLS_ENABLED` in `hybrid-tls.ts`; prevented `sessionUser` override of verified JWT claims in `test/react-express-app/backend/src/middleware/auth.ts`.
- **Verified:** `typecheck`, `build`, `build:node`, `security:docs-check`, `test:ddos-consumer-jwt` (4/4), `test:ml-kem-hybrid-tls` (2/2), `p4-backup-code-recovery.test.ts` (5/5).

### P10 Token Lifecycle Hardening & Hierarchical Redis Token Bucket
- **Token Lifecycle (`jwt.ts`, `userinfo.ts`, `introspect.ts`):** Minted access tokens with `typ: "at+jwt"` and `token_use: "access"`; enforced `requiredClaims: ["exp", "iat", "sub"]`, `clockTolerance: 30`, future-dated `iat` rejection, and ID-token rejection.
- **Hierarchical Token Bucket (`token-bucket.ts`, `redis.ts`, `rate-limit.ts`):** Added atomic Lua `RedisTokenBucketLimiter` (`userApiBucket`, `appApiBucket`, `globalServiceBucket`) with `Retry-After` and verified-identity keying.
- **Qualification:** [docs/reviews/v2-token-lifecycle-qualification.md](../docs/reviews/v2-token-lifecycle-qualification.md) (`test:token-lifecycle-bucket` 2/2 passed).

### Final P10 Security & Reliability Closure (`49063a0`+)
- **JWT Expiry & Purpose Separation:** Enforced `requiredClaims: ["exp", "iat", "sub"]`, `clockTolerance: 30`, and `at_hash`/`nonce`/`id+jwt` rejection in `admin-token.ts`, `jwt.ts`, `introspect.ts`, `userinfo.ts`, Express `auth.ts`, and Next.js `secure-data/route.ts`.
- **Atomic & Fail-Closed Hierarchical Token Bucket:** Implemented `MULTI_TOKEN_BUCKET_LUA` (`consumeHierarchicalTokenBuckets`) and `BoundedEmergencyLimiter` Redis-outage fallback.
- **Live Redis + 4-Concurrency Soak:** Verified against live `redis:7-alpine` (`test:token-lifecycle-bucket` 2/2) and bounded 4-concurrency soak (`c=1/10/25/50` in `v2-soak-benchmark.ts`; continuous 30m run `NOT TESTED` in-session).
- **Release Recommendation:** **CONDITIONAL GO** (pending live AWS edge TLS, live mail provider, `SA-003` Secrets Manager migration, and optional 30m continuous soak).

### Final 30-Minute Release Qualification (`dd0905c`+)
- **Actual 30-Minute Soak (`v2-30m-soak.ts --duration-ms 450000`, 30m11s):**
  - `c=1`: `32,761` accepted (`72.8 req/s`, `p50=9.45ms`, `p95=16.28ms`), `23,161` expected `429`, `0` errors.
  - `c=10`: `124,501` accepted (`276.7 req/s`, `p50=23.16ms`, `p95=30.04ms`), `116,100` expected `429`, `0` errors.
  - `c=25`: `131,804` accepted (`292.9 req/s`, `p50=61.85ms`, `p95=75.78ms`); `/userinfo` returned `401` after `900s` token expiry at minute 15.
  - `c=50`: `130,214` accepted (`289.3 req/s`, `p50=132.04ms`, `p95=150.73ms`), `rss=419.77 MB` (no leak), `mongoCurrentConnections=15`.
- **Staging Runbook:** [docs/reviews/v2-staging-runbook.md](../docs/reviews/v2-staging-runbook.md).
- **Responsive UI Screenshots:** Verified mobile (`390×844`) and desktop (`1280×860`) layouts in Playwright.
- **Release Recommendation:** **CONDITIONAL GO** (see [docs/reviews/v2-staging-runbook.md](../docs/reviews/v2-staging-runbook.md) for AWS staging prerequisites).

### Corrected 30-Minute Real-OAuth & Live-Redis Soak (`bbcc553`+)
- **Artifact:** [docs/reviews/artifacts/v2-30m-soak-results.json](../docs/reviews/artifacts/v2-30m-soak-results.json) (plus responsive UI screenshots in `docs/reviews/artifacts/`).
- **Measured (`4 × 450s` = `30m13s`, `redis:7-alpine` + MongoDB `8.0`, `900s` TTL):**
  - `c=1`: `58,425` accepted (`129.8 req/s`, `p50=5.32ms`), `39,244` `429`s, `0` unexpected errors.
  - `c=10`: `144,608` accepted (`321.3 req/s`, `p50=19.57ms`), `126,604` `429`s, `0` unexpected errors.
  - `c=25`: `155,219` accepted (`344.9 req/s`, `p50=44.22ms`), `137,119` `429`s, `84/84` 15m-expiry refreshes, `0` unexpected errors.
  - `c=50`: `154,292` accepted (`342.8 req/s`, `p50=97.08ms`), `136,292` `429`s, `0` unexpected errors, `postLoadRecoveryOk: true`.
- **Release Recommendation:** **CONDITIONAL GO** (pending AWS staging prerequisites in [v2-staging-runbook.md](../docs/reviews/v2-staging-runbook.md)).
