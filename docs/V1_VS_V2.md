# SWYRA Auth V1 vs V2 — Engineering Evolution & Performance Comparison

**Status:** Single source of truth for V1 (`main`) vs V2 (`v2`) architecture, security, cryptography, infrastructure, and measured performance.  
**Repository:** `souvik-dev07/OAuth2.1`  
**V1 Baseline (`main`):** `941f807` (`fix(deploy): add retry loop for edge propagation and remove redundant secret length test`; Security PR #2 integrated at `828acc5`)  
**V2 Candidate (`v2`):** `1991bf8` (Final P7–P9 Architecture Qualification; remote CI `49780885992` green)  
**Primary Evidence Sources:** [v2-final-architecture-qualification.md](reviews/v2-final-architecture-qualification.md), [v2-architecture-refactor.md](reviews/v2-architecture-refactor.md), [v2-cloud-development-qualification.md](reviews/v2-cloud-development-qualification.md), [backend/UPDATE.md](../backend/UPDATE.md), [AGENTS.md](../AGENTS.md)

---

## 1. Executive Summary

### Why V2 Was Introduced
V1 (`main`) was a compact, flat-structured OAuth 2.1 / OIDC identity provider (`23` files under `backend/src/`) built around Better Auth, RS256-only JWT signing, single-account ambient browser sessions, and implicit `isPublic` client flags. As multi-tenant, multi-account, privacy, and post-quantum cryptography (PQC) requirements grew, V1's flat layout and coupled state transitions could not cleanly support:
- **Multi-account browser sessions** with per-tab OAuth transaction binding.
- **Post-quantum digital signatures** (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) alongside legacy `RS256`.
- **Transactional registration** (verified-email intents, OTP budgets, outbox mail workers) and **per-account encryption** (DEK/KEK envelope isolation).
- **Strict client policy separation** (`clientType`, `accessPolicy`, `isDev`, `signingAlg`) with linearization fences.

### Verified V2 Improvements
- **Feature-based modular monolith:** Reorganized `backend/src/` (`144` files) into cohesive `entrypoints/`, `config/`, `modules/{oauth,authentication,identity,admin}/`, `security/`, `infrastructure/`, `middleware/`, `cache/`, and `workers/`; reorganized `frontend/src/` (`33` files) into `features/{authentication,registration,accounts,privacy,admin}/`.
- **Post-quantum cryptography (ML-DSA):** Implemented `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` signing, verification, JWKS publishing, `at_hash` ID-token re-signing, atomic MongoDB transaction-based key rotation, unique active-key index enforcement, pre-cache `kid` validation, and strict algorithm-policy fences. Verified end-to-end on both local disposable MongoDB and live AWS Lambda (`swyra-auth-v2-dev`).
- **Signing-key encryption at rest:** Upgraded to `v2-aead` (`AES-256-GCM` with AAD binding `kid` and `alg`), with automatic/offline migration of legacy Better Auth `symmetricEncrypt` records and fail-closed rejection of corrupt keys.
- **AWS Cloud Development Qualification:** Deployed `swyra-auth-v2-dev` (`nodejs24.x`, `ap-south-1`) with API Gateway HTTP API v2, `AWS_IAM` Function URL bypass guard (`403` direct), isolated `oauthservice-v2-dev` MongoDB, and `REDIS_KEY_PREFIX=swyra-v2-dev` namespace isolation.

### Implemented vs. Planned & Remaining Blockers
- **Implemented & Locally/Cloud Verified:** Modular monolith architecture, P0–P3 & P4–P5a/P6a slices, `RS256` + `ML-DSA-44/65/87` OAuth/OIDC lifecycle, admin TOTP MFA + 15-min freshness, Redis namespace isolation, localhost HTTPS Vite proxy + Playwright browser E2E.
- **Planned / Pending Production Release:**
  - Live mail provider delivery (`ses` / `approved_smtp` / `signed_webhook`) for `IDENTITY_REGISTRATION_MODE=verified` (`disabled` in cloud dev).
  - `ML-KEM` (`X25519MLKEM768`) TLS transport at edge (default API Gateway HTTP API v2 ingress negotiates `TLSv1.3` `TLS_AES_128_GCM_SHA256` without `X25519MLKEM768`; requires CloudFront or custom PQC-capable edge).
  - Full 65-suite `test:all-security:local` re-run after the final `keys.ts`/`jwt.ts`/`userinfo.ts`/`introspect.ts` hardening edits (`test:unit`, `test:pqc-e2e`, and `redis-namespace-isolation.test.ts` passed after).

---

## 2. Architecture Comparison

| Component | V1 (`main`, `941f807`) | V2 (`v2`, `a0361f6`) | Improvement | Evidence |
|---|---|---|---|---|
| **Backend architecture** | Flat `routes/`, `utils/`, `db/` (`23` files) | Feature-based modular monolith (`144` files) | Clear domain ownership, <300-line file discipline | [v2-architecture-refactor.md](reviews/v2-architecture-refactor.md) |
| **Authentication engine** | Better Auth `^1.6.25` | Better Auth `1.7.1` + `jose` `6.2.9` | PQC (`ML-DSA`) & modern `jose` JWK/AKP support | `backend/package.json` |
| **OAuth & OIDC** | `RS256` only, `isPublic` boolean | `RS256` + `ML-DSA-44/65/87`, `clientType` + `accessPolicy` + `ClientIssuanceFence` | Prevents stale-policy issuance & alg downgrade | `client-fence.ts`, `pqc-ml-dsa-e2e.test.ts` |
| **Identity & accounts** | Single ambient session | Multi-account browser registry, `/auth` chooser, `transaction_id` + CAS `selection_revision` | Per-tab account isolation without session bleed | `p3-chooser-session-binding.test.ts` |
| **Session architecture** | Ambient cookie | `__Secure-better-auth.session_token` + `__Host-swyra-browser` + `swyra_device_id` | Independent account expiry & single-account sign-out | `v2-cloud-development-qualification.md` |
| **Database access** | Direct `mongodb` driver, single DB | `mongodb` with `session.withTransaction` for key rotation & registration | Atomic rollback on mid-write failures | `keys.ts`, `p0-engine-transactions.test.ts` |
| **Redis caching** | Hardcoded `swyra:*` prefix | Configurable `REDIS_KEY_PREFIX` (`swyra-v2-dev` in dev) + Lua invalidation | Safe multi-env isolation on shared Upstash | `redis-namespace-isolation.test.ts` |
| **Key management** | `RS256` only, legacy `symmetricEncrypt` | `v2-aead` (`AES-256-GCM`), atomic rotation, unique active-key index, no destructive self-heal | Fail-closed on corrupt keys/indexes | `key-storage.ts`, `keys.ts` |
| **Admin boundaries** | Role + TOTP MFA (PR #2) | Preserved TOTP MFA + 15-min freshness + `ML-DSA` bearer auth + masked user projections | Strict super-admin vs app-admin isolation | `admin-roles.ts`, `p5-admin-masking.test.ts` |
| **Frontend** | Flat `pages/` (`3` files in `src/`) | Feature folders under `src/features/` (`33` files), `authClient` CSRF `onRequest` | Feature ownership + double-submit CSRF on `authClient` | `frontend/lib/auth-client.ts` |
| **Lambda deployment** | Single Lambda + public `FunctionUrlConfig` (`NONE`) | Single Lambda + optional HTTP API v2 + `AWS_IAM` Function URL guard | Eliminates direct-origin bypass when API GW enabled | `backend/template.yaml` |
| **Testing** | Basic security & unit scripts | 17 unit suites, 65 local security suites, Playwright browser E2E, AWS cloud E2E | Real disposable MongoDB & Redis + live AWS verification | `docs/security/security-suite-manifest.json` |

### V1 Architecture

```mermaid
flowchart LR
  Browser["Browser / Consumer"] -->|"HTTPS"| FnUrl["Lambda Function URL (AuthType: NONE)"]
  FnUrl --> FlatApp["Flat Hono App (routes/ + utils/)"]
  FlatApp --> BA["Better Auth (RS256)"]
  FlatApp --> Mongo1["MongoDB (oauthservice)"]
  FlatApp --> Redis1["Upstash Redis (swyra:*)"]
```

### V2 Architecture

```mermaid
flowchart LR
  Browser["Browser (HTTPS)"] -->|"Vite Proxy / Edge"| APIGW["API Gateway HTTP API v2"]
  Direct["Direct Function URL"] -->|"403 AWS_IAM"| FnGuard["Lambda Function URL (Blocked)"]
  APIGW --> Lambda["swyra-auth-v2-dev (nodejs24.x)"]
  Lambda --> Modules["Modular Monolith (oauth / authentication / identity / admin)"]
  Modules --> Crypto["Crypto Layer (RS256 + ML-DSA-44/65/87, v2-aead)"]
  Modules --> Mongo2["MongoDB (oauthservice-v2-dev, Transactions)"]
  Modules --> Redis2["Upstash Redis (REDIS_KEY_PREFIX=swyra-v2-dev)"]
```

---

## 3. Cryptographic Evolution

| Operation | V1 Algorithm | V2 Algorithm | Security Improvement | Performance Impact | Status |
|---|---|---|---|---|---|
| **JWT & ID Token Signing** | `RS256` (RSA-2048) | `RS256`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | Post-quantum NIST FIPS 204 signatures; explicit policy fence | Faster keygen (~0.8 ms vs 83 ms); larger tokens (~4–7 KB) | **Implemented & Verified** |
| **Signing-Key Encryption at Rest** | Better Auth `symmetricEncrypt` | `v2-aead` (`AES-256-GCM`, AAD = `kid` + `alg`) | Authenticated encryption; rejects tampering & alg mismatch | Negligible (<1 ms on cold load) | **Implemented & Verified** |
| **Key Rotation & Storage** | Non-transactional | MongoDB `session.withTransaction` + unique partial index `{ alg: 1 }` | Atomic deactivation/activation; preserves old public keys | Transactional write on rotation only | **Implemented & Verified** |
| **Account-Level Encryption** | N/A | `AES-256-GCM` per-account DEK + local/KMS KEK | Cryptographic isolation per user account | Envelope decrypt on protected profile reads | **Implemented (Local/Adapter Verified)** |
| **Key Derivation & Digests** | `SHA-256`, `HMAC-SHA-256` | `HKDF-SHA-256`, `HMAC-SHA-256`, `SHA-256` | Domain-separated registration/OTP/lookup keys | Unchanged | **Implemented & Verified** |
| **PKCE & Password Hashing** | `S256`, Better Auth scrypt | `S256` (constant-time), Better Auth scrypt | Preserved RFC 7636 & memory-hard password hashing | Unchanged | **Implemented & Verified** |
| **Transport Key Exchange** | `TLSv1.3` (`X25519`) | `TLSv1.3` (`TLS_AES_128_GCM_SHA256` on API GW) | `ML-KEM` (`X25519MLKEM768`) not advertised by default API GW | Requires CloudFront PQC edge | **NOT VERIFIED (Edge Limitation)** |

---

## 4. Cryptographic Performance Matrix (`RS256` vs `ML-DSA`)

### Local Microbenchmark (`npm run perf:measure`, 50 iterations each, Node.js `v26.13.1`)

| Metric | `RS256` | `ML-DSA-44` | `ML-DSA-65` | `ML-DSA-87` |
|---|---|---|---|---|
| **Key Generation** | 82.91 ms | 0.86 ms | 0.83 ms | 0.59 ms |
| **Signing p50 / p95 / p99** | 1.62 / 3.09 / 4.21 ms | 1.27 / 2.68 / 2.89 ms | 1.54 / 4.24 / 4.53 ms | 1.56 / 3.86 / 5.03 ms |
| **Verification p50 / p95 / p99** | 0.53 / 1.42 / 1.49 ms | 0.63 / 1.31 / 1.51 ms | 0.68 / 1.54 / 1.93 ms | 0.76 / 1.52 / 2.10 ms |
| **Public JWK Size** | 373 B | 1,790 B | 2,643 B | 3,496 B |
| **Synthetic JWT Size** | 579 B | 3,475 B | 4,660 B | 6,418 B |

### Live AWS Lambda E2E Token & Response Sizes (`swyra-auth-v2-dev`, `nodejs24.x`)

| Metric | `RS256` | `ML-DSA-44` | `ML-DSA-65` | `ML-DSA-87` |
|---|---|---|---|---|
| **Access Token Size** | 1,143 B | 4,090 B | 5,275 B | 7,033 B |
| **ID Token Size** | 719 B | 3,655 B | 4,840 B | 6,598 B |
| **Full `/oauth2/token` Response** | 2,055 B | 7,938 B | 10,308 B | 13,824 B |
| **End-to-End OAuth Lifecycle** | PASS | PASS | PASS | PASS |

**Why `ML-DSA-44` is the Primary PQC Candidate:** `ML-DSA-44` (NIST Level 2) keeps `Authorization: Bearer` headers (`4,090 B`) comfortably under common `8 KB`–`16 KB` reverse-proxy/gateway header limits, whereas `ML-DSA-87` (`7,033 B` access token alone) approaches `8 KB` header limits on some proxies. Never store `ML-DSA` JWTs in browser cookies (`4 KB` limit).

---

## 5. V1 vs V2 Latency & Resource Matrix

Per reporting rules, V1 AWS Lambda CloudWatch metrics were **not** independently measured in this session and are marked `NOT VERIFIED` (owner-reported V1 cold start was ~1,600 ms, unverified). Improvement percentages are omitted where V1 baselines are not comparable.

| Metric | V1 (`main`) | V2 (`swyra-auth-v2-dev`, 256 MB) | V2 (`swyra-auth-v2-dev`, 512 MB) | V2 (`swyra-auth-v2-dev`, 1024 MB) | Evidence |
|---|---|---|---|---|---|
| **Lambda Init Duration p50 / p95** | NOT VERIFIED | 709.45 / 776.37 ms | 566.15 / 738.08 ms | 561.70 / 723.26 ms | CloudWatch `REPORT` (10 cold) |
| **Cold Lambda Duration p50 / p95** | NOT VERIFIED | 895.39 / 1152.59 ms | 554.50 / 633.17 ms | 223.19 / 337.83 ms | CloudWatch `REPORT` (10 cold) |
| **Warm Lambda Duration p50 / p95 / p99** | NOT VERIFIED | 3.00 / 57.54 / 316.79 ms | 2.92 / 21.25 / 47.55 ms | 3.19 / 9.94 / 37.31 ms | CloudWatch `REPORT` (200 warm) |
| **Warm Client HTTPS p50 / p95 / p99** | NOT VERIFIED | 68.39 / 149.96 / 501.25 ms | 52.54 / 154.34 / 219.50 ms | 65.97 / 129.67 / 392.56 ms | `aws-benchmark.mjs` (200 warm) |
| **Max Memory Used (Peak)** | NOT VERIFIED | 161 MB | 170 MB | 188 MB | CloudWatch `REPORT` (210 reqs) |
| **Warm Error Rate** | NOT VERIFIED | 0 / 200 (0%) | 0 / 200 (0%) | 0 / 200 (0%) | `aws-benchmark.mjs` |
| **Local Login (`/sign-in/email`)** | NOT VERIFIED | p50 162.14 / p95 213.87 ms | — | — | `npm run perf:measure` |
| **Local Session (`/get-session`)** | NOT VERIFIED | p50 18.95 / p95 27.86 ms | — | — | `npm run perf:measure` |
| **Local Token Verify (RS256 JWKS)** | NOT VERIFIED | p50 0.17 / p95 0.42 ms | — | — | `npm run perf:measure` |
| **Local CORS Lookup (Uncached / Cached)** | NOT VERIFIED | p95 3.86 ms / 8.06 ms | — | — | `npm run perf:measure` |

**Recommended Production Target Configuration:** **512 MB (`x86_64`, `nodejs24.x`)** — delivers a 63% reduction in warm Lambda p95 (`21.25 ms` vs `57.54 ms`) and 38% reduction in cold Lambda duration p50 (`554.50 ms` vs `895.39 ms`) over 256 MB for an estimated ~\$0.12/1M requests increase.

---

## 6. Final Cloud Qualification Update (2026-12-09)

- **Selected Lambda Configuration:** `512 MB` (`nodejs24.x`, `x86_64`, `ap-south-1`, `swyra-auth-v2-dev`).
- **Paired Cold Compute (`Init + Exec`, n=21):** `256 MB` p50 `3,453.93 ms` → **`512 MB` p50 `1,870.61 ms` (-45.8%)** → `1024 MB` p50 `1,334.50 ms`.
- **Warm Lambda `Duration` p95 (n=530–535):** `256 MB` `123.96 ms` → **`512 MB` `44.62 ms` (-64.0%)** → `1024 MB` `20.31 ms`.
- **Estimated Total Cost (`ap-south-1`):** `~$1.85/1M` (256 MB), **`~$1.88/1M` (512 MB)**, `~$2.16/1M` (1024 MB).
- **CI Reproducibility:** Fixed unanchored `logs` / `logs/` in `.gitignore`, `backend/.gitignore`, and `frontend/.gitignore`; registered `test:redis-namespace-isolation` (`66/66` local security suites passing). Remote GitHub Actions re-run remains `NOT VERIFIED` until pushed.

### UserInfo Optimization Update (2026-12-10)
- Direct PQC verifier routing + parallel family/role lookup in `userinfo.ts` reduced live 512 MB `ML-DSA-44` UserInfo p50 from **`380.89 ms` to `74.44 ms`** (**-80.5%**) and p95 from **`624.58 ms` to `160.52 ms`** (**-74.3%**), matching `RS256` (`76.92 ms` p50).

### Trusted-Device, WebAuthn & Compromised-Credential Update (2026-12-10)
- **Distributed UserInfo Rate Limit:** Replaced in-process `BoundedEmergencyLimiter` on PQC UserInfo with Redis-backed `createRateLimiter` (`rateLimiters.userInfo`, 60/60s), verified across 2 independent Redis clients (`p50=2.34 ms`, `p95=10.56 ms`) + outage fallback.
- **Pre-Issuance Suspicious-Login Gate & WebAuthn Level 3:** Separated `"observed"` password-only browser records from `"trusted"` (`cryptographic` / `mfa_verified`) devices, added zero-session pre-issuance `trusted_devices` risk evaluation in `sign-in.ts` (`recentFailures >= 5` blocked without factor, `priorRevokedCount > 0` step-up), atomic step-up completion (`POST /api/identity/devices/step-up/verify` with `parentStepUpChallengeId`, `deviceKeyDigest`, `tokenVersion`, ledger, revocation rechecks, and fail-closed session binding), `POST /api/identity/devices/credentials/:credentialId/revoke`, WebAuthn Level 3 verification (`EC2 P-256`, `Ed25519`, `RS256`), k-anonymity compromised-password screening (with HIBP `:0` padding handling and full session/token/context/browser-set lockdown), and frontend Passkey/Step-Up UI.
- **Qualification:** Verified locally via `test:all-security:local` (**`70/70` PASS** in a single batch), `test:async-mail` (`1/1` PASS, zero AWS credentials, multi-process crash/duplicate recovery, non-blocking SQS, zero-budget `0`-job exit), `test:smtp-transport` (`2/2` PASS, native Nodemailer TLS), `test:device-security` (`10/10` PASS), `test:verified-registration` (`PASS`), `redis-test-isolation.test.ts` (`3/3` consecutive `6/6` PASS), `test:device-browser-e2e` (PASS), `test:browser-e2e` (`5/5` phases PASS), `test:unit` (`17/17` PASS), self-hosted Gmail SMTP acceptance (`smtp.gmail.com:465` for registration OTP `8,138.6 ms`, password reset `5,328.6 ms`, email change `2,127.2 ms`; SMTP-down API `p50: 19.4 ms`, `p95: 43 ms`), remote GitHub Actions CI (`046af8c`, run `48693200589`, **PASS**), and live AWS `swyra-auth-v2-dev` (`212d93d`, `CodeSha256: vmaYEcrEc3bnvyjZ/4Al19t8ELE5HpPX0gxzFmcFofw=`, `https://localhost:5175` Virtual Authenticator Passkey enroll + step-up + revoke PASS; `1/10` `get-session` error confirmed as `HTTP 429 too_many_requests`, `reqId=IK7owhfLBcwEJFQ=`). Details in [v2-device-security-qualification.md](reviews/v2-device-security-qualification.md), [v2-verified-registration-qualification.md](reviews/v2-verified-registration-qualification.md), [0009-async-mail-architecture.md](specs/0009-async-mail-architecture.md), and [PORTABILITY.md](PORTABILITY.md).

## 6. Token Lifecycle & Hierarchical Rate Limiting (P10)
- **V1 vs V2:** V2 adds RFC 9068 `typ: "at+jwt"` + `token_use: "access"` enforcement, mandatory `exp`/`iat`/`sub` checks on `userinfo` and `introspect`, and atomic Lua `RedisTokenBucketLimiter` (`userApiBucket`, `appApiBucket`, `globalServiceBucket`) alongside per-route Sliding Window limiters (`recovery*`, `totp*`, `oauthToken`, `oauthAuthorize`).
- **Evidence:** [v2-token-lifecycle-qualification.md](reviews/v2-token-lifecycle-qualification.md).

### P10 Atomic Multi-Bucket & 4-Concurrency Soak Evidence
- Verified atomic `MULTI_TOKEN_BUCKET_LUA` against live `redis:7-alpine` (`test:token-lifecycle-bucket` 2/2) and bounded `BoundedEmergencyLimiter` outage fallback.
- Bounded 4-concurrency soak (`v2-soak-benchmark.ts --duration-ms 5000`): `c=1` (`52.5 req/s`, `p50=18.24ms`), `c=10` (`283.4 req/s`, `p50=34.33ms`), `c=25` (`325.2 req/s`, `p50=74.00ms`), `c=50` (`1192.5 req/s` with `429` rate-limiting engaged, `p50=28.97ms`). Continuous 30m soak: **NOT TESTED** in-session.

### Corrected 30-Minute Real-OAuth & Live-Redis Soak (`bbcc553`+)
- **Raw Evidence:** [v2-30m-soak-results.json](reviews/artifacts/v2-30m-soak-results.json) (`951,803` total requests across `c=1/10/25/50` × `450s`, `900s` access-token TTL preserved, live `redis:7-alpine`, **`0` unexpected errors**, `84/84` token refreshes at 15m expiry, `postLoadRecoveryOk: true`).
- **Peak Sustained Accepted Throughput:** `344.9 req/s` (`c=25`, `p50=44.22ms`, `p95=71.78ms`), `342.8 req/s` (`c=50`, `p50=97.08ms`, `p95=166.29ms`), `mongoCurrentConnections=15`, `redisConnectedClients=1`.

## 7. Audit Log Security, Privacy & DB Scalability (P11a)
- **V1 vs V2:** V2 adds canonical `timestamp` export ordering with legacy `createdAt` fallback, compound `IXSCAN` risk queries (`userId_1_outcome_1_timestamp_-1`, `19/19` docs examined vs `19/100` legacy `$or`, `+20.1%` query throughput), `auth_events`/`admin_audit` PII redaction on account deletion, `eventId`-idempotent `audit_outbox` + bounded memory outage recovery for critical audit events, configurable Lambda-safe MongoDB pool defaults (`maxPoolSize: 2, minPoolSize: 0`) with boot-time connection budget validation, and safe removal of redundant `timestamp_-1`.
- **Evidence:** [v2-logging-qualification.md](reviews/v2-logging-qualification.md) (`7/7` PASS) & [v2-logging-scalability-audit.md](reviews/v2-logging-scalability-audit.md).

## 8. Durable Asynchronous Audit & Hot/Cold Storage (P11b)
- **V1 vs V2:** V2 preserves synchronous logging (`AUDIT_ASYNC_MODE=false`) and archival (`AUDIT_ARCHIVE_ENABLED=false`) as off-by-default production settings, separates authoritative login-failure state (`auth_failure_counters`) from optional async telemetry (`-25%` login request-path DB inserts at `c=10`), eliminates WAL truncation races via atomic `renameSync` rotation (`audit-wal.ts`), avoids treating Lambda `/tmp` as durable (using `audit_outbox` + optional `AUDIT_QUEUE_URL` SQS), prevents telemetry batch loss on DB outage, prevents deleted-account PII resurrection across WAL/queue/hot/archive, and validates `.jsonl.gz` `sha256` integrity with deduplicated hot/cold pagination (`audit-archive.ts`).
- **Evidence:** [v2-logging-qualification.md](reviews/v2-logging-qualification.md) (`test:p11b-async-audit` `10/10` PASS, `test:p11c-audit-reliability` `4/4` PASS, `test:p11d-direct-archive` `4/4` PASS, 3-arm `c=1/10/25/50` qualification showing `-19.5%` MongoDB writes under `direct_archive` and `0` dropped events; `AUDIT_ASYNC_MODE=false`, `AUDIT_ARCHIVE_ENABLED=false`, `AUDIT_TELEMETRY_MODE=sync` default).
