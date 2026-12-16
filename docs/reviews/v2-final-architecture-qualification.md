# SWYRA Auth V2 — Final Architecture Qualification Report

**Date:** 2026-12-16  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch / Baseline:** `v2` (`1991bf8`)  
**Remote CI Evidence:** GitHub Actions `CI Pipeline` run `49780885992` (**SUCCESS**, 11m16s)  
**Runtime Environment:** Node.js `v26.15.0`, OpenSSL `3.5.10`, Linux x64, Disposable Docker MongoDB `8.0-ubi8-slim`

---

## 1. Executive Summary & Release Recommendation

**Release Recommendation: CONDITIONAL GO**

SWYRA Auth V2 (`1991bf8`) passes all automated functional, security, atomicity, PQC (`ML-DSA` + `X25519MLKEM768` TLS 1.3), consumer JWT optimization, and bounded soak checks across local and CI environments (`75/75` security suites, all Playwright browser E2E suites `P1c`–`P5.4`, Lambda/Node/Frontend builds, SAM validation, and documentation consistency checks).

**Conditions for Production Deployment:**
1. **Live Mail Provider Delivery:** Configure a live mail provider (`ses`, `approved_smtp`, or `signed_webhook`) before enabling `IDENTITY_REGISTRATION_MODE=verified`.
2. **AWS Edge TLS & Infrastructure DDoS:** Qualify CloudFront / ACM edge TLS (`X25519MLKEM768`) and WAF/Shield L3–L7 DDoS rules in the target AWS production account.
3. **Backup-Retention Boundary:** Accept that cryptographic erasure (`AccountKeyProvider` destruction) prevents future decryption of new or unbacked-up data, while historical database/KMS snapshots remain subject to backup retention windows.

---

## 2. Qualification Matrix (PASS / FAIL / NOT TESTED / NOT APPLICABLE)

| Domain | Scope & Evidence | Status |
|---|---|---|
| **Functional E2E (Registration, Login, Recovery, Multi-Account)** | Playwright E2E (`P1c`–`P5.4`), `test:local-consumer-e2e`, `test:network-consumer-e2e` in CI `49780885992` | **PASS** |
| **OAuth/OIDC, PKCE, Refresh, Introspection, Revocation** | `oauth-security-hardening`, `cross-client-refresh-matrix`, `userinfo-introspect-auth`, `private-token-access` | **PASS** |
| **MFA, WebAuthn, Trusted Devices & Admin Isolation** | `v2-device-security`, `test:device-browser-e2e`, `p4-admin-mfa-enrollment`, `p5-admin-masking` | **PASS** |
| **PQC Signing (`ML-DSA-44/65/87`) & `v2-aead` Envelope** | `test:pqc-e2e`, `test:signing-pqc` (6/6), `perf:measure` | **PASS** |
| **P7 Google OAuth & Password Screening Integrity** | `test:google-password-portability` (4/4): HIBP compression-aware validation, mandatory SHA-256 manifest, `fsp.link` no-overwrite, cache invalidation, bucket bounds | **PASS** |
| **P8 Consumer JWT Optimization & DDoS Protection** | `test:ddos-consumer-jwt` (3/3): 1,000 local verifications with 0 SWYRA calls (`p50=0.09ms`, `p95=0.24ms`), ID-token rejection, independent HTTP route budgets | **PASS** |
| **P9 ML-KEM Hybrid TLS (`X25519MLKEM768`)** | `test:ml-kem-hybrid-tls` (2/2): `TLSv1.3` `X25519MLKEM768`, classical fallback, strict downgrade rejection, fail-closed config validation | **PASS** |
| **Atomicity, Concurrency & Fail-Closed Outages** | `p0-engine-transactions`, `p2a-intents-and-otp`, `p3-chooser-session-binding`, `test-rate-limit-failure-modes` | **PASS** |
| **Typecheck, Builds, SAM & Docs Consistency** | `typecheck`, `build` (5.6MB), `build:node` (5.7MB), `security:docs-check` (0 errors), `sam validate` (CI) | **PASS** |
| **Live AWS Edge TLS & Live Production Mail Delivery** | Not executed against live production AWS CloudFront/SES in this local/CI qualification | **NOT TESTED** |

---

## 3. Measured Performance & Soak Benchmarks (`1991bf8`)

### A. Endpoint & Crypto Latency (`npm --prefix backend run perf:measure`)
| Operation | Iterations | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---|---|---|---|---|
| `POST /api/auth/sign-in/email` | 30 | 77.33 | 98.54 | 307.63 | 307.63 |
| `GET /api/auth/get-session` | 100 | 8.23 | 13.42 | 66.25 | 66.25 |
| Consumer Token Verify (`RS256` JWKS) | 100 | 0.09 | 0.20 | 1.45 | 1.45 |
| Consumer Token Verify (1,000 reqs, 0 SWYRA calls) | 1,000 | 0.09 | 0.24 | — | — |
| `RS256` Sign / Verify | 50 | 0.85 / 0.30 | 1.05 / 0.50 | 1.54 / 0.56 | — |
| `ML-DSA-44` Sign / Verify | 50 | 0.60 / 0.38 | 1.51 / 0.52 | 1.75 / 0.54 | — |
| `ML-DSA-65` Sign / Verify | 50 | 0.81 / 0.41 | 2.28 / 0.64 | 2.99 / 0.72 | — |
| `ML-DSA-87` Sign / Verify | 50 | 0.88 / 0.34 | 2.00 / 0.56 | 2.76 / 0.67 | — |
| TLS Handshake: Classical `X25519` | 50 | 1.17 | 1.79 | — | — |
| TLS Handshake: Hybrid `X25519MLKEM768` | 50 | 1.25 | 1.72 | — | — |

### B. Bounded Concurrency Soak (`backend/scripts/v2-soak-benchmark.ts`)
- **Cold Init:** `478.96 ms` | **Cold First Request:** `21.05 ms`
- **Sustained Workload:** `500` requests (`GET /api/auth/get-session`, concurrency `10`)
- **Throughput:** `290.2 req/s` | **Errors:** `0` (`0%`)
- **Latency:** `p50=29.71 ms`, `p95=39.81 ms`, `p99=254.09 ms`, `max=319.09 ms`
- **Memory:** `rssBefore=217.39 MB`, `rssAfter=300.82 MB`, `rssDelta=+83.44 MB`

---

## 4. Security Findings Summary
- **Critical / High:** `0` open defects at `1991bf8`.
- **Resolved during P7–P9 Acceptance:**
  - Empty/uncompressed-truncated HIBP responses rejected fail-closed; compression-aware `Content-Length` handling added.
  - Mandatory SHA-256 manifest checksums, atomic `fsp.link` no-overwrite publishing, stale cache invalidation, and `MAX_BUCKET_RECORDS` allocation bounds enforced.
  - Consumer JWT verification pinned to asymmetric algorithms with strict ID-token rejection, scope enforcement, and no `/introspect` calls on invalid JWTs.
  - Independent Redis route budgets (`oauthToken`, `oauthAuthorize`, `registrationIp`) with duplicate-counting prevention and `trustedProxyCidrs` enforcement.
  - Fail-closed TLS config/mode validation (`loadHybridTlsConfigFromEnv`) preventing silent plaintext or classical fallback.

---

## 5. Deployment Readiness & Rollback Plan
- **Readiness:** Artifacts `dist/index.cjs` (Lambda `5.6 MB`, Node `5.7 MB`) and `frontend` SPA build cleanly. All SAM template checks pass in CI.
- **Rollback:** Retain V1 `main` (`941f807`) deployment target; V2 uses isolated `REDIS_KEY_PREFIX` and `v2-aead` key envelopes (backward-compatible migration path preserved).
- **Reproducible Commands:**
  - `npm --prefix backend run typecheck && npm --prefix backend run security:docs-check`
  - `npm --prefix backend run perf:measure`
  - `cd backend && node --import tsx scripts/v2-soak-benchmark.ts`
  - `npm --prefix backend run test:all-security`
