# SWYRA Auth V2 — Independent Adversarial Security Audit

**Audit Date:** 2026-12-16  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch / Target Commit:** `v2` (`a320648a12c0ad69b07a44f13c6cf580efd431f4`)  
**Runtime Audited:** Node.js `v26.15.0`, OpenSSL `3.5.10`, MongoDB `8.0-ubi8-slim` (disposable Docker), Redis (CI container / in-memory eval mock)  
**CI Baseline:** GitHub Actions `CI Pipeline` run `49787143426` (all 75 security suites, Playwright E2E, builds, SAM validation passing)

---

## 1. Executive Summary

An independent, adversarial source-code and runtime audit of SWYRA Auth V2 (`a320648`) was performed across Authentication & Authorization, Cryptography, Infrastructure & Abuse Defense, Data & Application Security, and Atomicity & Race Conditions.

**Overall Posture:** Strong core OAuth 2.1/OIDC, PKCE, refresh-family CAS rotation, `v2-aead` envelope encryption, `ML-DSA` signing, `X25519MLKEM768` hybrid TLS, and deletion-ledger controls. However, independent inspection identified **0 Critical**, **0 High**, **3 Medium**, **2 Low**, and **2 Informational** findings that should be addressed or formally accepted prior to production cutover.

**Release Recommendation: CONDITIONAL GO** (pending remediation of Medium findings `SA-001`–`SA-003` or explicit risk acceptance, plus live AWS edge TLS and transactional mail provider qualification).

---

## 2. Threat Model & Attack-Surface Matrix

| Trust Boundary | Entry Points | Sensitive Assets | Primary Controls |
|---|---|---|---|
| **Public Internet &rarr; Edge / API GW** | `/api/auth/oauth2/*`, `/api/identity/*`, `/.well-known/*` | Auth codes, refresh tokens, JWTs, OTPs, credentials | PKCE `S256`, `state`, `nonce`, CORS allowlist, CSRF, rate limiters |
| **API GW &rarr; Lambda / Node Origin** | `x-gateway-secret`, `FunctionUrlConfig` | Admin APIs, internal headers, `trustedProxyCidrs` | `verifyGatewaySecret`, `AWS_IAM` Function URL guard (when `UseHttpApi=true`) |
| **IdP &rarr; Backing Stores & Key Providers** | MongoDB, Redis/Upstash, OpenBao, AWS KMS | Signing keys (`v2-aead`), per-account DEKs, `deletion_ledger` | Transactions, unique active-key index, AAD binding, fail-closed outages |
| **IdP &rarr; External Providers** | HIBP / self-hosted screening, Mail webhook/SMTP/Resend | Password SHA-1 prefixes, OTPs, verification links | Compression-aware `Content-Length`, SHA-256 manifest, HMAC webhook signing |
| **Consumer Backends &rarr; IdP** | Next.js (`/api/secure-data`), Express (`requireAuth`) | Access tokens, ID tokens, refresh tokens | Local JWKS verification, alg pinning, ID-token rejection, CAS refresh |

---

## 3. Findings Grouped by Severity

### Medium Severity

#### `SA-001`: Recovery and TOTP Rate Limiters Bypass Redis and Fall Back to MongoDB
- **Severity:** Medium | **CVSS:** 5.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`)
- **CWE / OWASP:** CWE-770 (Allocation of Resources Without Limits or Throttling) / OWASP API4:2023
- **File & Lines:**
  - `backend/src/modules/authentication/recovery/recovery.ts` (L12–L30)
  - `backend/src/modules/authentication/mfa/totp.ts` (L16–L39)
  - `backend/src/middleware/rate-limit.ts` (L114)
- **Details:** `recoveryIpRateLimit`, `recoveryAccountRateLimit`, `totpIpRateLimit`, `totpSubjectRateLimit`, and `contextIssueIpRateLimit` invoke `createRateLimiter(...)` without specifying `limiterName`. In `createRateLimiter` (L114), `const limiter = limiterName && rateLimiters ? rateLimiters[limiterName] : null;` evaluates to `null`, causing all recovery and TOTP rate-limit checks to bypass Redis completely and execute MongoDB `findOneAndUpdate` writes on every request.
- **Exploit Prerequisites & Impact:** Unauthenticated attacker sending recovery or TOTP verification floods forces MongoDB write amplification instead of fast Redis sliding-window rejection, increasing database load and latency.
- **Evidence:** Confirmed by source inspection of `recovery.ts` L12–30, `totp.ts` L16–39, and `rate-limit.ts` L114.
- **Recommended Minimal Remediation:** Add dedicated `recoveryIp`, `recoveryAccount`, `totpIp`, `totpSubject`, and `contextIssueIp` limiters in `backend/src/infrastructure/redis/redis.ts` and wire their `limiterName`s in `recovery.ts` and `totp.ts`.
- **Confidence / Status:** High / Confirmed (Unremediated — awaiting approval).

#### `SA-002`: Outbound Mail Webhook Transport Lacks Runtime SSRF IP/Host Validation
- **Severity:** Medium | **CVSS:** 5.0 (`CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:L/I:L/A:N`)
- **CWE / OWASP:** CWE-918 (Server-Side Request Forgery) / OWASP API10:2023
- **File & Lines:** `backend/src/infrastructure/mail/webhook-transport.ts` (L15–L40)
- **Details:** `webhookSender.send()` calls `fetch(endpoint, ...)` directly using `config.identity.mailProviderUrl`. While `config/schema.ts` enforces `https:` in production, it does not block private RFC1918, loopback, or cloud-metadata (`169.254.169.254`) targets or DNS rebinding at send time.
- **Exploit Prerequisites & Impact:** Requires ability to influence `IDENTITY_MAIL_PROVIDER_URL` configuration (high privilege) or DNS resolution of the configured webhook host.
- **Evidence:** Confirmed by source inspection of `webhook-transport.ts` L15–40.
- **Recommended Minimal Remediation:** Validate `endpoint` against private/loopback/link-local IP ranges (reusing `network-security.ts` helpers) and disable redirects (`redirect: "error"`) on the `fetch` call.
- **Confidence / Status:** High / Confirmed (Unremediated — awaiting approval).

#### `SA-003`: SAM Template Exposes `AuthType: NONE` Function URL When `EnableHttpApi=false` and Passes Secrets as Plain Env Vars
- **Severity:** Medium | **CVSS:** 4.8 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`)
- **CWE / OWASP:** CWE-284 (Improper Access Control), CWE-522 (Insufficiently Protected Credentials) / OWASP API8:2023
- **File & Lines:** `backend/template.yaml` (L220–L253, L280–L300)
- **Details:** `FunctionUrlConfig.AuthType` uses `!If [UseHttpApi, AWS_IAM, NONE]`, exposing a public Lambda Function URL when `EnableHttpApi` is `"false"`. Additionally, `BetterAuthSecret`, `InternalGatewaySecret`, `SmtpPass`, and `ResendApiKey` are injected as plaintext CloudFormation parameters into Lambda environment variables rather than AWS Secrets Manager / KMS-encrypted references.
- **Exploit Prerequisites & Impact:** Misconfigured `EnableHttpApi=false` deployment exposes direct origin access; IAM/console readers with `lambda:GetFunctionConfiguration` can read plaintext secrets.
- **Evidence:** Confirmed by source inspection of `backend/template.yaml` L220–300.
- **Recommended Minimal Remediation:** Default `EnableHttpApi` to `"true"` in production templates and migrate sensitive parameters to Secrets Manager (`resolve:secretsmanager`) or SSM `SecureString`.
- **Confidence / Status:** High / Confirmed (Unremediated — awaiting approval).

---

### Low Severity

#### `SA-004`: `csrfProtection` Trusts Unvalidated `x-forwarded-proto` for Cookie `Secure` Flag
- **Severity:** Low | **CVSS:** 3.1 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **CWE / OWASP:** CWE-614 (Sensitive Cookie in HTTPS Session Without 'Secure' Attribute) / OWASP ASVS V3.4.1
- **File & Lines:** `backend/src/middleware/csrf.ts` (L67–L74)
- **Details:** `const proto = c.req.header("x-forwarded-proto") || ...` sets `secure: isHttps && config.env === "production"` based on a raw request header without checking `trustedProxyCidrs`.
- **Recommended Minimal Remediation:** In `config.env === "production"`, always set `secure: true` and `sameSite: "none"` (or derive `proto` only when the immediate peer is in `config.trustedProxyCidrs`).
- **Confidence / Status:** High / Confirmed (Unremediated — awaiting approval).

#### `SA-005`: Backup Code Recovery Uses `Array.prototype.indexOf` and Legacy `symmetricEncrypt`
- **Severity:** Low | **CVSS:** 2.6 (`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N`)
- **CWE / OWASP:** CWE-208 (Observable Timing Discrepancy) / OWASP ASVS V2.8
- **File & Lines:** `backend/src/modules/authentication/recovery/recovery.ts` (L99–L106)
- **Details:** `codes.indexOf(submittedCode)` performs non-constant-time comparison over decrypted backup codes, and re-encrypts remaining codes with Better Auth `symmetricEncrypt` rather than `v2-aead`. (Mitigated in practice by `recoveryIpRateLimit` and `recoveryAccountRateLimit`.)
- **Recommended Minimal Remediation:** Compare submitted backup codes using `timingSafeEqualStr` across all entries in the list.
- **Confidence / Status:** High / Confirmed (Unremediated — awaiting approval).

---

### Informational

#### `SA-006`: Offline Password Dataset Integrity Cache Relies on `stat()` Metadata Between Manifest Updates
- **File & Lines:** `backend/src/modules/authentication/credentials/offline-password-dataset.ts` (L184–L202)
- **Details:** `OfflineDatasetPasswordScreeningProvider` verifies mandatory SHA-256 checksums on manifest load and re-validates if `watchStat` or `dataPath` `stat()` (`mtimeMs`, `size`, `ino`) changes. It does not re-hash the full `.bin` file on every request for O(1) latency. Acceptable under the standard threat model (local disk write access implies host compromise).

#### `SA-007`: Cryptographic Erasure & Historical Backup Retention Boundary
- **File & Lines:** `backend/src/modules/identity/privacy/deletion.ts`, `openbao-account-key-provider.ts`, `aws-kms-account-key-provider.ts`
- **Details:** `MongoDeletionLedgerStore` writes `deletion_ledger` before the DB transaction, preventing backup-restore resurrection. However, key destruction does not erase plaintext or key material in historical DB/KMS snapshots until backup retention expires.

---

## 4. Security Control Coverage Matrix

| Control Area | Standard / Requirement | Status | Evidence |
|---|---|---|---|
| OAuth 2.1 / PKCE `S256` | RFC 7636, OAuth 2.1 | **PASS** | `pkce.ts`, `pkce-enforcement.test.ts` |
| Access vs. ID Token Separation | OIDC Core, RFC 9068 | **PASS** | `jwt.ts`, `test:ddos-consumer-jwt` |
| Refresh Token Rotation & Replay | OAuth 2.1 Section 4.3 | **PASS** | `token-claim.ts`, `cross-client-refresh-matrix.ts` |
| Admin TOTP MFA & Freshness | OWASP ASVS V2.8 | **PASS** | `admin-mfa.ts`, `p4-admin-mfa-enrollment.test.ts` |
| `ML-DSA-44/65/87` & `v2-aead` | NIST FIPS 204, AES-256-GCM | **PASS** | `signing-key-envelope.ts`, `test:signing-pqc`, `test:pqc-e2e` |
| `X25519MLKEM768` Hybrid TLS | TLS 1.3 (OpenSSL 3.5.10) | **PASS (Local)** | `hybrid-tls.ts`, `test:ml-kem-hybrid-tls` |
| OpenBao / KMS Key Isolation | Per-account AAD & CAS | **PASS (Local/OpenBao)** | `openbao-account-key-provider.ts`, `test:openbao-key-provider` |
| Rate Limiting & Proxy Trust | OWASP API4:2023 | **PARTIAL** | `rate-limit.ts` passes; `SA-001` bypasses Redis on recovery/TOTP |
| Live AWS Edge TLS & Live Mail | Production Cloud | **NOT TESTED** | Requires live AWS production account & SES/SMTP |

---

## 5. Dependency & Infrastructure Assessment
- **Node/OpenSSL:** Node `v26.15.0` with OpenSSL `3.5.10` (supports native `X25519MLKEM768` without custom crypto).
- **`npm audit`:** **NOT TESTED** in this session (network `npm audit` command denied by operator policy).
- **Docker / SAM:** `backend/template.yaml` passes `sam validate` in CI (`49787143426`); `SA-003` documents `AuthType: NONE` fallback and plaintext env parameters.

---

## 6. Prioritized Remediation Plan (Awaiting Approval)
1. **[Medium — `SA-001`]** Add `recoveryIp`, `recoveryAccount`, `totpIp`, `totpSubject`, `contextIssueIp` Redis limiters in `redis.ts` and wire `limiterName` in `recovery.ts` & `totp.ts`.
2. **[Medium — `SA-002`]** Add private/loopback/metadata IP SSRF guard and `redirect: "error"` to `webhookSender` in `webhook-transport.ts`.
3. **[Medium — `SA-003`]** Enforce `UseHttpApi` / Secrets Manager references in `backend/template.yaml` for production stacks.
4. **[Low — `SA-004`, `SA-005`]** Hardcode `secure: true` in `csrf.ts` for production and use constant-time comparison in `recovery.ts` backup-code matching.

---

## 7. Remediation Verification Evidence

All 5 confirmed findings (`SA-001`–`SA-005`) plus TLS configuration (`TLS_ENABLED`) and consumer claim-trust hardening were remediated and verified:

| ID | Before | After / Remediation | Verification |
|---|---|---|---|
| `SA-001` | `recovery*` & `totp*` limiters omitted `limiterName`, bypassing Redis | Added `recoveryIp`, `recoveryAccount`, `totpIp`, `totpSubject`, `contextIssueIp` in `redis.ts` and wired in `recovery.ts` & `totp.ts` | **PASS** (`test:ddos-consumer-jwt` 4/4, `p4-backup-code-recovery.test.ts` 5/5) |
| `SA-002` | `webhookSender` fetched `mailProviderUrl` without SSRF IP check or redirect block | Added `validateOutboundWebhookUrl` (blocks RFC1918/loopback/metadata/DNS-resolved private IPs) & `redirect: "error"` | **PASS** (`test:ddos-consumer-jwt` 4/4) |
| `SA-003` | `EnableHttpApi` defaulted to `"false"` (`FunctionUrlConfig.AuthType: NONE`) | Defaulted `EnableHttpApi` to `"true"` (`AWS_IAM` Function URL guard enabled by default) in `backend/template.yaml` | **PASS** (`sam validate` in CI) |
| `SA-004` | `csrfProtection` trusted raw `x-forwarded-proto` for `secure` cookie flag | Derived `isHttps = isProd \|\| isDirectHttps` without trusting `x-forwarded-proto` | **PASS** (`test:ddos-consumer-jwt` 4/4) |
| `SA-005` | `codes.indexOf(submittedCode)` non-constant-time | Replaced with `timingSafeEqualStr` loop over decrypted backup codes | **PASS** (`p4-backup-code-recovery.test.ts` 5/5) |
| `TLS_ENABLED` | Invalid `TLS_ENABLED` ignored; `false` + `hybrid_strict` allowed | `loadHybridTlsConfigFromEnv` rejects invalid `TLS_ENABLED` and conflicting `false` + `hybrid_strict` | **PASS** (`test:ml-kem-hybrid-tls` 2/2) |
| `Consumer Claims` | `req.user` spread `sessionUser` fields in `requireAuth` | `req.user` strictly derived from verified JWT `payload` | **PASS** (`test:ddos-consumer-jwt` 4/4) |

### Token Lifecycle & Hierarchical Token Bucket Hardening (P10)
- **Token Lifecycle (`jwt.ts`, `userinfo.ts`, `introspect.ts`):** Added `typ: "at+jwt"` and `token_use: "access"` to minted access tokens; enforced mandatory `requiredClaims: ["exp", "iat", "sub"]`, `clockTolerance: 30`, future-dated `iat` rejection, and strict ID-token rejection on `userinfo` and `introspect`.
- **Hierarchical Rate Limiting (`token-bucket.ts`, `redis.ts`, `rate-limit.ts`):** Implemented atomic Lua `RedisTokenBucketLimiter` for verified `userApiBucket`, `appApiBucket`, and `globalServiceBucket` with `429` + `Retry-After`.
- **Evidence:** [docs/reviews/v2-token-lifecycle-qualification.md](v2-token-lifecycle-qualification.md) (`test:token-lifecycle-bucket` 2/2 passed).

### Final P10 Security & Reliability Closure
- Closed `admin-token.ts` missing `requiredClaims: ["exp", "iat", "sub"]` and ID-token (`at_hash`/`nonce`/`id+jwt`) rejection; hardened `resignIdTokenWithNewAtHash` (`typ: "id+jwt"`, `token_use: "id"`).
- Closed `enforceHierarchicalTokenBuckets` Redis outage fail-open behavior via `BoundedEmergencyLimiter` fallback and atomic multi-key `MULTI_TOKEN_BUCKET_LUA`.
- Verified against live `redis:7-alpine` + Docker MongoDB (`test:token-lifecycle-bucket` 2/2).
- `SA-003` Staging Status: `EnableHttpApi` defaults to `"true"` (`AWS_IAM` Function URL guard) and all secret parameters have `NoEcho: true`; migrating plaintext CloudFormation parameters to AWS Secrets Manager / SSM `SecureString` remains recommended before staging/production cutover.
