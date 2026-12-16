# SWYRA Auth V2 — Token Lifecycle & Hierarchical Rate-Limiting Qualification

**Date:** 2026-12-16  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch / Baseline:** `v2` (`6eff5d8` + P10 hardening)  

---

## 1. Token, Session & Ephemeral Credential Inventory

| Artifact | Collection / Format | Configured TTL | Authoritative Expiry & Validation | File Reference |
|---|---|---|---|---|
| **Access Token (JWT)** | `oauthAccessToken` + JWT (`typ: at+jwt`) | 900s (15 min) default | `jwtVerify` (`algorithms`, `iss`, `requiredClaims: ["exp","iat","sub"]`, `clockTolerance: 30`), `token_use === "access"`, `oauthAccessToken` + `oauth_token_families` + `checkAccountEligibilityWithLedger` | `jwt.ts`, `userinfo.ts`, `introspect.ts` |
| **ID Token (OIDC)** | JWT (`typ: id+jwt` / `nonce` / `at_hash`) | Session/grant TTL | `resignIdTokenWithNewAtHash`, rejected as Bearer/access token on `userinfo`, `introspect`, and consumer middleware | `jwt.ts`, `userinfo.ts`, `introspect.ts`, `auth.ts` |
| **Refresh Token Family** | `oauth_token_families` + `oauthRefreshToken` | Engine policy + inactivity/family tracking | Atomic CAS (`activeTokenHash`, `rotationOwner`, `status: "active"`), 2000ms grace window, cascade revocation on replay | `token-families.ts`, `token-claim.ts`, `token-refresh.ts` |
| **Authorization Code** | `oauthAuthorizationCode` | TTL index (`expiresAt`, `expireAfterSeconds: 0`) | Atomic single-use consumption + PKCE `S256` `timingSafeEqual` + `clientId` & `redirectUri` binding | `pkce.ts`, `token-code.ts` |
| **Browser Session Set** | `browser_session_sets` (`__Host-swyra-browser`) | TTL index (`expiresAt`, `expireAfterSeconds: 0`) | Independent per-account entry status (`active`/`signed_out`), CAS `version` | `browser-session-registry.ts`, `indexes.ts` |
| **Identity Context** | `identity_contexts` | TTL index (`expiresAt`, `expireAfterSeconds: 0`) | `revokedAt` check, `setId`/`entryId` binding | `owner-contexts.ts`, `indexes.ts` |
| **Registration Intent & OTP** | `registration_intents`, `mail_budgets` | TTL index (`expiresAt`, `expireAfterSeconds: 0`) | HMAC-SHA-256 OTP digest, attempt budget, transactional account creation | `registration-verify.ts`, `registration-complete.ts` |
| **TOTP Replay Step** | `totp_used_steps` | TTL index (`expiresAt`, `expireAfterSeconds: 0`) | Unique `(userId, step, secretDigest)` atomic claim | `totp-replay-guard.ts`, `indexes.ts` |
| **WebAuthn / Step-Up Challenge** | `webauthn_challenges`, `device_step_up_challenges` | TTL index (`expiresAt`, `expireAfterSeconds: 0`) | Single-use challenge consumption + counter verification | `webauthn.ts`, `indexes.ts` |
| **OAuth Transaction** | `oauth_transactions` | TTL index (`expiresAt`, `expireAfterSeconds: 0`) | Per-tab `transactionId` + CAS `selection_revision` | `oauth-transactions.ts`, `indexes.ts` |
| **Backup Codes & Deletion Receipt** | `twoFactor.backupCodes`, `deletion_jobs` | 24h (`DELETION_RECEIPT_TTL_MS`) | `timingSafeEqualStr` single-use CAS inside MongoDB transaction | `recovery.ts`, `deletion.ts` |

---

## 2. Hierarchical Distributed Rate Limiting (Part B)

- **Atomic Redis Token Bucket** (`backend/src/infrastructure/redis/token-bucket.ts`): Uses server-side `redis.call('TIME')` and `HMGET`/`HSET`/`PEXPIRE` via Lua `EVAL`, portable across both `TcpRedisClient` and `UpstashRedis`.
- **Hierarchy & Production Recommendations:**
  - **Per-User Quota (`userApiBucket`):** `RATE_LIMIT_USER_CAPACITY=60`, `RATE_LIMIT_USER_REFILL_PER_SEC=2` (keyed strictly by verified `payload.sub`).
  - **Per-App Quota (`appApiBucket`):** `RATE_LIMIT_APP_CAPACITY=600`, `RATE_LIMIT_APP_REFILL_PER_SEC=20` (keyed strictly by verified `client_id`/`azp`).
  - **Global Service Protection (`globalServiceBucket`):** `RATE_LIMIT_GLOBAL_CAPACITY=5000`, `RATE_LIMIT_GLOBAL_REFILL_PER_SEC=200`.
  - **Pre-Auth / Sensitive Sliding Windows:** Preserved for `signIn` (20/min), `twoFactor` (10/min), `signUp` (5/min), `passwordReset` (5/min), `recoveryIp` (10/15m), `recoveryAccount` (5/15m), `totpIp` (20/15m), `totpSubject` (20/15m), `oauthToken` (60/min), `oauthAuthorize` (60/min).
- **Responses:** HTTP `429` with `Retry-After` (in seconds) and `X-RateLimit-Remaining: 0`.

---

## 3. Qualification Evidence & Release Recommendation

- **`test:token-lifecycle-bucket` (`p10-token-lifecycle-and-token-bucket.test.ts`):** **PASS (2/2)**
  - Verified RFC 9068 `typ: "at+jwt"` and `token_use: "access"`, and rejection (`401`) of ID tokens, missing `exp`, and future-dated `iat` on `/api/auth/oauth2/userinfo`.
  - Verified per-user Token Bucket isolation (`user-A` `429` with `Retry-After >= 1` while `user-B` under `app-1` succeeds).
  - Token Bucket benchmark (500 ops): `p50=0.001ms`, `p95=0.001ms`, `p99=0.004ms` (in-memory eval mock; live Redis/Valkey TCP verified in `test:provider-portability`).
- **Release Recommendation:** **CONDITIONAL GO** (all local/CI checks passing; production cutover conditioned on live AWS edge TLS, live transactional mail provider, and production Redis/Upstash sizing).
