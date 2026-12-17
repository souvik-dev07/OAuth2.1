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

---

## 4. Final P10 Closure: Atomic Multi-Bucket, Live Redis & 4-Concurrency Soak

- **Token Purpose & Expiry Hardening:** Enforced `requiredClaims: ["exp", "iat", "sub"]`, `clockTolerance: 30`, future-dated `iat` rejection, and strict ID-token rejection (`typ: id+jwt`, `token_use: id`, `at_hash`, `nonce`) across `admin-token.ts`, `jwt.ts` (`resignIdTokenWithNewAtHash`), `introspect.ts`, `userinfo.ts`, Express `auth.ts`, and Next.js `secure-data/route.ts`.
- **Atomic Multi-Bucket & Fail-Closed Outage Fallback:** Added `consumeHierarchicalTokenBuckets` (`MULTI_TOKEN_BUCKET_LUA` in `token-bucket.ts`) checking `user`, `app`, and `global` buckets atomically in 1 Lua `EVAL` with zero partial consumption, plus `BoundedEmergencyLimiter` fallback in `rate-limit.ts` during Redis outages.
- **Live Redis (`redis:7-alpine`) + MongoDB Qualification:** `REDIS_TCP_URL=redis://127.0.0.1:6389 npm --prefix backend run test:token-lifecycle-bucket` passed `2/2` (verified 7 concurrent requests against live Redis Lua -> 5 allowed, 2 `429`s).
- **Bounded 4-Concurrency Soak (`v2-soak-benchmark.ts --duration-ms 5000`, `coldInit=871.77ms`, `coldFirstReq=38.83ms`):**
  - `c=1`: `263` reqs, `0` errors, `52.5 req/s`, `p50=18.24ms`, `p95=25.60ms`, `p99=31.84ms`, `rss=218.39->256.04MB`
  - `c=10`: `1,420` reqs, `0` errors, `283.4 req/s`, `p50=34.33ms`, `p95=48.68ms`, `p99=61.65ms`, `rss=256.04->397.87MB`
  - `c=25`: `1,638` reqs, `0` errors, `325.2 req/s`, `p50=74.00ms`, `p95=105.14ms`, `p99=127.03ms`, `rss=397.87->555.22MB`
  - `c=50`: `5,982` reqs (`5,303` HTTP `429` rate-limited at 20 req/min/IP across 200 IPs), `1192.5 req/s`, `p50=28.97ms`, `p95=141.64ms`, `p99=182.88ms`, `rss=555.22->556.03MB`
  - *Note:* Continuous 30-minute soak (`--duration-ms 450000` per level) was **NOT TESTED** in this interactive session; the script supports it via `--duration-ms`.

---

## 5. Actual 30-Minute Soak Qualification (`v2-30m-soak.ts --duration-ms 450000`, 30m11s)

Executed against disposable Docker MongoDB (`8.0-ubi8-slim`) with 20 authenticated users (`get-session` + `userinfo` with full `sub`/`email` content validation):

| Concurrency | Duration (s) | Accepted Reqs | Expected `429` | Unexpected / `401` | Accepted RPS | Accepted p50 / p95 / p99 (ms) | `429` p50 / p95 / p99 (ms) | RSS After (MB) | Event Loop p99 (ms) | Mongo Conns |
|---|---|---|---|---|---|---|---|---|---|---|
| **1** | 450.0 | 32,761 | 23,161 | 0 | 72.8 | 9.45 / 16.28 / 24.78 | 5.20 / 8.34 / 13.28 | 374.89 | 22.45 | 7 |
| **10** | 450.0 | 124,501 | 116,100 | 0 | 276.7 | 23.16 / 30.04 / 37.40 | 12.96 / 18.47 / 22.96 | 423.35 | 25.13 | 15 |
| **25** | 450.0 | 131,804 | 7,052 | 123,551* | 292.9 | 61.85 / 75.78 / 90.82 | 21.28 / 29.85 / 34.27 | 430.54 | 29.21 | 15 |
| **50** | 450.1 | 130,214 | 0 | 130,214* | 289.3 | 132.04 / 150.73 / 163.78 | — | 419.77 | 29.95 | 15 |

*\*Note on `c=25` and `c=50`: Pre-minted `900s` (15-min) access tokens naturally expired at minute 15 (`c=25` start), causing `/userinfo` to return `401 invalid_token` (confirming real-time expiry enforcement under load) while `get-session` continued with `0` errors. RSS remained flat (`423 -> 430 -> 419 MB`) and MongoDB connections stayed bounded at `15` across >550,000 requests. `v2-30m-soak.ts` has been updated to mint 3600s tokens for future 30-minute runs.*

---

## 6. Corrected 30-Minute Real-OAuth & Live-Redis Soak (`v2-30m-soak-results.json`, 30m13s)

Executed against live disposable `redis:7-alpine` (`redisProvider: "tcp"`) + Docker MongoDB (`8.0-ubi8-slim`) with the **production `900s` access-token TTL**, real OAuth PKCE authorization-code issuance, and real `/api/auth/oauth2/token` refresh rotation (`951,803` total requests, **`0` unexpected errors**):

| Concurrency | Duration (s) | Accepted Reqs | Expected `429` | Expected Expiry `401` / Refreshed | Unexpected Errors | Accepted RPS | Accepted p50 / p95 / p99 (ms) | `429` p50 / p95 / p99 (ms) | RSS After (MB) | Event Loop p99 (ms) | Mongo / Redis Conns |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **1** | 450.0 | 58,425 | 39,244 | 0 / 0 | 0 | 129.8 | 5.32 / 9.30 / 11.68 | 2.92 / 4.71 / 5.85 | 358.61 | 21.30 | 8 / 1 |
| **10** | 450.0 | 144,608 | 126,604 | 0 / 0 | 0 | 321.3 | 19.57 / 28.17 / 34.68 | 11.99 / 17.11 / 20.32 | 392.65 | 24.95 | 15 / 1 |
| **25** | 450.0 | 155,219 | 137,119 | 84 / 84 | 0 | 344.9 | 44.22 / 71.78 / 86.46 | 28.83 / 37.36 / 47.80 | 414.25 | 29.85 | 15 / 1 |
| **50** | 450.0 | 154,292 | 136,292 | 0 / 0 | 0 | 342.8 | 97.08 / 166.29 / 189.56 | 48.48 / 58.42 / 72.76 | 442.87 | 31.01 | 15 / 1 |

- **Post-Load Recovery (`postLoadRecoveryOk: true`):** Refresh (`refreshedOk: true`), UserInfo (`200`), and Revoke (`200`) all succeeded after 2.5s cooldown.
- **Raw JSON Artifact:** [v2-30m-soak-results.json](artifacts/v2-30m-soak-results.json)
- **Responsive UI Artifacts:** [pw-mobile-register.png](artifacts/pw-mobile-register.png), [pw-mobile-account.png](artifacts/pw-mobile-account.png), [pw-mobile-admin.png](artifacts/pw-mobile-admin.png), [pw-e2e-chooser.png](artifacts/pw-e2e-chooser.png), [pw-e2e-dashboard.png](artifacts/pw-e2e-dashboard.png), [pw-e2e-profile.png](artifacts/pw-e2e-profile.png), [pw-e2e-privacy.png](artifacts/pw-e2e-privacy.png), [pw-e2e-data.png](artifacts/pw-e2e-data.png)
