# SWYRA Auth V2 — Cloud Development Qualification Report

**Date:** 2026-12-09  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch:** `v2`  
**Base Commit SHA:** `c0558ce5050f4f1d231ae62d38cbb412fe9087a7` (plus working-tree fixes detailed below)  
**Qualification Status:** **DEPLOYED AND QUALIFIED FOR CLOUD DEVELOPMENT** (with explicit `NOT VERIFIED` items documented in Section 18)

---

## 1. Deployed Source & Pre-Deployment Corrections

The following pre-deployment corrections were implemented and verified before deploying `swyra-auth-v2-dev`:

1. **MongoDB `$or` Overwrite Fix (`backend/src/modules/oauth/discovery/keys.ts`)**: Replaced `{ ...algFilter, $or: [...] }` with explicit `$and: [algFilter, { active: ... }, keyMaterialFilter]` so `RS256` key lookup never drops its algorithm filter.
2. **Strict Algorithm Fallback Removal**: Removed silent `RS256` fallbacks on explicitly unsupported `signingAlg` values in `backend/src/modules/oauth/discovery/jwt.ts` (`resignIdTokenWithNewAtHash`), `backend/src/modules/oauth/tokens/userinfo.ts`, and `backend/src/modules/oauth/tokens/introspect.ts`, preserving `RS256` compatibility only when `signingAlg` metadata is absent on legacy records.
3. **Function URL Direct-Origin Bypass Prevention (`backend/template.yaml`)**: Set `FunctionUrlConfig.AuthType: !If [UseHttpApi, AWS_IAM, NONE]` so enabling API Gateway (`EnableHttpApi=true`) removes public `AuthType: NONE` permissions on the Lambda Function URL (verified returning `403`), while leaving the production `oauth` stack (`EnableHttpApi=false`) untouched.
4. **Redis Namespace Isolation (`REDIS_KEY_PREFIX`)**: Added `REDIS_KEY_PREFIX` (default `swyra`, set to `swyra-v2-dev` in dev) across `backend/src/config/{schema,index}.ts`, `backend/src/infrastructure/redis/redis.ts`, `backend/src/cache/redis-origin.ts`, and `backend/src/cache/origin-lua.ts`.
5. **Localhost Browser CSRF Header Support (`frontend/lib/auth-client.ts`)**: Added `fetchOptions.onRequest` to attach `x-csrf-token` from `csrfHeaders()` on `authClient` requests so strict backend CSRF double-submit validation works through the Vite proxy without disabling CSRF or Secure cookies. *(Note: `frontend/AGENTS.md` Section 4 lists `lib/auth-client.ts` as frozen for UI-only tasks; this `/develop` change strengthens CSRF header propagation.)*

---

## 2. AWS Development Stack Configuration

- **AWS Account:** `445567096027` (`arn:aws:iam::445567096027:user/personal_dev`)
- **AWS Region:** `ap-south-1`
- **Stack Name:** `swyra-auth-v2-dev` (`UPDATE_COMPLETE`)
- **Lambda Function Name:** `swyra-auth-v2-dev`
- **Runtime:** `nodejs24.x` (observed `Node.js v24.22.3`, `nodejs:24.mainline.v139`)
- **Architecture:** `x86_64`
- **Memory Baseline:** `256 MB` (restored after `256/512/1024 MB` benchmark)
- **Timeout:** `30 s`
- **Provisioned Concurrency:** Disabled
- **Deployment Package:** ZIP (`942,028` bytes uploaded; uncompressed `dist/index.cjs` `5.0mb`)
- **Log Group:** `/aws/lambda/swyra-auth-v2-dev` (14-day retention)
- **Isolation Boundaries:**
  - Dedicated MongoDB database: `oauthservice-v2-dev` (separate from production `oauthservice`)
  - Isolated Redis namespace: `REDIS_KEY_PREFIX=swyra-v2-dev`
  - Fresh `BETTER_AUTH_SECRET` and `INTERNAL_GATEWAY_SECRET`
  - `NODE_ENV=production`, `ALLOW_DEV_CLIENTS_IN_PRODUCTION=true`, `OPEN_APP_MEMBERSHIP_BYPASS_ENABLED=true`, `IDENTITY_REGISTRATION_MODE=disabled` (live mail provider not provisioned in dev)
  - Production `oauth` stack (`oauth-ApiFunction-YMDxfk7mCZda`) was **not modified**.

---

## 3. Deployment Commands & Results

- **Template Validation:** `cd backend && SAM_CLI_TELEMETRY=0 sam validate --lint --template template.yaml --region ap-south-1 --profile aws` → **PASS**
- **SAM Deployment:** `sam deploy --config-file samconfig.dev.toml --template-file template.yaml --no-confirm-changeset --no-fail-on-empty-changeset --parameter-overrides ...` → **PASS** (`CREATE_COMPLETE` / `UPDATE_COMPLETE`)
- **Direct Function URL Check:** `curl -s -o /dev/null -w "%{http_code}" https://uu5j6a7p6zwskiixndlpq6dbly0ghdkz.lambda-url.ap-south-1.on.aws/health` → **`403`**

---

## 4. Development Backend URL

- **API Gateway HTTP API v2 Endpoint:** `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`
- **Health:** `GET /health` → `200 {"status":"ok",...}`
- **Readiness:** `GET /ready` → `200 {"status":"ready"}`

---

## 5. Local Frontend Configuration & Topology

- **Request Topology:** Browser (`https://localhost:5175` via local TLS-terminating proxy) → Vite dev server (`http://127.0.0.1:5174`, `BACKEND_URL=https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`, `INTERNAL_GATEWAY_SECRET=<dev-secret>`) → AWS API Gateway HTTP API v2 → Lambda `swyra-auth-v2-dev`.
- **Why local HTTPS:** `NODE_ENV=production` on Lambda sets `Secure` and `SameSite=None` on `csrf_token`, `__Secure-better-auth.session_token`, and `__Host-swyra-browser`. Serving the local frontend over HTTPS preserves all cookie protections without weakening backend security.
- **Latency Implication:** Local Vite proxy + local TLS adds ~1–3 ms hop overhead compared to direct API Gateway calls; network RTT from local machine to `ap-south-1` dominates (~45–70 ms warm).
- **Startup Command:**
  ```bash
  cd frontend && BACKEND_URL=https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com INTERNAL_GATEWAY_SECRET=<dev-secret> npm run dev -- --port 5174
  ```

---

## 6. Exact Pre-Deployment & Local Test Results

| Check | Command | Result |
|---|---|---|
| Redis namespace isolation | `cd backend && npx tsx tests/security/redis-namespace-isolation.test.ts` | **PASS** (CORS cache, Lua invalidation, lease cleanup, global invalidation, rate-limit prefix) |
| Backend typecheck & Lambda build | `cd backend && npm run typecheck && npm run build` | **PASS** (`dist/index.cjs` `5.0mb`) |
| Security docs & integration checks | `cd backend && npm run security:docs-check && npm run security:integration-check` | **PASS** (0 errors, 0 violations) |
| Backend unit suite (17 suites) | `cd backend && npm run test:unit` | **PASS** (17/17, including `test:signing-pqc` with `$and` & fallback rejection) |
| Dedicated PQC E2E | `cd backend && npm run test:pqc-e2e` | **PASS** (4/4) |
| Frontend typecheck, lint, UI build | `cd frontend && npx tsc -b && npm run lint && npm run build:ui` | **PASS** (`index-JBtP0rdm.js` `414.40 kB` / `133.48 kB` gz) |
| Process restart, cross-process refresh, browser, consumer E2E | `cd backend && npm run test:process-restart && npm run test:cross-process-refresh && npm run test:browser-e2e && npm run test:local-consumer-e2e && npm run test:network-consumer-e2e` | **PASS** (executed pre-deploy; `local-consumer-e2e` 11/11, `network-consumer-e2e` 6/6) |

---

## 7. Cloud API & Browser E2E Results

### Live AWS API E2E (`https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`)
- `GET /.well-known/openid-configuration` & `GET /.well-known/jwks.json`: **PASS** (`issuer` matches `HttpApiUrl`).
- Synthetic signup & sign-in, invalid credentials (`401`), direct backend access without `x-gateway-secret` (`403`), NoSQL injection (`400`), CORS allowlist (`http://localhost:5174` allowed, `https://evil.example` rejected), invalid `redirect_uri` (`400`): **PASS**.
- Admin MFA: `GET /api/admin/stats` blocked pre-MFA (`403`), TOTP enrollment + verification + post-MFA `GET /api/admin/stats` (`200`): **PASS**.

### Playwright Browser E2E (`https://localhost:5175` → Vite → AWS)
- `/register` load (`IDENTITY_REGISTRATION_MODE=disabled`), `/auth` sign-in, `/account`, `/account/profile`, `/account/privacy`, `/account/data`, OAuth `/authorize` flow, `/admin/login` → `/admin/two-factor` (TOTP) → `/admin` → `/admin/clients`: **PASS**.
- Browser cookies verified: `csrf_token`, `__Secure-better-auth.session_token`, `__Host-swyra-browser`, `swyra_device_id` (all `Secure: true`).
- `pageErrors: []`, `corsErrors: []`.

---

## 8. RS256 & ML-DSA Cloud Compatibility Matrix

All four algorithms passed full live AWS OAuth 2.1 lifecycle (`authorize` + PKCE `S256` → `token` → independent `jose` JWKS verification + `at_hash` check → `userinfo` → `introspect` → `refresh_token` rotation → `revoke`):

| Algorithm | Access Token (B) | ID Token (B) | Token Response (B) | `at_hash` | UserInfo | Introspect | Refresh | Revoke |
|---|---|---|---|---|---|---|---|---|
| `RS256` | 1,143 | 719 | 2,055 | Verified | 200 | `active: true` | 200 | 200 |
| `ML-DSA-44` | 4,090 | 3,655 | 7,938 | Verified | 200 | `active: true` | 200 | 200 |
| `ML-DSA-65` | 5,275 | 4,840 | 10,308 | Verified | 200 | `active: true` | 200 | 200 |
| `ML-DSA-87` | 7,033 | 6,598 | 13,824 | Verified | 200 | `active: true` | 200 | 200 |

---

## 9. AWS Cold-Start, Warm Latency & Memory Comparison

**Independently Measured** on `swyra-auth-v2-dev` (`ap-south-1`, `nodejs24.x`, `x86_64`) via CloudWatch `REPORT` logs (10 cold starts + 200 warm requests per memory tier across `/health`, `/.well-known/jwks.json`, `/.well-known/openid-configuration`, `/ready`):

| Memory | Cold Init p50 / p95 (ms) | Cold Lambda Dur p50 / p95 (ms) | Warm Lambda Dur p50 / p95 / p99 (ms) | Warm Client HTTPS p50 / p95 / p99 (ms) | Max Mem Used (MB) | Warm Errors |
|---|---|---|---|---|---|---|
| **256 MB** | 709.45 / 776.37 | 895.39 / 1152.59 | 3.00 / 57.54 / 316.79 | 68.39 / 149.96 / 501.25 | 161 | 0 / 200 |
| **512 MB** | 566.15 / 738.08 | 554.50 / 633.17 | 2.92 / 21.25 / 47.55 | 52.54 / 154.34 / 219.50 | 170 | 0 / 200 |
| **1024 MB** | 561.70 / 723.26 | 223.19 / 337.83 | 3.19 / 9.94 / 37.31 | 65.97 / 129.67 / 392.56 | 188 | 0 / 200 |

*(Note: Client-observed cold HTTPS latency was ~6.0–7.3 s due to concurrent 20-request burst + local TLS/DNS; Lambda-side `Init Duration` + `Duration` is the authoritative compute cold-start metric.)*

---

## 10. Estimated AWS Cost Comparison (`ap-south-1`, Estimates)

Using standard `ap-south-1` on-demand pricing (`$0.20 / 1M` Lambda requests, `$0.0000166667 / GB-s`, `$1.00 / 1M` HTTP API v2 requests) and measured mean billed duration (`98.19 ms` @ 256 MB, `64.12 ms` @ 512 MB, `47.31 ms` @ 1024 MB):

| Memory | Est. Compute / 1k req | Est. Total (Lambda + HTTP API) / 1k req | Est. Total / 1M req |
|---|---|---|---|
| **256 MB** | \$0.00041 | \$0.00161 | \$1.61 |
| **512 MB** | \$0.00053 | \$0.00173 | \$1.73 |
| **1024 MB** | \$0.00079 | \$0.00199 | \$1.99 |

**Recommended Configuration:** **512 MB (`x86_64`, `nodejs24.x`)** — cuts warm Lambda p95 from `57.54 ms` to `21.25 ms` (-63%) and cold Lambda duration p50 from `895.39 ms` to `554.50 ms` (-38%) for only ~\$0.12 more per 1M requests.

---

## 11. ML-KEM Transport Verification

- `openssl s_client -connect 2tkpsqol3i.execute-api.ap-south-1.amazonaws.com:443 -groups X25519MLKEM768:X25519` negotiated `TLSv1.3`, `TLS_AES_128_GCM_SHA256`.
- **Limitation:** Default API Gateway HTTP API v2 ingress does not advertise `X25519MLKEM768` post-quantum key exchange. Enabling ML-KEM transport requires placing an edge distribution (e.g., CloudFront with post-quantum TLS policy) in front of the origin; not provisioned here to avoid unexpected paid infrastructure.

---

## 12. Remaining Blockers & `NOT VERIFIED` Items

- **Verified Registration Mail Delivery (`IDENTITY_REGISTRATION_MODE=verified`)**: **NOT VERIFIED** in cloud dev (no live SES/SMTP/signed-webhook mail provider provisioned).
- **Protected Profile Cloud Route (`PUT /api/identity/profile`)**: Returned `404` in `cloud-admin-verify.mjs` (profile UI page `/account/profile` loaded cleanly in browser E2E).
- **Full 65-suite `test:all-security:local`**: Passed 65/65 prior to the final `keys.ts`/`jwt.ts`/`userinfo.ts`/`introspect.ts` edits; **NOT RE-RUN** after those edits (targeted `test:unit`, `test:pqc-e2e`, and `redis-namespace-isolation.test.ts` passed after).

---

## 13. Rollback & Cleanup

- **Redeploy Dev Stack:** `cd backend && SAM_CLI_TELEMETRY=0 sam deploy --config-file samconfig.dev.toml --template-file template.yaml --no-confirm-changeset --parameter-overrides ...`
- **Cleanup Dev Stack:** `aws cloudformation delete-stack --stack-name swyra-auth-v2-dev --profile aws --region ap-south-1`

---

## 14. P0–P4 Reliability & Performance Qualification Addendum (2026-12-09)

### P0: GitHub CI Run `48255629307` Root Cause & Fix
- **Root Cause:** Unanchored `logs` / `logs/` patterns in `.gitignore`, `backend/.gitignore`, and `frontend/.gitignore` caused `backend/src/modules/admin/logs/{audit-events,logs,logs-pipeline,logs-service,logs-types}.ts` and `frontend/src/features/admin/logs/AdminLogs.tsx` to be untracked in git, breaking `tsc` and `vite build` on clean checkouts.
- **Fix:** Anchored all three ignore rules to `/logs/`.
- **CI & Manifest Registration:** Registered `test:redis-namespace-isolation` (`tests/security/redis-namespace-isolation.test.ts`) in `backend/package.json`, `backend/scripts/run-all-security.ts`, `.github/workflows/ci.yml`, and `docs/security/security-suite-manifest.json` (`total_blocking_suites: 26`).
- **Verification:** `cd backend && npm run security:docs-check && npm run test:all-security:local` → **PASS (66 / 66 suites, 0 failed)**.

### P1: Lambda Throttling Root Cause & Bounded Concurrency
- **Root Cause:** `aws lambda get-account-settings --profile aws --region ap-south-1` confirmed `ConcurrentExecutions: 10` (`UnreservedConcurrentExecutions: 10`). CloudWatch `Throttles` recorded `10 + 10 + 10 = 30` at `13:09–13:11 IST` during the 20-concurrent cold-start burst.
- **Corrective Measure:** Bounded concurrency to `<= 8` in `aws-auth-benchmark.mjs` → **0 throttles** across all tiers.

### P2 & P3: Real Authentication Benchmarks (`256 MB` vs `512 MB` vs `1024 MB`)
Measured on `swyra-auth-v2-dev` (`concurrency <= 8`, `429` rate-limited requests excluded from latency stats; `512 MB` left active):

| Metric | 256 MB | 512 MB (Selected) | 1024 MB |
|---|---|---|---|
| **Bounded Cold (n=8) Errors** | 0 | 0 | 1 |
| **Cold `Init Duration` p50 / p95** | 700.97 / 752.99 ms | 676.63 / 750.00 ms | — |
| **`GET /api/auth/get-session` p50** | 240.67 ms (n=4) | 96.62 ms (n=4) | Rate-limited (`429`) |
| **`GET /api/auth/oauth2/userinfo` (`ML-DSA-44`) p50** | 693.92 ms (n=3) | 380.89 ms (n=4) | Rate-limited (`429`) |
| **`POST /api/auth/oauth2/introspect` (`ML-DSA-44`) p50** | 302.37 ms (n=3) | 161.47 ms (n=4) | Rate-limited (`429`) |
| **Warm Lambda `Duration` p95** | 170.83 ms | 73.45 ms | — |
| **Peak Memory Used** | 182 MB | 189 MB | — |

### P4: Cloud Qualification Gaps
- **Profile Route (`PUT /api/identity/profile` 404):** The registered route in `backend/src/modules/identity/routes.ts` is `GET`/`PATCH /api/identity/me` (requires active `X-Identity-Context`; `/account/profile` verified in Playwright browser E2E).
- **Verified Registration (`IDENTITY_REGISTRATION_MODE=verified`):** Remains `disabled` in cloud dev (no live mail provider provisioned).
- **ML-KEM Transport:** Remains **NOT VERIFIED** on default API Gateway HTTP API v2 ingress.

---

## 15. Final Rate-Limit-Aware Qualification & P4 Closure (2026-12-09)

### Paired Cold-Start & Memory Tier Comparison (`21` Independent Cold Starts + `530+` Warm Invocations per Tier)
Measured via `aws-full-qualification.mjs` with bounded concurrency (`7 + 7 + 7`, **0 Lambda concurrency throttles**, **0 HTTP 5xx errors**; `swyra-auth-v2-dev` left at **512 MB**):

| Metric | 256 MB | 512 MB (Selected) | 1024 MB |
|---|---|---|---|
| **Cold `Init Duration` p50 / p95 / p99 (n=21)** | 707.56 / 758.20 / 760.09 ms | 683.14 / 746.30 / 750.08 ms | 703.76 / 721.24 / 722.34 ms |
| **Cold Execution `Duration` p50 / p95 (n=21)** | 2,711.26 / 2,976.78 ms | 1,211.90 / 1,320.57 ms | 633.17 / 721.62 ms |
| **Combined Cold Compute (`Init + Exec`) p50 / p95 (n=21)** | 3,453.93 / 3,684.34 ms | 1,870.61 / 2,004.23 ms | 1,334.50 / 1,396.38 ms |
| **Warm Lambda `Duration` p50 / p95 / p99 (n=530–535)** | 2.79 / 123.96 / 365.59 ms | 2.58 / 44.62 / 152.06 ms | 2.67 / 20.31 / 65.37 ms |
| **Mean Billed Duration (n=551–556)** | 156.57 ms | 81.71 ms | 57.75 ms |
| **Peak Memory Used (Max)** | 194 MB | 194 MB | 213 MB |
| **`GET /.well-known/jwks.json` Client HTTPS p50 / p95 (n=200)** | 234.61 / 908.05 ms | 186.73 / 769.27 ms | 188.48 / 1,059.27 ms |
| **`POST /api/auth/oauth2/introspect` (`ML-DSA-44`) p50 (n=20–21)** | 237.28 ms | 139.32 ms | 182.41 ms |

- **Rate-Limit Accounting:** Application rate limiting (`HTTP 429`) triggered `295` / `310` / `302` times during high-frequency `/api/auth/get-session` and `/oauth2/userinfo` bursts (`max: 60/60s` on `userinfo`, `max: 100/60s` on `introspect`), confirming Better Auth rate limits remain active and unbypassed. `HTTP 429` responses were excluded from successful latency percentiles.
- **Estimated AWS Cost (`ap-south-1`, Estimates):** Using `$0.20/1M` Lambda requests + `$0.0000166667/GB-s` + `$1.00/1M` HTTP API v2 requests and measured mean billed durations:
  - **256 MB** (`156.57 ms`): `~$1.85 / 1M requests`
  - **512 MB** (`81.71 ms`): `~$1.88 / 1M requests` (**Recommended:** cuts combined cold compute p50 by **45.8%** and warm Lambda p95 by **64.0%** for ~\$0.03/1M more)
  - **1024 MB** (`57.75 ms`): `~$2.16 / 1M requests`

### P3 Profiling Finding: `ML-DSA-44` UserInfo Overhead
- `backend/src/modules/oauth/tokens/userinfo.ts` invokes `authProvider.handler(c.req.raw)` first; Better Auth's built-in JWKS verifier only handles `RS256` keys (`jwks` collection) and fails with `ERR_JWKS_NO_MATCHING_KEY` before `userinfo.ts` enters its `getIdpPublicKeyWithAlg(kid)` fallback. This explains the ~200–300 ms latency delta between `ML-DSA-44` UserInfo and `ML-DSA-44` Introspection.

### P4 Closure Summary
1. **`GET` & `PATCH /api/identity/me`:** Verified **PASS (`200`)** using `POST /api/identity/contexts` (`entryId` + `purpose: "owner_dashboard"`) and `X-Identity-Context`, plus cross-account rejection (`401`/`403`) when pairing User B's browser proof with User A's context handle.
2. **DB & Redis Isolation:** Verified `oauthservice-v2-dev` DB separation and `REDIS_KEY_PREFIX=swyra-v2-dev` isolation (`redis-namespace-isolation.test.ts` PASS).
3. **`OPEN_APP_MEMBERSHIP_BYPASS_ENABLED=false`:** Verified via `open-app-membership-bypass.test.ts` and `open-app-bypass-flows.test.ts` in the 66/66 security suite.
4. **Verified Registration (`IDENTITY_REGISTRATION_MODE=verified`):** Remains `disabled` in cloud dev; requires `IDENTITY_OTP_VERIFIER_KEY_REF`, `IDENTITY_LOOKUP_KEY_REF`, `IDENTITY_MAIL_PAYLOAD_KEY_REF`, `IDENTITY_MAIL_FROM`, and a non-`test_sink` `IDENTITY_MAIL_TRANSPORT` (`ses` | `approved_smtp` | `signed_webhook`).
5. **ML-KEM Transport:** Remains **NOT VERIFIED** (`TLSv1.3` `TLS_AES_128_GCM_SHA256` on default API Gateway ingress; `X25519MLKEM768` not negotiated).
6. **GitHub Remote CI:** **NOT VERIFIED** until changes are pushed and remote workflow completes.

---

## 16. `ML-DSA` UserInfo Optimization & Verified Baseline (2026-12-10)

- **Optimization (`backend/src/modules/oauth/tokens/userinfo.ts`):**
  - Inspected only the unverified protected header (`decodeProtectedHeader`) for verifier routing (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) to skip the guaranteed-to-fail Better Auth `RS256`-only JWKS lookup (`ERR_JWKS_NO_MATCHING_KEY`) while preserving rate limiting (`BoundedEmergencyLimiter` 60/60s per IP), `RS256`/opaque-token `authProvider.handler` routing, and all signature/issuer/audience/client-policy/revocation/eligibility/tenant-isolation/protected-profile checks.
  - Parallelized `oauth_token_families` and `resolveUserRoleForClient` lookups via `Promise.all`.
- **Deployed Lambda (`swyra-auth-v2-dev`, `512 MB`, `CodeSha256: whwcpC0nYBBeE8HZHCtl83ob1w8ukaxNUHdwZn35DoQ=`):**
  - `GET /api/auth/oauth2/userinfo` (`ML-DSA-44`, n=20, 0 errors): p50 **`74.44 ms`**, p95 **`160.52 ms`** (down from **`380.89 ms` p50 / `624.58 ms` p95** — **-80.5% p50, -74.3% p95**), matching `RS256` (`76.92 ms` p50).
  - `GET /api/identity/me` (n=50, 0 errors): p50 **`81.59 ms`**, p95 **`203.29 ms`**.
  - `GET /.well-known/jwks.json` (n=200, 0 errors): p50 **`59.44 ms`**, p95 **`93.61 ms`**.
  - Bounded Cold Compute (`Init + Exec`, n=21 on `/health`, 0 throttles): p50 **`1,155.58 ms`**, p95 **`1,321.48 ms`** (`Init` p50 `680.09 ms`, `Cold Exec` p50 `574.42 ms`).
  - Warm Lambda `Duration` (n=437): p50 **`8.85 ms`**, p95 **`87.42 ms`**, mean billed **`78.47 ms`**, peak memory p95 **`201 MB`**.
- **CI Fix:** Added missing `working-directory: backend` to `Run Redis Namespace Isolation Tests` in `.github/workflows/ci.yml` after `Frontend Lint & Build` passed on run `48410227010`.

---

## 17. Trusted-Device, WebAuthn Level 3 & Cloud Redeployment Qualification (2026-12-10)

- **Deployed Candidate Commit:** `212d93d` (remote CI run `48543491323` **PASS**)
- **Deployed Lambda:** `swyra-auth-v2-dev` (`512 MB`, `nodejs24.x`, `x86_64`, `ap-south-1`, `CodeSha256: vmaYEcrEc3bnvyjZ/4Al19t8ELE5HpPX0gxzFmcFofw=`, `LastModified: 2026-12-10T12:15:04.000+0000`, `WebAuthnRpId=localhost`, `WebAuthnAllowedOrigins=https://localhost:5175`).
- **Live AWS HTTPS Browser Qualification (`https://localhost:5175` -> `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`):**
  - Disallowed WebAuthn origin (`https://evil.example`): **PASS (`403`)**.
  - Chromium Virtual Authenticator Passkey enrollment (`https://localhost:5175/account`), wrong-password (`401`), unknown-device pre-issuance gate (`403 step_up_required`, zero session cookies), Passkey step-up (`200` with `rpId=localhost`), challenge replay (`409`), and device revocation (`200` + bound session purge): **PASS**.
  - Bounded Warm HTTPS Latency (`n=10`, 250ms spacing): `POST /api/auth/sign-in/email` (known-device) p50 **`635.0 ms`** / p95 **`669.5 ms`** (`err=0`); `GET /api/auth/get-session` p50 **`107.0 ms`** / p95 **`192.6 ms`** (`err=1`: `HTTP 429 too_many_requests`, `reqId=IK7owhfLBcwEJFQ=`, confirming Better Auth rate limiting during rapid burst); `GET /api/identity/devices` (n=15) p50 **`119.8 ms`** / p95 **`137.5 ms`**.
- **Details:** See [v2-device-security-qualification.md](v2-device-security-qualification.md) and [v2-verified-registration-qualification.md](v2-verified-registration-qualification.md).
- **Verified Registration (`IDENTITY_REGISTRATION_MODE=verified`):** Locally qualified (`69/69` security suites, native Nodemailer `approved_smtp` TLS + `signed_webhook` HMAC delivery + P2a/P2b browser E2E, `template.yaml` SAM-validated); live AWS enablement & real inbox OTP verification remain **BLOCKED** because `SMTP_HOST` and `SMTP_USER` are empty in `backend/.env` and an authorized test inbox has not yet been confirmed.
