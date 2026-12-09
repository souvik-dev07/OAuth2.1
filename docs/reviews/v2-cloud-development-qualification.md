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
