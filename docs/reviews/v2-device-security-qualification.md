# SWYRA Auth V2 — Trusted-Device, WebAuthn, Compromised-Credential & Distributed Limiter Qualification

**Date:** 2026-12-10  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch:** `v2`  
**Verified Candidate Commit:** `212d93d` (`fix(v2): harden device trust levels, step-up binding, HIBP padding, and Redis CI teardown`)  
**Deployed AWS Dev Lambda:** `swyra-auth-v2-dev` (`ap-south-1`, `512 MB`, `nodejs24.x`, `x86_64`, `CodeSha256: vmaYEcrEc3bnvyjZ/4Al19t8ELE5HpPX0gxzFmcFofw=`, `LastModified: 2026-12-10T12:15:04.000+0000`)  
**Endpoint:** `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`  
**Dev Browser Topology:** `https://localhost:5175` (`WEBAUTHN_RP_ID=localhost`, `WEBAUTHN_ALLOWED_ORIGINS=https://localhost:5175`)

---

## 1. Security Invariants & File:Line Evidence

1. **P0 — Primary Authentication, Trust Levels & Pre-Issuance Fences (`backend/src/modules/authentication/credentials/sign-in.ts:168-241,314-337`, `backend/src/security/device/trusted-devices.ts:35-175`, `backend/src/modules/identity/devices/devices.ts:175-480`, `backend/src/modules/authentication/mfa/two-factor.ts:57-73`):**
   - **Observed vs. Trusted Device Separation:** Password-only sign-in records `recordObservedDevice` (`status: "observed"`, `trustLevel: "observed"`); cryptographic `status: "trusted"` (`trustLevel: "cryptographic" | "mfa_verified"`) is granted only after WebAuthn or TOTP step-up verification.
   - `evaluatePreIssuanceLoginRisk` runs **before** `authProvider.handler`, preventing session creation when `blockLogin` (`revoked_device`, `compromised_credential`, or `recentFailures >= 5` without an enrolled step-up factor) or `requireStepUp` (including `priorRevokedCount > 0`) triggers.
   - Invalid passwords return `401 INVALID_EMAIL_OR_PASSWORD` via `(await authProvider.$context).password.verify` / `executeDummyHash()` without revealing `step_up_required`, `reasons`, or enrolled methods.
   - `twoFactorEnabled` users without `blockLogin` delegate to Better Auth's pre-session `twoFactorRedirect: true` challenge; `handleVerifyTotp` rechecks eligibility, `compromisedCredential`, and `isAccountDeniedInLedger` before completing login.
   - `handleVerifyLoginStepUp` (`POST /api/identity/devices/step-up/verify`) enforces `signals.deviceKeyDigest === challenge.deviceKeyDigest` (rejecting missing cookies), binds WebAuthn assertions via `parentStepUpChallengeId` (`webauthn.ts`), rechecks eligibility, deletion ledger, `compromisedCredential`, `tokenVersion`, and `trusted_devices` revocation status, atomically consumes `device_step_up_challenges`, issues **one** legitimate session, rolls back and returns `500` if `session.updateOne` fails to bind security metadata, and rotates `swyra_device_id`.
   - **Device & Credential Revocation (`trusted-devices.ts`, `identity/routes.ts`):** `revokeTrustedDevice` revokes the trusted device and purges active sessions bound to its `deviceKeyDigest`; `POST /api/identity/devices/credentials/:credentialId/revoke` supports standalone WebAuthn credential revocation.

2. **P1/P4 — WebAuthn Level 3 Audit, Dev/Prod Separation & Library Evaluation (`backend/src/security/device/webauthn.ts:153-315`, `backend/src/config/schema.ts:37-215`, `backend/src/config/index.ts:112-145`, `backend/src/modules/identity/devices/devices.ts:77-112`):**
   - **Maintained Library Evaluation:** Neither `@better-auth/passkey` nor `@simplewebauthn/server` is installed in `backend/package.json`. Adopting `@simplewebauthn/server` or `@better-auth/passkey` remains a clean future option if attestation-statement verification (e.g., `packed`/`tpm`/`apple` root chains) or passkey plugin storage migration is required, whereas custom `node:crypto` FIDO2/WebAuthn verification (`EC2 P-256`, `OKP Ed25519`, `RSA RS256`) preserves the `5.1mb` Lambda bundle and zero-dependency surface while enforcing W3C WebAuthn Level 3 invariants: CBOR slice bounds, `clientData.type` separation, `crossOrigin === true` rejection, 32-byte single-use challenges with atomic `findOneAndUpdate` + `parentStepUpChallengeId` binding, `origin` & `rpIdHash` checks, `UP` (`0x01`) & `UV` (`0x04`), unique `credentialId`, `BS` without `BE` rejection, immutable `BE` verification (`isSyncedPasskey = backupEligible && backupState`), zero-counter compatibility, atomic conditional `signCount` advancement, recent-auth check (< 5 min on `owner.sessionId`), and deletion cleanup (`deletion-cleanup.ts:103-106`).
   - **Dev/Prod RP ID & Origin Separation:** `WEBAUTHN_RP_ID=localhost` and `WEBAUTHN_ALLOWED_ORIGINS=https://localhost:5175` are separated from `BETTER_AUTH_URL` (`https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`) when `DEPLOYMENT_ENVIRONMENT=development-cloud`. `envSchema` strictly rejects loopback `WEBAUTHN_RP_ID` / origins and wildcards (`*`) in production (`DEPLOYMENT_ENVIRONMENT=production`).

3. **P2/P3/P5/P6 — Browser E2E, HIBP Padding Fix, Distributed Limiter, Redis Teardown & Cloud `get-session` Investigation:**
   - `device-webauthn-browser-e2e.test.ts` drives real Chromium + CDP Virtual Authenticator locally (`PASS`), `test:browser-e2e` verifies Next.js + Express consumer flows (`5/5` phases `PASS`), and `cloud-qualify.mjs` drives real Chromium + CDP Virtual Authenticator through `https://localhost:5175` against live AWS `swyra-auth-v2-dev` (`PASS`).
   - `checkCompromisedPassword` (`compromised-password.ts`) handles HIBP `Add-Padding` `:0` suffix entries accurately (`Number(countStr)` instead of `|| 1`, returning `{ compromised: false, count: 0, screened: true }`), is wired into `/sign-up/email`, verified registration completion, `/reset-password`, and `/change-password`, and `handleCompromisedAccountLockdown` revokes `session`, `oauthRefreshToken`, `oauthAccessToken`, `identity_contexts`, and `browser_session_sets` alongside incrementing `tokenVersion`.
   - Distributed `rateLimiters.userInfo` verified across 2 independent `Redis` clients (`60/60s` -> `429` on #61, `p50=4.99 ms` / `p95=12.49 ms`, MongoDB fallback on Redis outage).
   - Fixed `ISOLATION-06` Docker `--rm` async removal race in `backend/tests/fixtures/real-redis-server.ts` (`docker rm -f` + bounded `docker ps` check); verified with 3 consecutive local runs (`6/6` each) and clean remote CI (`48543491323`).
   - **Cloud `1/10` `get-session` Investigation:** Reproduced on `swyra-auth-v2-dev` (`cloud-qualify.mjs`) as `HTTP 429` (`reqId=IK7owhfLBcwEJFQ=`, `{"error":"too_many_requests","message":"Too many requests. Please try again later."}`) triggered by Better Auth's application rate limiter during rapid 250ms-spaced bursts following 10 `sign-in/email` calls from the same IP/session (0 Lambda 5xx errors, 0 throttles).

---

## 2. Verification Matrix (Local, CI & Live AWS)

| Check | Command / Target | Result |
|---|---|---|
| Backend typecheck & builds | `cd backend && npm run typecheck && npm run build` | **PASS** (`dist/index.cjs` `5.1mb`) |
| Frontend typecheck, lint & UI build | `cd frontend && npx tsc -b && npm run lint && npm run build:ui` | **PASS** (`0` errors) |
| Docs & integration contract checks | `cd backend && npm run security:docs-check && npm run security:integration-check` | **PASS** (`0` errors, 27 blocking suites) |
| Unit suite | `cd backend && npm run test:unit` | **PASS** (`17 / 17` suites) |
| TOTP boundary fix (3 consecutive runs) | `cd backend && node --import tsx tests/security/p4-optional-user-totp.test.ts` (x3) | **PASS** (`3 / 3` runs, `2 / 2` tests each) |
| Device-security, prod config & Redis limiter | `cd backend && npm run test:device-security` | **PASS** (`10 / 10` tests; 5 real failed sign-ins, `legacy_unverified` classification, `compromised_credential` eligibility, outage policy, attestation `fmt`, DB unique index) |
| Verified registration & signed webhook | `cd backend && npm run test:verified-registration` | **PASS** (`signed_webhook` HMAC + retry, concurrent verify, fail-closed outage) |
| Redis container teardown isolation (x3) | `cd backend && npx tsx tests/security/redis-test-isolation.test.ts` | **PASS** (`3 / 3` consecutive runs, `6 / 6` tests each) |
| Playwright Virtual Authenticator E2E (local) | `cd backend && npm run test:device-browser-e2e` | **PASS** |
| Playwright Consumer Browser E2E (Next + Express) | `cd backend && npm run test:browser-e2e` | **PASS** (`5 / 5` phases) |
| Full blocking security harness (single batch) | `cd backend && npm run test:all-security:local` | **PASS** (`69 / 69` suites, `0` failed; includes `test:smtp-transport`, strict `fmt === "none"` attestation, step-up `UV`, and `ensureStrictUniqueIndex`) |
| Remote GitHub Actions CI (`212d93d`) | `CI Pipeline` run `48543491323` on `v2` | **PASS** (`Frontend Lint & Build` + `Backend Security Tests, E2E & Build` green, `0` failed) |
| Live AWS `swyra-auth-v2-dev` HTTPS Browser WebAuthn | `https://localhost:5175` -> `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com` | **PASS** (Disallowed origin `403`, Passkey enroll `201`, wrong-password `401`, `403 step_up_required` w/ 0 cookies, Passkey step-up `200` w/ `rpId=localhost`, replay `409`, device revoke `200` + session purge) |
| Live AWS 512 MB Bounded Benchmarks | `cloud-qualify.mjs` (`n=10`, 250ms spacing) | **PASS** (`sign-in/email` known-device p50 `635.0 ms` / p95 `669.5 ms`, `err=0`; `get-session` p50 `107.0 ms` / p95 `192.6 ms`, `err=1` (`HTTP 429` rate limit `reqId=IK7owhfLBcwEJFQ=`)) |
| Live SES/SMTP Mail & `ML-KEM` TLS | External mail / API Gateway TLS | **NOT VERIFIED** (separate subsequent phases) |
