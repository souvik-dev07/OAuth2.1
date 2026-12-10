# SWYRA Auth V2 — Trusted-Device, WebAuthn, Compromised-Credential & Distributed Limiter Qualification

**Date:** 2026-12-10  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch:** `v2`  
**Verified Candidate Commit:** `a682b8d` (`fix(v2): stabilize TOTP boundary test and separate dev WebAuthn RP ID/origin config`)  
**Deployed AWS Dev Lambda:** `swyra-auth-v2-dev` (`ap-south-1`, `512 MB`, `nodejs24.x`, `x86_64`, `CodeSha256: npTH3KVJfoMlIwBsXlOX0m73c4sX0QXqgvvx+Nf7X9k=`, `LastModified: 2026-12-10T10:13:40.000+0000`)  
**Endpoint:** `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`  
**Dev Browser Topology:** `https://localhost:5175` (`WEBAUTHN_RP_ID=localhost`, `WEBAUTHN_ALLOWED_ORIGINS=https://localhost:5175`)

---

## 1. Security Invariants & File:Line Evidence

1. **P0 — Primary Authentication & Pre-Issuance Fences (`backend/src/modules/authentication/credentials/sign-in.ts:168-241`, `backend/src/modules/identity/devices/devices.ts:218-420`, `backend/src/modules/authentication/mfa/two-factor.ts:57-73`):**
   - `evaluatePreIssuanceLoginRisk` runs **before** `authProvider.handler`, preventing session creation in MongoDB when `blockLogin` (`revoked_device` or `compromised_credential`) or non-TOTP `requireStepUp` triggers.
   - Invalid passwords return `401 INVALID_EMAIL_OR_PASSWORD` via `(await authProvider.$context).password.verify` / `executeDummyHash()` without revealing `step_up_required`, `reasons`, or enrolled methods.
   - `twoFactorEnabled` users without `blockLogin` delegate to Better Auth's pre-session `twoFactorRedirect: true` challenge; `handleVerifyTotp` rechecks eligibility, `compromisedCredential`, and `isAccountDeniedInLedger` before completing login.
   - `handleVerifyLoginStepUp` (`POST /api/identity/devices/step-up/verify`) rechecks eligibility, deletion ledger, `compromisedCredential`, `tokenVersion`, and `trusted_devices` revocation status, atomically consumes `device_step_up_challenges`, issues **one** legitimate session, and rotates `swyra_device_id`.

2. **P1 — WebAuthn Level 3 Audit, Dev/Prod Separation & Library Evaluation (`backend/src/security/device/webauthn.ts:153-315`, `backend/src/config/schema.ts:37-215`, `backend/src/config/index.ts:112-145`, `backend/src/modules/identity/devices/devices.ts:77-112`):**
   - **Library Justification:** `@better-auth/passkey` is not installed in `backend/package.json`. Retaining custom `node:crypto` FIDO2/WebAuthn verification (`EC2 P-256`, `OKP Ed25519`, `RSA RS256`) avoids external dependency drift and Lambda bundle growth (`5.1mb`) while enforcing W3C WebAuthn Level 3 invariants: CBOR slice bounds, `clientData.type` separation, `crossOrigin === true` rejection, 32-byte single-use challenges with atomic `findOneAndUpdate`, `origin` & `rpIdHash` checks, `UP` (`0x01`) & `UV` (`0x04`), unique `credentialId`, `BS` without `BE` rejection, immutable `BE` verification (`isSyncedPasskey = backupEligible && backupState`), zero-counter compatibility, atomic conditional `signCount` advancement, recent-auth check (< 5 min on `owner.sessionId`), and deletion cleanup (`deletion-cleanup.ts:103-106`).
   - **Dev/Prod RP ID & Origin Separation:** `WEBAUTHN_RP_ID=localhost` and `WEBAUTHN_ALLOWED_ORIGINS=https://localhost:5175` are separated from `BETTER_AUTH_URL` (`https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`) when `DEPLOYMENT_ENVIRONMENT=development-cloud`. `envSchema` strictly rejects loopback `WEBAUTHN_RP_ID` / origins and wildcards (`*`) in production (`DEPLOYMENT_ENVIRONMENT=production`).

3. **P2/P3/P4 — Browser E2E, HIBP Screening & Distributed Limiter:**
   - `device-webauthn-browser-e2e.test.ts` drives real Chromium + CDP Virtual Authenticator locally (`PASS`), and `cloud-qualify.mjs` drives real Chromium + CDP Virtual Authenticator through `https://localhost:5175` against live AWS `swyra-auth-v2-dev` (`PASS`).
   - `checkCompromisedPassword` wired into `/sign-up/email`, verified registration completion, `/reset-password`, and `/change-password` (`v2-device-security.test.ts` verifies 5-char prefix-only calls, `400 compromised_password`, `503` fail-open, zero HIBP calls on ordinary login, lockdown, and clearance).
   - Distributed `rateLimiters.userInfo` verified across 2 independent `Redis` clients (`60/60s` -> `429` on #61, `p50=4.99 ms` / `p95=12.49 ms`, MongoDB fallback on Redis outage).

---

## 2. Verification Matrix (Local, CI & Live AWS)

| Check | Command / Target | Result |
|---|---|---|
| Backend typecheck & builds | `cd backend && npm run typecheck && npm run build` | **PASS** (`dist/index.cjs` `5.1mb`) |
| Frontend typecheck, lint & UI build | `cd frontend && npx tsc -b && npm run lint && npm run build:ui` | **PASS** (`0` errors) |
| Docs & integration contract checks | `cd backend && npm run security:docs-check && npm run security:integration-check` | **PASS** (`0` errors, 27 blocking suites) |
| Unit suite | `cd backend && npm run test:unit` | **PASS** (`17 / 17` suites) |
| TOTP boundary fix (3 consecutive runs) | `cd backend && node --import tsx tests/security/p4-optional-user-totp.test.ts` (x3) | **PASS** (`3 / 3` runs, `2 / 2` tests each) |
| Device-security, prod config & Redis limiter | `cd backend && npm run test:device-security` | **PASS** (`7 / 7` tests; `4.99 ms` p50 / `12.49 ms` p95) |
| Playwright Virtual Authenticator E2E (local) | `cd backend && npm run test:device-browser-e2e` | **PASS** |
| Full blocking security harness (single batch) | `cd backend && npm run test:all-security:local` | **PASS** (`67 / 67` suites, `0` failed) |
| Remote GitHub Actions CI (`a682b8d`) | `CI Pipeline` run `4852264...` on `v2` | **66 / 67 PASS** (`p4-optional-user-totp` & `v2-device-security` PASS; 1 pre-existing Docker `rm` teardown race in `redis-test-isolation.test.ts` `ISOLATION-06`) |
| Live AWS `swyra-auth-v2-dev` HTTPS Browser WebAuthn | `https://localhost:5175` -> `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com` | **PASS** (Disallowed origin `403`, Passkey enroll `201`, wrong-password `401`, `403 step_up_required` w/ 0 cookies, Passkey step-up `200` w/ `rpId=localhost`, replay `409`, device revoke `200`) |
| Live AWS 512 MB Bounded Benchmarks | `cloud-qualify.mjs` (`n=10`, 250ms spacing) | **PASS** (`sign-in/email` known-device p50 `676.1 ms` / p95 `980.3 ms`, `err=0`; `get-session` p50 `102.1 ms` / p95 `364.6 ms`, `err=1`) |
| Live SES/SMTP Mail & `ML-KEM` TLS | External mail / API Gateway TLS | **NOT VERIFIED** (separate subsequent phases) |
