# SWYRA Auth V2 — Trusted-Device, WebAuthn, Compromised-Credential & Distributed Limiter Qualification

**Date:** 2026-12-10  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch:** `v2`  
**Verified Base Commit:** `37db767a73f7c277dbd3fc5b13fffbcde698e108` (with local P0–P6 hardening & browser/cloud qualification below; ready for commit)  
**Deployed AWS Dev Lambda:** `swyra-auth-v2-dev` (`ap-south-1`, `512 MB`, `nodejs24.x`, `x86_64`, `CodeSha256: iaxhZ7tH5tGRvJY6/1o6KiLxxdiNcsl5e3rrvoOwryU=`, `LastModified: 2026-12-10T08:42:43.000+0000`)  
**Endpoint:** `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com`

---

## 1. Security Invariants & File:Line Evidence

1. **P0 — Primary Authentication & Pre-Issuance Fences (`backend/src/modules/authentication/credentials/sign-in.ts:168-241`, `backend/src/modules/identity/devices/devices.ts:195-408`, `backend/src/modules/authentication/mfa/two-factor.ts:57-73`):**
   - `evaluatePreIssuanceLoginRisk` runs **before** `authProvider.handler`, preventing session creation in MongoDB when `blockLogin` (`revoked_device` or `compromised_credential`) or non-TOTP `requireStepUp` triggers.
   - Invalid passwords return `401 INVALID_EMAIL_OR_PASSWORD` via `(await authProvider.$context).password.verify` / `executeDummyHash()` without revealing `step_up_required`, `reasons`, or enrolled methods.
   - `twoFactorEnabled` users without `blockLogin` delegate to Better Auth's pre-session `twoFactorRedirect: true` challenge; `handleVerifyTotp` (`two-factor.ts:57-73`) rechecks eligibility, `compromisedCredential`, and `isAccountDeniedInLedger` before completing login.
   - `handleVerifyLoginStepUp` (`POST /api/identity/devices/step-up/verify`) rechecks eligibility, deletion ledger, `compromisedCredential`, `tokenVersion` (`challenge.tokenVersion` vs `userDoc.tokenVersion`), and `trusted_devices` revocation status, atomically consumes `device_step_up_challenges` (`findOneAndUpdate`), issues **one** legitimate session, and rotates `swyra_device_id`.

2. **P1 — WebAuthn Level 3 Audit & Hardening (`backend/src/security/device/webauthn.ts:153-315`, `backend/src/modules/identity/devices/devices.ts:82-112`):**
   - `@better-auth/passkey` is not installed; retained hardened `node:crypto` FIDO2/WebAuthn verification (`EC2 P-256`, `OKP Ed25519`, `RSA RS256`).
   - Enforces CBOR slice bounds (`decodeCbor`), `clientData.type` separation (`webauthn.create` / `webauthn.get`), `crossOrigin === true` rejection, random 32-byte single-use challenges with atomic `findOneAndUpdate`, `origin` & `rpIdHash` checks, `UP` (`0x01`) and `UV` (`0x04`), unique `credentialId` check on registration, `BS` without `BE` rejection, immutable `BE` verification on assertion (`isSyncedPasskey = backupEligible && backupState`), zero-counter compatibility, atomic conditional `signCount` advancement, recent-auth check (< 5 min on bound `owner.sessionId`), and deletion cleanup (`backend/src/modules/identity/privacy/deletion-cleanup.ts:103-106`).

3. **P2/P5 — Frontend & Playwright Virtual Authenticator E2E (`frontend/lib/webauthn.ts`, `frontend/components/AccountTrustedDevicesPanel.tsx`, `frontend/src/features/accounts/AccountDashboard.tsx`, `frontend/src/features/authentication/SignIn.tsx`, `backend/tests/e2e/device-webauthn-browser-e2e.test.ts`):**
   - `test:device-browser-e2e` drives real Chromium + CDP Virtual Authenticator (`ctap2`, `internal`, `UV=true`): OAuth authorize -> sign-in -> Passkey enrollment (`navigator.credentials.create`) -> fresh context wrong-password (`401`, no step-up leak) -> valid password (`403 step_up_required`, 0 DB sessions) -> Passkey step-up (`navigator.credentials.get` -> `step-up/verify 200`, 1 DB session, OAuth `code`+`state` continuity) -> device revocation (`200`).
   - Registered in `backend/package.json` (`test:device-browser-e2e`, `test:device-security`), `.github/workflows/ci.yml`, `docs/security/security-suite-manifest.json` (`27` blocking suites), and `backend/scripts/run-all-security.ts`.

4. **P3 — Compromised Credential Screening (`backend/src/modules/authentication/credentials/compromised-password.ts`, `sign-up.ts:121-133`, `registration-complete.ts:176-179`, `oauth/routes.ts:114-147`, `auth.ts:75-78`):**
   - Wired into `/sign-up/email`, verified registration completion, `/reset-password`, and `/change-password`.
   - Verified with controlled HIBP range responses (`ENABLE_HIBP_IN_TEST=true`): 5-char prefix-only requests, compromised rejection (`400`), clean acceptance (`200`), 503/outage fail-open, zero external calls during ordinary `/sign-in/email`, lockdown (`compromisedCredential`, `tokenVersion++`, session + refresh-family revocation), and clearance on reset/change.

5. **P4 — Distributed UserInfo Rate Limiting (`backend/src/infrastructure/redis/redis.ts:18-65`, `backend/src/modules/oauth/tokens/userinfo.ts:50-84`):**
   - Verified `60/60s` aggregate enforcement across two independent `Redis` clients (`createRealRedisServer()`), `429` on request #61, Redis latency `p50=2.34 ms` / `p95=10.56 ms`, and bounded MongoDB fallback on Redis outage.

---

## 2. Verification Matrix (Local & Cloud)

| Check | Command / Target | Result |
|---|---|---|
| Backend typecheck & builds | `cd backend && npm run typecheck && npm run build && npm run build:node` | **PASS** (`dist/index.cjs` `5.1mb`) |
| Frontend typecheck, lint & UI build | `cd frontend && npx tsc -b && npm run lint && npm run build:ui` | **PASS** (`0` errors) |
| Docs & integration contract checks | `cd backend && npm run security:docs-check && npm run security:integration-check` | **PASS** (`0` errors, 27 blocking suites) |
| Unit suite | `cd backend && npm run test:unit` | **PASS** (`17 / 17` suites) |
| Device-security & Redis limiter suite | `cd backend && npm run test:device-security` | **PASS** (`7 / 7` tests) |
| Playwright Virtual Authenticator E2E | `cd backend && npm run test:device-browser-e2e` | **PASS** |
| Browser Playwright E2E (Next + Express) | `cd backend && npm run test:browser-e2e` | **PASS** (`5 / 5` phases) |
| PQC ML-DSA E2E & Redis namespace | `cd backend && npm run test:pqc-e2e && npm run test:redis-namespace-isolation` | **PASS** (`4 / 4` + namespace PASS) |
| Full blocking security harness | `cd backend && npm run test:all-security:local` | **PASS** (`66 / 67` in batch; `p4-optional-user-totp` re-run **PASS** `2 / 2`, 30s TOTP boundary tick) |
| AWS `swyra-auth-v2-dev` deploy & API WebAuthn/Step-Up | `https://2tkpsqol3i.execute-api.ap-south-1.amazonaws.com` | **PASS** (JWKS 4 keys, WebAuthn register `201`, `403 step_up_required`, `step-up/verify 200`, `/health` p50 `54.3–75.2 ms`, `/get-session` p50 `102.4 ms`, `/devices` p50 `119.8 ms`) |
| AWS Cloud Browser WebAuthn via `localhost` proxy | `cloud-qualify.mjs` against `swyra-auth-v2-dev` | **BLOCKED (Expected RP ID Origin Policy)** — `FrontendUrl` on dev stack is `https://2tkpsqol3i...`, so proxy-rewritten `Origin` yields `rpId=2tkpsqol3i...` which Chromium on `http://localhost` rejects (`test:device-browser-e2e` verifies real browser WebAuthn on `localhost`). |
| Remote GitHub CI, Live Mail Delivery, `ML-KEM` TLS | GitHub Actions / SES / API Gateway TLS | **NOT VERIFIED** (push pending user approval; mail & `ML-KEM` remain separate phases). |
