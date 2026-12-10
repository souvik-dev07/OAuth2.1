# SWYRA Auth V2 — Verified OTP Registration, Bootstrap & Recovery Qualification

**Date:** 2026-12-10  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch:** `v2`  
**Verified Baseline:** `212d93d` (plus P0–P9 hardening & qualification commits)  
**AWS Dev Stack:** `swyra-auth-v2-dev` (`ap-south-1`, `512 MB`, `nodejs24.x`)

---

## 1. P0 Device-Security Closures

1. **`auth_events` Timestamp & Account Correlation (`backend/src/security/device/trusted-devices.ts:61-70`, `backend/src/modules/authentication/credentials/sign-in.ts:196-205,375-385`):**
   - Fixed `evaluatePreIssuanceLoginRisk` to query `auth_events.timestamp` (with legacy `createdAt` fallback) and wired `userId` on `invalid_credentials` failure events when the account exists, correlating real failed-password attempts without exposing emails.
   - Verified in `v2-device-security.test.ts` through 5 real `POST /api/auth/sign-in/email` invalid-password requests followed by a 6th valid request returning `403 step_up_required` (`repeated_auth_failures`).
2. **Legacy Trusted-Device Classification (`backend/src/security/device/trusted-devices.ts:45-58,245-260`):**
   - Devices with `status: "trusted"` lacking `trustLevel: "cryptographic" | "mfa_verified"` are never promoted to `knownTrustedDevice` and are classified as `status: "observed"`, `trustLevel: "legacy_unverified"`.
3. **Compromise Eligibility & Outage Policy (`backend/src/security/policies/account-eligibility.ts:51-75`, `backend/src/modules/authentication/credentials/compromised-password.ts:1-60`):**
   - `checkAccountEligibility` rejects `compromisedCredential === true` with `reason: "compromised_credential"` across authorization, token issuance, refresh, UserInfo, and introspection.
   - `checkCompromisedPassword` distinguishes `screened_clean`, `compromised`, `unscreened_fail_open`, and `unscreened_fail_closed` (`PASSWORD_SCREENING_OUTAGE_POLICY=fail_closed` returns `503` on signup, registration completion, password reset, and password change).
4. **WebAuthn DB Uniqueness, Registration UV, Attestation & Fail-Closed Session Binding (`backend/src/infrastructure/database/indexes.ts`, `backend/src/security/device/webauthn.ts:195-205`, `backend/src/modules/identity/devices/devices.ts:159-166,435-465`):**
   - Added unique MongoDB indexes on `webauthn_credentials.credentialId` and `trusted_devices.{userId, deviceKeyDigest}`, enforced `requireUserVerification: true` on registration, validated attestation `fmt` (`none`, `packed`, `fido-u2f`, `android-key`, `tpm`, `apple`), and added a fail-closed `tokenVersion` bump if both `session.updateOne` and compensating `session.deleteOne` fail.

---

## 2. P1–P6 Verified Registration Architecture & Mail Transport

- **Registration Intents & OTP Security (`backend/src/modules/authentication/registration/registration.ts`, `registration-verify.ts`, `registration-crypto.ts`, `registration-budgets.ts`):**
  - 6-digit `crypto.randomInt` OTP stored only as keyed HMAC-SHA256 `otpVerifier` (`IDENTITY_OTP_VERIFIER_KEY_REF`), AES-256-GCM encrypted contact email and outbox payload (`IDENTITY_MAIL_PAYLOAD_KEY_REF`), HMAC-SHA256 lookup (`IDENTITY_LOOKUP_KEY_REF`), atomic single-use `findOneAndUpdate` consumption, resend invalidation, attempt limits, distributed budgets, and legacy `/api/auth/sign-up/email` + engine bypass closure (`403 ERR_VERIFIED_REGISTRATION_REQUIRED`).
- **Transactional Account Bootstrap (`backend/src/modules/authentication/registration/registration-complete.ts`, `registration-tx-engine.ts`):**
  - Atomically commits `user`, `account`, `identity_lookup`, `identity_profiles`, and consumes `registration_intents` inside MongoDB `withTransaction`. Newly verified users establish ordinary sessions and `"observed"` devices (never auto-promoted to `"trusted"`).
- **Mail Transport Qualification (`backend/src/infrastructure/mail/mail-service.ts:147-172`):**
  - Inspected `test_sink`, `ses`, `approved_smtp`, and `signed_webhook`. AWS `personal_dev` IAM credentials lack `ses:GetAccount` / `ses:GetSendQuota` permissions (`AccessDeniedException`). `signed_webhook` (`IDENTITY_MAIL_TRANSPORT=signed_webhook` with `IDENTITY_MAIL_PROVIDER_URL` + `IDENTITY_MAIL_WEBHOOK_KEY_REF`) is the simplest supported non-`test_sink` transport, verified locally with HMAC-SHA256 signature validation, `Idempotency-Key`, 5xx retry, and 4xx discard in `p2-verified-registration-qualification.test.ts`.
- **Frontend (`frontend/src/features/registration/CompleteRegistration.tsx`):**
  - Added explicit handling for `ERR_COMPROMISED_PASSWORD` and `ERR_PASSWORD_SCREENING_UNAVAILABLE`, and directed newly verified users to `/account` for optional Passkey/TOTP enrollment (`Set up passkey & open account`) or `/auth`.

---

## 3. Verification Matrix & Local Performance (`n=10`, Disposable MongoDB)

| Check | Command | Result |
|---|---|---|
| Backend typecheck & Lambda build | `cd backend && npm run typecheck && npm run build` | **PASS** (`dist/index.cjs` `5.1mb`) |
| Frontend typecheck, lint & UI build | `cd frontend && npx tsc -b && npm run lint && npm run build:ui` | **PASS** (`0` errors) |
| Docs & integration contract checks | `cd backend && npm run security:docs-check && npm run security:integration-check` | **PASS** (`0` errors, 28 blocking manifest suites) |
| Unit tests | `cd backend && npm run test:unit` | **PASS** (`17 / 17` suites) |
| Verified registration qualification | `cd backend && npm run test:verified-registration` | **PASS** (`signed_webhook` HMAC + retry, concurrent verify `200`/`409`, `503` outage, `0` auto-trusted devices) |
| Device security suite | `cd backend && npm run test:device-security` | **PASS** (`10 / 10` tests) |
| Full blocking security harness | `cd backend && npm run test:all-security:local` | **PASS** (`68 / 68` suites, `0` failed) |
| Browser E2E (P2a, P2b, WebAuthn, Consumers) | `p2a-registration-browser`, `p2b-complete-browser`, `test:device-browser-e2e`, `test:browser-e2e` | **PASS** (all suites green) |

**Local Execution Latency (`n=10`, deterministic `test_sink`):**
- `POST /api/identity/registration/start`: p50 **`63.0 ms`**, p95 **`634.9 ms`**
- `POST /api/identity/registration/verify`: p50 **`23.5 ms`**, p95 **`35.4 ms`**
- `POST /api/identity/registration/complete` (scrypt + tx + encryption + session): p50 **`422.4 ms`**, p95 **`732.6 ms`**

---

## 4. Remaining Cloud Blockers (`NOT VERIFIED`)

- **Live AWS `swyra-auth-v2-dev` Verified Registration & Real Inbox OTP Delivery:** **BLOCKED** pending explicit user approval for an external mail provider endpoint (`IDENTITY_MAIL_PROVIDER_URL` for `signed_webhook`, or approved SES/SMTP credentials) and an authorized test inbox, as `personal_dev` IAM lacks SES permissions and external mail/infrastructure provisioning requires explicit approval.
- **`ML-KEM` (`X25519MLKEM768`) TLS Transport:** Remains **NOT VERIFIED** (separate subsequent phase).
