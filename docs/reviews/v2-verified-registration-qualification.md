# SWYRA Auth V2 — Verified OTP Registration, Bootstrap & Recovery Qualification

**Date:** 2026-12-11  
**Repository:** `souvik-dev07/OAuth2.1`  
**Branch:** `v2`  
**Verified Baseline:** `16e0360` (plus P0–P8 Nodemailer SMTP integration & security closures)  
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
4. **WebAuthn DB Uniqueness, Step-Up UV, Attestation & Fail-Closed Session Binding (`backend/src/infrastructure/database/indexes.ts`, `backend/src/security/device/webauthn.ts:195-205`, `backend/src/modules/identity/devices/devices.ts:159-166,287-296,435-465`):**
   - Added `ensureStrictUniqueIndex` verifying unique MongoDB indexes on `webauthn_credentials.credentialId`, `trusted_devices.{userId, deviceKeyDigest}`, `totp_used_steps`, `deletion_ledger`, `registration_intents.intentId`, and `identity_lookup` (failing closed on missing/conflicting indexes).
   - Enforced `requireUserVerification: true` on both WebAuthn registration and step-up assertion, restricted attestation `fmt` strictly to `"none"` (the only supported self-attestation format), explicitly configured `PASSWORD_SCREENING_OUTAGE_POLICY` in `config/schema.ts`, and added a fail-closed `tokenVersion` bump if both `session.updateOne` and compensating `session.deleteOne` fail.

---

## 2. P1–P6 Verified Registration Architecture & Mail Transport

- **Registration Intents & OTP Security (`backend/src/modules/authentication/registration/registration.ts`, `registration-verify.ts`, `registration-crypto.ts`, `registration-budgets.ts`):**
  - 6-digit `crypto.randomInt` OTP stored only as keyed HMAC-SHA256 `otpVerifier` (`IDENTITY_OTP_VERIFIER_KEY_REF`), AES-256-GCM encrypted contact email and outbox payload (`IDENTITY_MAIL_PAYLOAD_KEY_REF`), HMAC-SHA256 lookup (`IDENTITY_LOOKUP_KEY_REF`), atomic single-use `findOneAndUpdate` consumption, resend invalidation, attempt limits, distributed budgets, and legacy `/api/auth/sign-up/email` + engine bypass closure (`403 ERR_VERIFIED_REGISTRATION_REQUIRED`).
- **Transactional Account Bootstrap (`backend/src/modules/authentication/registration/registration-complete.ts`, `registration-tx-engine.ts`):**
  - Atomically commits `user`, `account`, `identity_lookup`, `identity_profiles`, and consumes `registration_intents` inside MongoDB `withTransaction`. Newly verified users establish ordinary sessions and `"observed"` devices (never auto-promoted to `"trusted"`).
- **Mail Transport & Cloud Independent Async Architecture (`backend/src/infrastructure/mail/outbox-enqueue.ts`, `sqs-notifier.ts`, `smtp-transport.ts`, `mail-service.ts`, `entrypoints/mail-worker.ts`, `entrypoints/mail-lambda.ts`):**
  - Removed all SMTP and webhook execution from HTTP request paths (`registration.ts`, `auth.ts`, `email-change.ts`, `auth-verification-email.ts`) and isolated `nodemailer` out of the API bundle (`dist/index.cjs` **`5.1mb`**, `NODEMAILER_IN_API_BUNDLE: false`; `dist/mail-worker.cjs` **`2.5mb`**; `dist/mail-lambda/index.cjs` **`2.5mb`**).
  - Resolved Nodemailer `EDNS` 5s timeout in `smtp-transport.ts` via OS `dns.promises.lookup(..., { family: 4 })` + TLS `servername` SNI (`smtp.gmail.com:465` TLS + `AUTH` verified in **`1,340.6 ms`** after lookup) and enforced `requireTLS: true` on all non-`465` ports.
  - Added self hosted Docker Compose `mail-worker` profile (`docker-compose.yml`, `backend/Dockerfile` Node 24) and optional AWS SQS + DLQ + EventBridge `rate(1 minute)` reconciliation in `backend/template.yaml` (`EnableAsyncMailWorker`).
  - Verified locally in `p2-async-mail-architecture.test.ts` and `p2-smtp-transport-qualification.test.ts`: zero inline SMTP on HTTP `202`, concurrent workers (`w1`/`w2`) with zero duplicates, crashed worker lease recovery, SQS `batchItemFailures` on `451`, `20_000 ms` invocation budget, and zero AWS credentials required in self hosted mode.
- **Frontend (`frontend/src/features/registration/CompleteRegistration.tsx`):**
  - Added explicit handling for `ERR_COMPROMISED_PASSWORD` and `ERR_PASSWORD_SCREENING_UNAVAILABLE`, and directed newly verified users to `/account` for optional Passkey/TOTP enrollment (`Set up passkey & open account`) or `/auth`.

---

## 3. Verification Matrix & Local Performance (`n=10`, Disposable MongoDB)

| Check | Command | Result |
|---|---|---|
| Backend typecheck & bundles | `cd backend && npm run typecheck && npm run build && npm run build:mail-worker && npm run build:mail-lambda` | **PASS** (`dist/index.cjs` `5.1mb`, `mail-worker.cjs` `2.5mb`, `mail-lambda/index.cjs` `2.5mb`, `0` nodemailer in API bundle) |
| Frontend typecheck, lint & UI build | `cd frontend && npx tsc -b && npm run lint && npm run build:ui` | **PASS** (`0` errors) |
| Docs, integration & SAM checks | `cd backend && npm run security:docs-check && npm run security:integration-check && sam validate --lint` | **PASS** (`0` errors, 30 blocking manifest suites) |
| Unit tests | `cd backend && npm run test:unit` | **PASS** (`17 / 17` suites) |
| Async mail & Nodemailer SMTP suites | `cd backend && npm run test:async-mail && npm run test:smtp-transport` | **PASS** (`1/1` async mail + `2/2` TLS SMTP) |
| Verified registration qualification | `cd backend && npm run test:verified-registration` | **PASS** (`signed_webhook` HMAC + retry, concurrent verify `200`/`409`, `503` outage, `0` auto-trusted devices) |
| Device security suite | `cd backend && npm run test:device-security` | **PASS** (`10 / 10` tests) |
| Full blocking security harness | `cd backend && npm run test:all-security:local` | **PASS** (`70 / 70` suites, `0` failed) |
| Browser E2E (P2a, P2b, WebAuthn, Consumers) | `p2a-registration-browser`, `p2b-complete-browser`, `test:device-browser-e2e`, `test:browser-e2e` | **PASS** (all suites green) |

**Local Execution Latency (`n=10`, deterministic `test_sink`):**
- `POST /api/identity/registration/start`: p50 **`63.0 ms`**, p95 **`634.9 ms`**
- `POST /api/identity/registration/verify`: p50 **`23.5 ms`**, p95 **`35.4 ms`**
- `POST /api/identity/registration/complete` (scrypt + tx + encryption + session): p50 **`422.4 ms`**, p95 **`732.6 ms`**

---

## 4. Remaining Cloud Blockers (`NOT VERIFIED`)

- **Live AWS `swyra-auth-v2-dev` Verified Registration & Real Inbox OTP Delivery:** **BLOCKED** pending population of `IDENTITY_OTP_VERIFIER_KEY_REF`, `IDENTITY_LOOKUP_KEY_REF`, and `IDENTITY_MAIL_PAYLOAD_KEY_REF` in `backend/.env` and owner confirmation of an authorized test inbox for real receipt verification (`smtp.gmail.com:465` TLS + auth verified locally in `1,340.6 ms`).
- **`ML-KEM` (`X25519MLKEM768`) TLS Transport:** Remains **NOT VERIFIED** (separate subsequent phase).

---

## Final Asynchronous Mail Reliability Hardening (2026-12-11, post-`046af8c`)

- **Absolute Execution Deadlines & Shutdown:** `runMailOutboxPass` (`mail-service.ts`) now enforces `executionDeadlineMs` from iteration `0` (`maxDurationMs <= 0` processes `0` jobs), bounds MongoDB `maxTimeMS`, bounds `dns.promises.lookup` with a 60s IPv4 DNS cache and `PROVIDER_TIMEOUT_MS = 10_000` (`smtp-transport.ts`), releases claimed jobs back to `queued` on worker budget exhaustion, and wires `AbortController` + `stopTimeoutMs = 5000` into `workers/mail.ts` and `entrypoints/mail-worker.ts`. `mail-lambda.ts` forwards `executionDeadlineMs` to `processNextMailOutboxJob`.
- **Non-Blocking SQS & Safe Queue Limits:** `outbox-enqueue.ts` fires `notifyMailQueueIfConfigured` asynchronously (`void ...catch(() => false)`) so HTTP handlers incur **0 ms** SQS network wait while preserving durable `mail_outbox` reconciliation. `template.yaml` sets `MailQueue.VisibilityTimeout = 180` and `MailQueueTrigger.ScalingConfig.MaximumConcurrency = 2`.
- **Expiry-Aware Retries & Multi-Process Recovery:** `mail-service.ts` clamps retry backoffs strictly inside `Math.min(job.deadline, intent.otpExpiresAt)` (`remainingJobMs > 100`). `p2-async-mail-architecture.test.ts` verifies zero-budget `0`-job exit, non-blocking slow SQS (`<400 ms`), `3`-attempt dead-lettering, short-TTL expiry, `2` independent OS worker processes with zero duplicates, and expired-lease crash recovery.
- **Self-Hosted Gmail SMTP & API Benchmark (No AWS Credentials):** Configured `IDENTITY_OTP_VERIFIER_KEY_REF`, `IDENTITY_LOOKUP_KEY_REF`, and `IDENTITY_MAIL_PAYLOAD_KEY_REF` in `backend/.env` after verifying `0` existing lookup/outbox/intent/receipt records in dev MongoDB. Verified `NODE_ENV=production` `envSchema.safeParse` (`PASS`) and real `smtp.gmail.com:465` TLS delivery (`250 OK` + `providerMessageId`) to the owner's authorized `+swyra-qualify` Gmail inbox for registration OTP (`8,138.6 ms` cold DNS+SMTP), password reset (`5,328.6 ms`), and email change (`2,127.2 ms` warm). With SMTP unavailable (`192.0.2.1` blackhole), `/api/identity/registration/start` returned `HTTP 202` across `10` requests (`p50: 19.4 ms`, `p95: 43 ms`, `max: 43 ms`). Visual Gmail inbox UI inspection by the owner remains separate; live AWS stack deployment (`swyra-auth-v2-dev`) was not modified without approval.
- **Regression Suites:** `test:unit` (`17/17` PASS), `test:all-security:local` (`70/70` PASS), `security:docs-check` (`0` errors), `security:integration-check` (`0` violations), and `sam validate --lint` (`PASS`).
