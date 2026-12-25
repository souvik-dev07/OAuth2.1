# P12 · SWYRA Auth V2 Configuration, Authentication Workflow & DX Qualification

- **Repository:** `souvik-dev07/OAuth2.1`
- **Branch:** `v2`
- **Reviewed Baseline:** `91ed047`
- **Date:** 2026-12-25
- **Recommendation:** **CONDITIONAL GO** (local P12 changes verified; live MongoDB/Redis/OpenBao, Playwright browser E2E, and remote CI remain pending outside this sandbox)

---

## 1. Summary of Changes & Preserved Baseline

Existing uncommitted fixes from the active working tree were preserved intact:
- `backend/src/infrastructure/better-auth/auth.ts`: Google OAuth account creation in `IDENTITY_REGISTRATION_MODE=verified` allowed only when `config.google.enabled`, `config.auth.publicSignupEnabled`, callback route is `/callback/:id` with `id=google`, and Google asserted `user.emailVerified === true`.
- `frontend/components/ui/input-otp.tsx` and 6 OTP/TOTP screens: shadcn `InputOTP` integration.
- `frontend/src/features/authentication/SignIn.tsx`: verified registration email-only Sign up tab, `registrationConfigLoaded` guard (prevents flash of legacy Name/Password fields), and `callbackURL` forwarding.
- `frontend/src/features/registration/VerifyEmail.tsx`: displays pending email from navigation state, `autoFocus` on OTP input, clears stale `statusError` on successful status load, `formatWait()` for `429` retry windows, duplicate-submit guard, and forwards `callbackURL`.
- `frontend/src/features/registration/CompleteRegistration.tsx`: validates `callbackURL` via `safeCallbackURL` (blocking `/admin` and `/api/admin`) and redirects automatically back to the consumer app when a session is established.
- `start-all.sh`: starts `MAIL:WORK` (`npm run dev:mail-worker`) so queued OTP and reset emails dispatch locally.

New P12 deliverables added in this pass:
1. **Unified `.env.example` templates** — root [`.env.example`](../../.env.example) and [`backend/.env.example`](../../backend/.env.example) aligned to the authoritative Zod schema ([`backend/src/config/schema.ts`](../../backend/src/config/schema.ts)) and same-origin dev issuer (`http://localhost:5174`).
2. **Safe local onboarding CLIs:**
   - `npm run setup:local` ([`backend/scripts/setup-local.ts`](../../backend/scripts/setup-local.ts)): idempotent dev `.env` generator using `crypto.randomBytes(32).toString('base64url')`, never overwrites existing keys, never prints secrets, supports `--dry-run`.
   - `npm run doctor` ([`backend/scripts/doctor.ts`](../../backend/scripts/doctor.ts)): secret-redacting validator for `envSchema`, issuer/frontend alignment, mail transport completeness, `ACCOUNT_KEY_PROVIDER` state, and optional OpenBao `/v1/sys/health` probe.
3. **Account key provider diagnostics** ([`key-provider-factory.ts`](../../backend/src/modules/identity/accounts/key-provider-factory.ts), [`openbao-account-key-provider.ts`](../../backend/src/modules/identity/accounts/openbao-account-key-provider.ts)):
   - Added `diagnoseAccountKeyProvider()` distinguishing `disabled`, `incomplete`, `active`, and `disallowed_in_production`.
   - `resolveAccountKeyProviderKind()` now fails closed on half-configured OpenBao (`OPENBAO_ADDR` without `OPENBAO_TOKEN` or vice versa) instead of silently resolving to `disabled`.
   - `OpenBaoAccountKeyProvider.request()` distinguishes `sealed` (HTTP `503` with `sealed` error text), `unauthorized` (HTTP `401`/`403`), and `unreachable` (network/timeout) without leaking tokens.
4. **Registration config failure handling** ([`SignIn.tsx`](../../frontend/src/features/authentication/SignIn.tsx)):
   - Tracks `registrationConfigError` so a temporary `/api/identity/registration/config` failure shows a retryable unavailability alert instead of silently falling back to legacy password signup.
5. **P12 unit regression test** ([`p12-config-and-key-provider.test.ts`](../../backend/tests/unit/p12-config-and-key-provider.test.ts)), registered as `npm --prefix backend run test:p12-config`.

---

## 2. Root Cause: Consumer OAuth `503 provider_outage`

- **Symptom:** `Auth Error: Token exchange failed (503): {"error":"provider_outage","error_description":"Protected profile record exists but account key provider is disabled or unavailable"}`.
- **Root cause:** `ACCOUNT_KEY_PROVIDER` defaulted to `auto`. With `OPENBAO_ADDR` and `OPENBAO_TOKEN` unset in `backend/.env`, `resolveAccountKeyProviderKind()` returned `disabled`. The user's MongoDB document in `identity_profiles` already contained encrypted `nameEnvelope` and `emailEnvelope` fields, so `assertNoProtectedProfileWithoutProvider()` ([`protected-profile-store.ts`](../../backend/src/modules/identity/profile/protected-profile-store.ts#L219-L229)) intentionally failed closed.
- **Resolution (no security downgrade):**
  - `protected-profile-store.ts` continues to fail closed without generating replacement keys or falling back to plaintext.
  - `npm run doctor` surfaces `[WARN] account_key_provider: resolves to disabled (OPENBAO_ADDR/OPENBAO_TOKEN unset)` up front.
  - Local dev without OpenBao must sign in with a fresh account (or remove stale test `identity_profiles` records). Persistent OpenBao deployments must configure `ACCOUNT_KEY_PROVIDER=openbao`, `OPENBAO_ADDR`, and `OPENBAO_TOKEN`.

---

## 3. Verification Matrix

| Check | Status | Notes |
|---|---|---|
| `npm --prefix backend run test:p12-config` | **PASS** | Diagnostics, `sealed`/`unauthorized`/`unreachable`, `envSchema` negative tests, `.env.example` key alignment |
| `npm --prefix backend run typecheck` | **PASS** | `tsc --project tsconfig.json --noEmit` exited 0 |
| `npm --prefix backend run setup:local -- --dry-run` | **PASS** | Preserved 14 existing keys, no secrets printed |
| `npm --prefix backend run doctor -- --offline` | **PASS** | Validated schema, issuer, SMTP, flagged `account_key_provider=disabled` |
| `npm --prefix backend run security:self-check` | **PASS** | Production config contract & security utility assertions passed |
| `npm run security:integration-check` | **PASS** | 0 violations |
| `npm run security:docs-check` | **PASS** | 0 errors |
| `npm --prefix frontend run lint` | **PASS** | Clean |
| `npm --prefix frontend run build:ui` | **PASS** | `tsc -b && vite build` exited 0 (2.72s) |
| Live MongoDB Atlas / Redis / OpenBao probes | **NOT TESTED** | Blocked in offline sandbox (`ECONNREFUSED` / no OpenBao binary) |
| Live Next.js & Express Playwright E2E | **NOT TESTED** | Requires live MongoDB, Redis, OpenBao, and running services |
| Remote GitHub CI | **NOT TESTED** | Pending user approval to commit and push to `v2` |

---

## 4. Configuration Reference (Local Quick Start)

Only **6 variables** are required locally: `NODE_ENV`, `PORT`, `MONGO_URI`, `BETTER_AUTH_SECRET`, `BETTER_AUTH_URL` (`http://localhost:5174`), `FRONTEND_URL` (`http://localhost:5174`). All other groups in [`backend/.env.example`](../../backend/.env.example) are optional or production-only.

```bash
npm run setup:local -- --dry-run   # preview missing dev keys safely
npm run doctor -- --offline        # validate schema & redaction without network
npm run dev                        # starts backend, mail worker, auth UI & consumer apps
```

---

## 5. Remaining Limitations

- Live end-to-end tests against real MongoDB Atlas, Redis/Valkey, persistent OpenBao, and both consumer apps (Next.js `:3001`, React/Express `:5175`/`:4000`) were **not** executed in this offline sandbox and must be run before production promotion.
- Existing encrypted `identity_profiles` records require their original key material; `in_memory` cannot decrypt records from prior process lifetimes.
- Remote CI status on `v2` is not yet verified because no commit/push was performed automatically in this session (awaiting confirmation).
