# SWYRA Auth V2 Architecture Refactor Report

**Date:** 2026-12-08  
**Branch:** `v2`  
**Baseline Commit:** `94191e83056f4a544227c43ae4241fc174cb1dae` (with untracked `backend/UPDATE.md` preserved)

---

## 1. Baseline and Candidate References

- **Baseline commit:** `94191e83056f4a544227c43ae4241fc174cb1dae`
- **Working tree:** Uncommitted refactor across `backend/`, `frontend/`, and `docs/` (`backend/UPDATE.md` preserved untouched).

## 2. Original and Final Repository Trees

### Backend (`backend/src/`)

- **Before:** Flat `routes/`, `utils/`, `identity/`, `db/`, `cache/`, `middleware/`, `config/`, `workers/`, and root-level entrypoints (`lambda.ts`, `node-server.ts`, `dev.ts`, `vercel.ts`).
- **After:** Feature-based modular monolith:
  - `entrypoints/` (`lambda.ts`, `node-server.ts`, `dev.ts`, `vercel.ts`)
  - `config/` (`env.ts`, `index.ts`, `schema.ts`)
  - `modules/oauth/` (`routes.ts`, `authorization/`, `tokens/`, `clients/`, `consent/`, `discovery/`)
  - `modules/authentication/` (`credentials/`, `registration/`, `mfa/`, `recovery/`)
  - `modules/identity/` (`routes.ts`, `accounts/`, `sessions/`, `contexts/`, `profile/`, `privacy/`, `invitations/`)
  - `modules/admin/` (`routes.ts`, `clients/`, `users/`, `access/`, `logs/`, `stats/`)
  - `security/` (`device/`, `abuse/`, `validation/`, `policies/`)
  - `infrastructure/` (`database/`, `redis/`, `better-auth/`, `mail/`)
  - `middleware/`, `cache/`, `workers/`

### Frontend (`frontend/`)

- **Before:** Flat `pages/` and `pages/admin/`.
- **After:** Feature-based organization under `frontend/src/features/`:
  - `src/features/authentication/`
  - `src/features/registration/`
  - `src/features/accounts/`
  - `src/features/privacy/`
  - `src/features/admin/` (`dashboard/`, `clients/`, `security/`, `logs/`)
  - `src/features/NotFound.tsx`
  - Frozen `lib/`, `components/`, and `hooks/` preserved per `frontend/AGENTS.md`.

## 3. Complete Old-to-New File Relocation Map

### Backend

- `src/lambda.ts` -> `src/entrypoints/lambda.ts`
- `src/node-server.ts` -> `src/entrypoints/node-server.ts`
- `src/dev.ts` -> `src/entrypoints/dev.ts`
- `src/vercel.ts` -> `src/entrypoints/vercel.ts`
- `src/db/mongo.ts` -> `src/infrastructure/database/mongo.ts`
- `src/db/state.ts` -> `src/infrastructure/database/state.ts`
- `src/db/indexes.ts` -> `src/infrastructure/database/indexes.ts`
- `src/cache/redis.ts` -> `src/infrastructure/redis/redis.ts`
- `src/routes/auth.ts` -> `src/modules/oauth/routes.ts`
- `src/routes/auth-authorize.ts` -> `src/modules/oauth/authorization/authorize.ts`
- `src/routes/auth-interceptors.ts` -> `src/modules/oauth/authorization/interceptors.ts`
- `src/db/oauth-transactions.ts` -> `src/modules/oauth/authorization/oauth-transactions.ts`
- `src/routes/auth-token*.ts`, `auth-introspect.ts`, `auth-revoke.ts`, `auth-userinfo.ts`, `db/token-families.ts` -> `src/modules/oauth/tokens/`
- `src/routes/auth-client-context.ts`, `auth-client-fence.ts` -> `src/modules/oauth/clients/`
- `src/routes/auth-consent.ts` -> `src/modules/oauth/consent/consent.ts`
- `src/routes/auth-jwks.ts`, `auth-jwt.ts`, `auth-keys.ts` -> `src/modules/oauth/discovery/`
- `src/routes/auth-credentials.ts`, `auth-initiate.ts`, `auth-sign-in.ts`, `auth-sign-up.ts`, `auth-rate-limit.ts`, `app-admin-auth.ts` -> `src/modules/authentication/credentials/`
- `src/routes/identity-registration*.ts`, `src/identity/registration-*.ts`, `engine-transaction.ts`, `username-bloom-filter.ts` -> `src/modules/authentication/registration/`
- `src/routes/auth-two-factor*.ts`, `identity-totp.ts`, `src/identity/totp-replay-guard.ts` -> `src/modules/authentication/mfa/`
- `src/routes/identity-recovery.ts`, `identity-email-change.ts` -> `src/modules/authentication/recovery/`
- `src/routes/identity.ts` -> `src/modules/identity/routes.ts`
- `src/routes/identity-accounts.ts`, `src/identity/account-key-provider.ts`, `aws-kms-account-key-provider.ts`, `p6a-sandbox-*.ts` -> `src/modules/identity/accounts/`
- `src/identity/browser-session-registry.ts`, `oauth-selection.ts`, `selected-engine-session.ts`, `session-adapter.ts`, `session-issuance-fence.ts` -> `src/modules/identity/sessions/`
- `src/routes/identity-contexts.ts`, `src/identity/owner-contexts.ts` -> `src/modules/identity/contexts/`
- `src/routes/identity-owner-portal.ts`, `src/identity/protected-envelope.ts`, `protected-profile-store.ts` -> `src/modules/identity/profile/`
- `src/routes/identity-deletion.ts`, `identity-export.ts`, `src/identity/deletion*.ts`, `export-jobs.ts`, `owner-export.ts`, `claim-policy.ts` -> `src/modules/identity/privacy/`
- `src/routes/identity-invitations.ts`, `src/identity/app-invitations.ts` -> `src/modules/identity/invitations/`
- `src/identity/mail-service.ts`, `mail-webhooks.ts` -> `src/infrastructure/mail/`
- `src/identity/device-risk.ts` -> `src/security/device/device-risk.ts`
- `src/identity/client-policy*.ts` -> `src/security/policies/`
- `src/routes/admin*.ts`, `src/utils/admin-*.ts`, `src/db/audit-events.ts` -> `src/modules/admin/` (`clients/`, `users/`, `access/`, `logs/`, `stats/`)
- `src/utils/auth*.ts` -> `src/infrastructure/better-auth/`
- `src/utils/client-*.ts`, `pkce.ts`, `network-security.ts`, `security.ts` -> `src/security/validation/`
- `src/utils/app-access.ts`, `account-eligibility.ts` -> `src/security/policies/`
- `src/db/rate-limits.ts` -> `src/security/abuse/rate-limits.ts`

### Frontend

- `frontend/pages/*` -> `frontend/src/features/{authentication,registration,accounts,privacy,NotFound.tsx}`
- `frontend/pages/admin/*` -> `frontend/src/features/admin/{AdminLayout,AdminLogin,AdminTwoFactor,dashboard/,clients/,security/,logs/}`

## 4. Architectural Decisions and Deviations

- **Preserved `frontend/lib/`, `frontend/components/`, `frontend/hooks/`** at `frontend/` root per `frontend/AGENTS.md` frozen contract (`@/` alias).
- **Zero behavioral changes:** All route paths, middleware ordering in `backend/src/app.ts`, schemas, and API contracts remain identical.

## 5. Oversized File Audit (>300 lines)

6 pre-existing backend files exceed 300 lines (unchanged in this structural refactor):
1. `428` lines: `src/modules/identity/profile/owner-portal.ts`
2. `381` lines: `src/modules/oauth/tokens/token-refresh.ts`
3. `359` lines: `src/modules/oauth/tokens/userinfo.ts`
4. `351` lines: `src/modules/authentication/mfa/totp.ts`
5. `332` lines: `src/modules/oauth/tokens/token-code.ts`
6. `320` lines: `src/modules/authentication/registration/registration-complete.ts`

## 6. Import and Circular Dependency Audit

- **Baseline cycles (3):** `admin-sync.ts <-> admin-heal.ts`, `origin-state.ts <-> origin-invalidation-db.ts`, `redis.ts <-> redis-origin.ts`.
- **New cycles introduced:** 0.

## 7. Route and Middleware Parity Evidence

All middleware (`dynamicCors`, `bodyLimit`, `csrfProtection`, `authRateLimit`, `requireAdmin`) and route mounts (`/health`, `/ready`, `/`, `/api/auth/app-admin`, `/api/identity`, `/api/admin`, `/api/auth`, `/.well-known`) in `backend/src/app.ts` are preserved identically.

## 8. Build Results

- `backend`: `npm run typecheck` PASS, `npm run build` (Lambda `dist/index.cjs` 5.0mb) PASS, `npm run build:node` (`dist/index.cjs` 5.1mb) PASS, `npm run build:vercel` (`dist/index.cjs` 5.0mb) PASS.
- `frontend`: `npx tsc -b` PASS, `npm run lint` PASS, `npm run build:ui` PASS (`dist/assets/index-*.js` 414.47 kB / 133.44 kB gz, `index-*.css` 106.56 kB / 18.01 kB gz).

## 9. Exact Test Commands and Counts

- `cd backend && npm run test:unit`: **16/16 suites PASSED** (all unit tests including `test:client-policy-classification` and `test:cleanliness`).
- `cd backend && npm run test:all-security:local`: **63/64 suites PASSED** on full run; `tests/security/dashboard-stats-accuracy.test.ts` initially failed due to a stale string path (`frontend/pages/admin/AdminDashboard.tsx`), was updated, and **PASSED (9/9)** on re-run (`npm run test:dashboard-stats`).
- `cd backend && npm run security:docs-check`: **PASS (0 errors)**.
- `cd backend && npm run security:integration-check`: **PASS (0 violations)**.
- `cd backend && npm run perf:measure`: **PRE-EXISTING FAILURE** at `[3/4] Benchmarking Token Verification` (`POST /api/admin/clients` returned `403`, `ERR_INVALID_URL` on baseline and candidate).
- **NOT VERIFIED:** `test:browser-e2e`, `test:local-consumer-e2e`, `test:network-consumer-e2e`, `test:process-restart`, `test:cross-process-refresh`, SAM/Docker production deploy.

## 10. Performance Comparison

- **Frontend bundle size:** Identical (`414.47 kB` main JS, `133.45 kB -> 133.44 kB` gzip).
- **Backend Lambda bundle size:** Identical (`5.0mb`).
- **Warm/cold-start p95:** `perf:measure` failed at step 3/4 on both baseline and candidate (pre-existing admin MFA 403).

## 11. Security Regression Results

All 64 local security suites pass (63/64 in `test:all-security:local` + 1/1 `test:dashboard-stats` after fixing the stale `AdminDashboard.tsx` path).

## 12. Remaining Blockers and Limitations

- `scripts/measure-performance-baseline.ts` requires update for admin MFA (pre-existing).
- E2E browser/consumer/cross-process suites were not executed in this session (marked `NOT VERIFIED`).
