# P12e · Latency Regression & Authentication Workflow Integrity Audit

- **Repository:** `souvik-dev07/OAuth2.1`
- **Branch:** `v2`
- **Reviewed Commit:** `6a1d28f`
- **Compared Commits:** `91ed047` → `b0421ef` → `f757b74` → `6a1d28f`
- **Date:** 2026-12-25
- **Scope:** Diagnosis, fix plan, and P0–P1 implementation verified locally.

---

## 8. Implemented Fixes & Verification

| Item | Files Changed | Verification |
|---|---|---|
| **P0 — Fix `test:dev-isolation`** | `backend/tests/unit/dev-isolation.test.ts:547-552` | `npm --prefix backend run test:dev-isolation` → **PASS** (no hardcoded secret in `.env.example`, production checks unchanged) |
| **P0 — Partial protected-profile classification** | `backend/src/modules/identity/profile/protected-profile-store.ts:36-62`, `backend/tests/unit/p12d-envelope-serialization.test.ts:115-128` | `npm --prefix backend run test:p12d-envelope` → **PASS** (missing `nameEnvelope` + valid `emailEnvelope`, and `keyRef` with null envelopes both strictly fail closed) |
| **P1 — Separate cold vs warm ping timing** | `backend/scripts/diagnose-protected-profiles.ts:43-66` | Reports `cold_connect`, `warm_ping_p50`, and `warm_ping_max` separately (includes `keyRef` query filter) |
| **P1 — Deduplicate `accounts/select` session resolution** | `backend/src/modules/identity/sessions/session-adapter.ts:108-145`, `backend/src/modules/identity/sessions/oauth-selection.ts:8,90-97,174-179` | Added `resolveVerifiedBrowserEntryForDispatch()` so `resolveSelectedSessionInternal` runs **once** per request while keeping all revocation, eligibility, private-app, and CAS fences |

### Remaining items (NOT TESTED in offline sandbox)
- Live MongoDB Atlas + Upstash cold-vs-warm p50/p95/p99 benchmark matrix (concurrency 1, 10, 25, 50)
- Live Better Auth MongoDB adapter integration test & Playwright consumer E2E
- Remote GitHub CI run after pushing to `v2`


---

## 1. Executive Summary & Exact Root Causes

| # | Defect | Exact Location | Status |
|---|---|---|---|
| **R1** | **CI failure (`test:dev-isolation`):** `INTERNAL_GATEWAY_SECRET value must be present` | `backend/tests/unit/dev-isolation.test.ts:548-550` vs `.env.example:65` | **Confirmed (regression in `b0421ef`)** |
| **R2** | **Duplicate session resolution in `POST /api/identity/accounts/select`:** `resolveVerifiedBrowserEntry` and `dispatchRequestWithBrowserEntry` both invoke `resolveSelectedSessionInternal` back-to-back in the same request | `backend/src/modules/identity/sessions/oauth-selection.ts:91,174` and `session-adapter.ts:109-144` | **Confirmed (pre-existing, amplified by remote DB latency)** |
| **R3** | **Partial protected profile misclassification:** early return `if (!doc || !doc.nameEnvelope || !doc.emailEnvelope) return null;` treats a profile with one real envelope and one missing/null field (or with `keyRef` set) as unencrypted legacy | `backend/src/modules/identity/profile/protected-profile-store.ts:39` | **Confirmed (pre-existing, exposed by `6a1d28f` review)** |
| **R4** | **Duplicate user lookup in `accounts/select`:** queries `user` by `{ id: verified.userId }` with fallback `{ username: verified.label }` even though `resolveSelectedSessionInternal` already loaded the user | `backend/src/modules/identity/sessions/oauth-selection.ts:124-125` | **Confirmed** |
| **R5** | **Previous `ping=3148ms` diagnostic included cold `client.connect()`:** SRV DNS + TLS handshake + auth were included inside `t0..pingMs` | `backend/scripts/diagnose-protected-profiles.ts:37-41` | **Confirmed (measurement defect)** |

---

## 2. Commit-by-Commit Regression Comparison

| Commit Range | Files Changed | Key Runtime/Config Impact |
|---|---|---|
| `91ed047..b0421ef` | 23 files (`+1235 / -257`) | Rewrote `.env.example` (cleared `INTERNAL_GATEWAY_SECRET=` → broke `test:dev-isolation:549`). Added `setup:local`, `doctor`, `input-otp`, Google `email_verified` gate, verified signup email-only tab, `VerifyEmail` email display + stale-error fix, `start-all.sh` mail worker. |
| `b0421ef..f757b74` | 21 files (`+897 / -44`) | Added `MongoAccountKeyProvider` (`builtin:v1:`), `oauthReturn.ts` (`sessionStorage` OAuth return URL), `prompt=select_account` default in 3 consumer login routes, `AccountProfile` 401/403-only session clear, `doctor` MongoDB probe, OTP email template. |
| `f757b74..6a1d28f` | 6 files (`+223 / -10`) | Stopped writing `null` to `nameEnvelope`/`emailEnvelope` in `registration-tx-engine.ts:216`; unwrapped up to 2 JSON layers in `protected-profile-store.ts:40-54`; hardened `openProtectedField` validation; added `diagnose-protected-profiles.ts`. |

**Key distinction:** Neither `b0421ef`, `f757b74`, nor `6a1d28f` added new database round trips to `authorize`, `accounts/select`, or `token`. Switching `ACCOUNT_KEY_PROVIDER=builtin` activated the **existing** protected-profile code path, and `f757b74` changed consumer login from `prompt=login` to `prompt=select_account`, activating the **existing** `accounts/select` path (which resolves the browser session twice).

---

## 3. Duplicate Operation Audit

### `POST /api/identity/accounts/select`
1. `oauth-selection.ts:91` → `resolveVerifiedBrowserEntry(...)` → `resolveSelectedSessionInternal(...)` (reads `browser_session_sets`, `user`, `session`, denylist).
2. `oauth-selection.ts:124-125` → re-reads `user` by `id` (fallback `username`).
3. `oauth-selection.ts:174` → `dispatchRequestWithBrowserEntry(...)` → calls `resolveSelectedSessionInternal(...)` **a second time** in the same request.

**Keep (security/concurrency fences):**
- `bindOAuthTransactionSelection` CAS revision check (`oauth-selection.ts:144-156`)
- `checkAccountEligibilityWithLedger` (`oauth-selection.ts:128-136`)
- `checkUserHasAppAccess` for private apps (`oauth-selection.ts:138-142`)

**Safe to eliminate:**
- Second call to `resolveSelectedSessionInternal` inside `dispatchRequestWithBrowserEntry` (reuse the resolved session token already obtained in the same request scope, without leaking it outside `session-adapter.ts`).
- Redundant `user` lookup at `oauth-selection.ts:124-125` by returning `tokenVersion` and eligibility fields directly from the initial internal resolution.

### Protected Profile Reads (`jwt.ts`, `userinfo.ts`, `token-refresh-helpers.ts`)
- `token-refresh-helpers.ts:100-103` already calls `assertNoProtectedProfileWithoutProvider` or `resolveAuthorizedProtectedUserInfoClaims` once, while `jwt.ts:63,181` also calls `resolveAuthorizedProtectedUserInfoClaims` during access-token and ID-token generation. Passing pre-resolved authorized claims into both builders removes duplicate `identity_profiles` + `account_keys` reads.

---

## 4. Protected Profile Integrity Analysis (`6a1d28f`)

At `backend/src/modules/identity/profile/protected-profile-store.ts:39`:
```ts
if (!doc || !doc.nameEnvelope || !doc.emailEnvelope) return null;
```
- **Bug:** If `doc.nameEnvelope` is `null`/missing and `doc.emailEnvelope` contains a real encrypted envelope (or `doc.keyRef` is set), line 39 returns `null` early instead of failing closed!
- **Required fix:**
  1. Parse both fields with `parseEnv()` first (unwrapping up to 2 JSON string layers).
  2. Return `null` **only** when `!doc`, OR when `nameEnvelope == null && emailEnvelope == null && !doc.keyRef`.
  3. If `doc.keyRef` is set OR either envelope is non-null, return `doc` so `openProtectedField()` validates both fields and strictly fails closed on any partial/corrupt record.
- **Note on real MongoDB adapter verification:** **NOT TESTED** in this offline sandbox (`ECONNREFUSED` to Atlas). Must be verified against a real MongoDB instance in the implementation phase.

---

## 5. CI Failure Investigation (GitHub Actions Run `51804662084`)

- **Failing assertion:** `backend/tests/unit/dev-isolation.test.ts:549`
  ```ts
  const match = content.match(/^INTERNAL_GATEWAY_SECRET=(.*)$/m);
  assert.ok(match && match[1], "INTERNAL_GATEWAY_SECRET value must be present");
  assert.ok(match[1].trim().length >= 32, "INTERNAL_GATEWAY_SECRET value must be at least 32 characters");
  ```
- **Cause:** Commit `b0421ef` replaced `.env.example` with a clean template containing `INTERNAL_GATEWAY_SECRET=` (empty value).
- **Recommended fix (no security weakening):**
  - Keep `.env.example` free of hardcoded secrets (safer practice).
  - Update `dev-isolation.test.ts:548-550` to assert that `INTERNAL_GATEWAY_SECRET=` is documented and accompanied by the `>=32` char / production requirement comment (production enforcement in `backend/src/config/schema.ts:135-141` remains completely unchanged).

---

## 6. Latency Profiling Status (Cold vs Warm)

| Metric | Status | Notes |
|---|---|---|
| Previous `diagnose:profiles` (`ping=3148ms`) | **Cold (unusable as warm RTT)** | Included `client.connect()` (SRV + TCP + TLS + auth) |
| Local `MongoAccountKeyProvider` unwrap (`p12c`) | **0.036 ms avg** (`n=200`) | Pure Node.js crypto + in-process mock collection |
| Observed live timings (`authorize` 12.2s, `accounts/select` 18.4s, `token` 12.4s) | **NOT REPRODUCED in sandbox** | Offline sandbox blocks Atlas & Upstash network access |
| Cold vs warm p50/p95/p99 across 4 configs | **NOT TESTED** | Requires live local/Atlas MongoDB & local/Upstash Redis |

---

## 7. Prioritized Fix Plan (Awaiting Approval)

1. **P0 — Fix CI (`dev-isolation.test.ts:548-550`):** Require documented `INTERNAL_GATEWAY_SECRET=` key without requiring a committed literal secret in `.env.example`.
2. **P0 — Close partial protected profile gap (`protected-profile-store.ts:39-55`):** Parse first, return `null` only when both envelopes are null/undefined **and** `keyRef` is absent; add unit tests for BSON `null`, missing fields, partial envelope + `keyRef`, serialized `"null"`, double-encoded JSON, and tampered ciphertext.
3. **P1 — Fix `diagnose-protected-profiles.ts` timing:** Separate `connectMs` from warm `pingMs` (run 5 warm pings after connecting and report p50/max).
4. **P1 — Deduplicate `accounts/select` session resolution (`session-adapter.ts`, `oauth-selection.ts`):** Add an internal single-pass helper returning `{ entry, userDoc, dispatch }` so `resolveSelectedSessionInternal` and `user` run **once** per request while preserving all revocation, eligibility, private-app, and CAS revision fences.
5. **P2 — Reuse pre-resolved protected claims in `jwt.ts`:** Resolve authorized claims once per token exchange and pass them to both access-token and ID-token issuance.
6. **P2 — Benchmark cold vs warm outside sandbox:** Run identical workloads across local/Atlas MongoDB × local/Upstash Redis and record true p50/p95/p99 and per-endpoint command counts before claiming latency improvements.

### Acceptance Criteria (before merge/push)
- `test:dev-isolation`, `test:p12-config`, `test:p12c-builtin`, `test:p12d-envelope`, `typecheck`, `security:self-check`, `security:docs-check`, and remote GitHub CI all green.
- Zero duplicate `resolveSelectedSessionInternal` calls on `POST /api/identity/accounts/select`.
- Partial protected profiles (`keyRef` present or one field non-null) strictly fail closed.
- Warm vs cold latency reported separately from real measurements.
