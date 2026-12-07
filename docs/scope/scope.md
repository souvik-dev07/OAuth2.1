# Scope: SWYRA identity platform

Remediation plan to resolve post deployment authentication lockouts, decouple multi tenant administrator identities, enable zero deploy local testing, and simplify client configuration.

**Build approach:** Tracer Bullet (vertical slices where each fix is built and verified through backend logic, database state, admin interface, and security tests).
**Workflow:** GA (after /develop, run /check verify, /test, a fresh model /check review, then /document). The project default level of rigor. /architect is the recommended first stop for a feature with a real decision, but skippable when you already know the build. Any feature can carry its own tag to do more or less.

_These are recommendations to keep your build orderly, not requirements. Skip anything that does not fit: if you already know how to build a feature, use /develop and skip /architect. You decide when a feature is `done`._

## Active next program: V2 verified multi-account identity platform

**Updated 2026-11-22. Status: P0 isolated proof locally verified; production V2 pending.**
Integrated main: `828acc54ebe4a24fb87cf6dc2c55d79998a68895`, containing merged security PR #2.
Security was independently reviewed at `66738b0` with passing CI; subsequent `0a5727e` corrects evidence wording. This docs branch incorporates that main baseline.

Read [the document index](../README.md), [architecture](../ARCHITECTURE.md), [implementation map](../IMPLEMENTATION_MAP.md), [phases](../PHASES.md) and [0008](../specs/0008-multi-account-identity-platform/index.md).

| Program area | Status | Next gate |
|---|---|---|
| Baseline account/token/MFA hardening | Merged into main, incorporated in docs branch; deployment not inferred | Preserve baseline; verify runtime refs/checks before release |
| P0 engine/schema compatibility | Locally verified, [evidence](../specs/0008-multi-account-identity-platform/p0-evidence.md) | Accept isolated proof; production P2/P3 wiring remains |
| P1 client dimensions | In Progress | P1a classification and audit verified; P1b enforcement and P1c UI pending |
| P2 verified signup, username and mail | Planned | Proof-before-create, unique transaction and real bounded delivery |
| P3 independent sessions and chooser | Planned | Real browser multi-tab subject and purpose isolation |
| P4 MFA lifecycle/recovery | Planned extension of hardened policy | Real enrollment/invite/recovery and stale-step-up tests |
| P5 owner dashboard/privacy | Planned | Owner APIs, minimized admin/consumer claims and pages |
| P6 protected adapter/account keys | Planned | Key-service choice, writer coverage, cost and destruction proof |
| P7 export/deletion/restore | Planned | Durable denial, key destruction, cleanup and backup safety |
| P8 risk/abuse/load | Planned, quotas start in P2 | Edge/fleet/cost measurements; no fingerprint/filter authority |
| P9 open-source release | Planned | Provenance, disclosure, self-host/recovery and independent review |

- [x] Expand architecture, page/API workflows, schemas, security and implementation map in docs.
- [x] Incorporate main with merged security PR #2 and reconcile active V2 docs onto it.
- [x] P0 isolated compatibility proof, then ordered slices after acceptance in PHASES.md.

No production V2 identity flow or data migration is complete through this update. Historical slice states below remain history; they do not override V2 gates or establish current deployment status.

## At a glance

| # | Feature | Phase | Status |
|---|---------|-------|--------|
| A | OAuth 2.1 protocol engine | Foundation | existing |
| B | Multi tenant client registry | Foundation | existing |
| C | Admin console interface | Foundation | existing |
| D | Deployment and edge proxy | Foundation | done |
| 1 | Admin identity decoupling and role scoping | Slice 1 | done |
| 2 | Runtime resilience and key resolution | Slice 2 | done |
| 3 | Gateway secret persistence and deploy pipeline | Slice 3 | done |
| 4 | Dev isolation and dual mode client URIs | Slice 4 | done |
| 5 | Application configuration simplification | Slice 5 | done |
| 6 | Local consumer E2E and resilience hardening | Slice 6 | done |
| 7 | Explicit administrator identities and portal isolation | Slice 7 | in-progress |

## Existing foundations

### A. OAuth 2.1 protocol engine · existing
Core authorization server implementing authorization code flow with PKCE S256, token minting, userinfo, revocation, introspection, and offline RS256 token verification.
code in `backend/src/modules/oauth/routes.ts` and `backend/src/db/state.ts`

### B. Multi tenant client registry · existing
Client registration storage, public and confidential client profiles, cryptographic secret hashing, and application membership tracking.
code in `backend/src/modules/admin/routes.ts` and `backend/src/utils/security.ts`

### C. Admin console interface · existing
Management dashboard for OAuth clients, redirect URIs, application administrators, and operational metrics.
code in `frontend/src/` and `frontend/pages/admin/`

### D. Deployment and edge proxy · done
AWS Lambda backend deployment and Vercel edge proxy routing with internal gateway secret authentication. Gateway secret persistence, production fail-closed security, and build hooks fully verified.
code in `backend/deploy.sh`, `scripts/prepare-vercel-config.mjs`, and `.github/workflows/deploy.yml`

## Slice 1: Admin identity decoupling and role scoping

### 1. Admin identity decoupling and role scoping · done
Separate global super admin status from per application consumer admin assignments so cold starts never demote main administrators or cross assign permissions between clients.
**Done when:** global super admins never lose unscoped status during identity sync, per client admin roles resolve dynamically at token minting and userinfo, and admin login cleanly resets scoped sessions.
- [x] Design it (spec): `/architect admin identity decoupling and role scoping`
- [x] Build it: `/develop admin identity decoupling and role scoping`
   - [x] Guard Super Admin accounts and track multi app memberships in identity sync (AC-1, AC-2, AC-4)
   - [x] Implement dynamic per client role resolution in OAuth token and userinfo routes (AC-3)
   - [x] Support multi app administration in scoped admin middleware and token checks (AC-7)
   - [x] Update admin creation and migration scripts with Super Admin conflict guards (AC-6)
   - [x] Clean up admin console login session handling for scoped accounts (AC-5)
- [x] Verify it: `/check verify admin identity decoupling and role scoping`
- [x] Test it: `/test admin identity decoupling and role scoping`
- [x] Review it (fresh model): `/check review admin identity decoupling and role scoping`
- [x] Document it: `/document admin identity decoupling and role scoping`
[0001](../specs/0001-admin-identity-decoupling-and-role-scoping/index.md) · code in `backend/src/utils/admin-sync.ts`, `backend/src/modules/oauth/routes.ts`, `backend/src/middleware/admin-auth.ts`, `frontend/pages/admin/AdminLogin.tsx`

## Slice 2: Runtime resilience and key resolution

### 2. Runtime resilience and key resolution · done
Harden MongoDB connection pooling across idle pauses, match JWKS signing keys by kid header with graceful fallback, and tolerate token refresh concurrency without false revocation.
**Done when:** database connections automatically recover on dropped sockets, token verification resolves rotated keys by kid without falling back to opaque tokens, and concurrent refresh requests within grace window return clean errors without family revocation.
- [x] Design it (spec): `/architect runtime resilience and key resolution`
- [x] Build it: `/develop runtime resilience and key resolution`
   - [x] Configure resilient MongoDB connection pooling and dropped socket recovery (AC-1, AC-2)
   - [x] Match JWKS public signing keys by token header key identifier with in memory cache (AC-3)
   - [x] Implement self healing RS256 keypair generation on private key decryption error (AC-4)
   - [x] Tolerate concurrent refresh token requests within grace window without family revocation (AC-5, AC-6)
- [x] Verify it: `/check verify runtime resilience and key resolution`
- [x] Test it: `/test runtime resilience and key resolution`
- [x] Review it (fresh model): `/check review runtime resilience and key resolution`
- [x] Document it: `/document runtime resilience and key resolution`
[0002](../specs/0002-runtime-resilience-and-key-resolution/index.md) · code in `backend/src/db/mongo.ts`, `backend/src/middleware/admin-auth.ts`, `backend/src/modules/oauth/routes.ts`, `backend/src/db/state.ts`

## Slice 3: Gateway secret persistence and deploy pipeline

### 3. Gateway secret persistence and deploy pipeline · done
Guarantee that Vercel builds generate internal gateway secrets across all Git and manual deploys, and pass gateway secrets in AWS Lambda deployment scripts.
**Done when:** frontend build runs prepare-vercel-config with if-present flag on all Vercel deployments, and backend deployment script enforces and passes gateway secret parameter overrides.
- [x] Build it: `/develop gateway secret persistence and deploy pipeline`
   - [x] Support if-present flag and LAMBDA_BACKEND_URL in scripts/prepare-vercel-config.mjs
   - [x] Integrate prepare-vercel-config with if-present into frontend build script
   - [x] Validate and pass gateway secret parameter overrides in backend/deploy.sh
- [x] Verify it: `/check verify gateway secret persistence and deploy pipeline`
- [x] Review it (fresh model): `/check review gateway secret persistence and deploy pipeline`
- [x] Document it: `/document changelog`
[0003](../specs/0003-gateway-secret-persistence-and-deploy-pipeline/verify.md) · code in `scripts/prepare-vercel-config.mjs`, `frontend/package.json`, `backend/deploy.sh`

## Slice 4: Dev isolation and dual mode client URIs

### 4. Dev isolation and dual mode client URIs · done
Enable zero deploy local testing by allowing development clients to register both loopback and HTTPS redirect URIs, allowing loopback gateway bypass in local development, and fixing environment templates.
**Done when:** development clients permit both loopback and HTTPS redirect URIs, unconfigured gateway secret permits loopback calls in development mode, and local startup scripts launch cleanly.
- [x] Design it (spec): `/architect dev isolation and dual mode client URIs`
- [x] Build it: `/develop dev isolation and dual mode client URIs`
   - [x] Allow loopback and valid HTTPS URIs on development clients in security validator (AC-1, AC-2)
   - [x] Permit Super Admins to provision dev clients in production without global flag (AC-3)
   - [x] Implement environment aware loopback gateway bypass in admin auth middleware (AC-4, AC-5)
   - [x] Align root .env.example with development defaults and shared gateway secret (AC-6)
   - [x] Fix directory paths in startup scripts and add convenience npm scripts (AC-7)
- [x] Verify it: `/check verify dev isolation and dual mode client URIs`
- [x] Test it: `/test dev isolation and dual mode client URIs`
- [x] Review it (fresh model): `/check review dev isolation and dual mode client URIs`
- [x] Document it: `/document dev isolation and dual mode client URIs`
[0004](../specs/0004-dev-isolation-and-dual-mode-client-uris/index.md) · code in `backend/src/utils/security.ts`, `backend/src/middleware/admin-auth.ts`, `backend/src/config/index.ts`, `start-all.sh`, `.env.example`, `backend/tests/unit/dev-isolation.test.ts`

## Slice 5: Application configuration simplification

### 5. Application configuration simplification · done
Reduce application onboarding friction by automatically deriving allowed CORS origins from redirect URIs and standardizing client field naming.
**Done when:** creating or editing an OAuth client automatically derives CORS origins from redirect URIs on both backend and frontend, and client document field mapping is centralized.
- [x] Build it: `/develop application configuration simplification`
   - [x] Auto derive allowed CORS origins from redirect URIs in backend validator and routes (AC-1, AC-2, AC-3, AC-4)
   - [x] Centralize client document field mapping across camelCase and snake_case (AC-5)
   - [x] Provide auto derivation and sync helper in frontend admin console (AC-6)
   - [x] Verify origin derivation and field normalization with automated unit tests (AC-1, AC-2, AC-3, AC-4, AC-5)
- [x] Verify it: `/check verify application configuration simplification`
- [x] Test it: `/test application configuration simplification`
- [x] Review it (fresh model): `/check review application configuration simplification`
- [x] Document it: `/document application configuration simplification`
[0005](../specs/0005-application-configuration-simplification/index.md) · code in `backend/src/utils/security.ts`, `backend/src/modules/admin/routes.ts`, `frontend/pages/admin/RegisterAppModal.tsx`, `frontend/pages/admin/EditAppModal.tsx`, `backend/tests/unit/config-simplification.test.ts`

## Slice 6: Local consumer E2E and resilience hardening

### 6. Local consumer E2E and resilience hardening · done
Harden token minting failure handling to fail closed with controlled 500 server_error, replace implementation-mirroring resilience tests with real production service tests, coordinate consumer token refresh to prevent concurrent race revocation, and verify all 11 end-to-end authentication scenarios.
**Done when:** JWT minting failure returns controlled 500 server_error without opaque fallback, runtime resilience tests exercise real routes against disposable MongoDB, consumer applications coordinate in-flight refresh requests, and all 11 local consumer E2E scenarios pass.
- [x] Build it: `/develop local consumer E2E and resilience hardening`
   - [x] Return controlled 500 server_error and rollback state on JWT minting failure (Gap 1)
   - [x] Replace resilience tests with real production functions and routes (Gap 2)
   - [x] Implement fail-closed Vercel deployment prep and authenticated smoke check (Gap 3)
   - [x] Implement consumer refresh coordination mutex and auto-refresh in test apps (Slice 6)
   - [x] Verify all 11 local consumer end-to-end flows against disposable MongoDB (Slice 6)
   - [x] Add CI verification workflow for bug-fix branch and pull requests without deployment (Slice 6)
   - [x] Enforce forward-only token family revocation and eliminate upsert resurrection (Review Finding 1)
   - [x] Verify real IdP process restart retaining disposable database in test:process-restart (Review Finding 3)
   - [x] Verify cross-process consumer refresh race coordination in test:cross-process-refresh (Review Finding 4)
   - [x] Build live multi-process network consumer E2E suite in test:network-consumer-e2e (Review Finding 2)
   - [x] Build local zero-dependency in-memory security test runner in test:all-security:local (Review Finding 5)
   - [x] Label in-process protocol test suite honestly as protocol test (Review Finding 2)
- [x] Verify it: `/check verify local consumer E2E and resilience hardening`
- [x] Test it: `/test local consumer E2E and resilience hardening`
- [x] Review it: `/check review local consumer E2E and resilience hardening`
- [x] Document it: `/document local consumer E2E and resilience hardening`
[0002](../specs/0002-runtime-resilience-and-key-resolution/index.md) · code in `backend/src/modules/oauth/routes.ts`, `backend/src/db/state.ts`, `backend/tests/e2e/`, `backend/scripts/run-all-security.ts`, `test/next-app/`, `test/react-express-app/`

## Slice 7: Explicit administrator identities and portal isolation

### 7. Explicit administrator identities and portal isolation · in-progress
Implement explicit mutually exclusive administrator identities and enforce MAuth platform dashboard versus consumer application portal isolation.
**Done when:** super-admin and app-admin roles are mutually exclusive, super-admin identity never receives consumer app-admin privileges or enters consumer admin portals, app-admin cannot enter MAuth console or invoke platform APIs, and per-client app-admin assignments are authoritative by stable user ID.
- [x] Build it: `/develop explicit administrator identities and portal isolation`
   - [x] Define domain roles and structured error codes with request IDs in admin middleware
   - [x] Enforce consumer app admin isolation in resolveUserRoleForClient and OAuth routes
   - [x] Configure Better Auth admin plugin access controls and prevent privilege injection
   - [x] Reconcile identity lifecycle paths and reject assigning super admins as app admins
   - [x] Implement read only audit and apply migration for legacy identities
   - [x] Align frontend admin console guards and session handling
- [x] Verify it: `/check verify explicit administrator identities and portal isolation`
- [ ] Test it: `/test explicit administrator identities and portal isolation`
- [x] Review it (fresh model): `/check review explicit administrator identities and portal isolation`
- [ ] Document it: `/document explicit administrator identities and portal isolation`
[0007](../specs/0007-explicit-administrator-identities-and-portal-isolation/index.md) · code in `backend/src/middleware/admin-auth.ts`, `backend/src/modules/oauth/routes.ts`, `backend/src/utils/admin-sync.ts`, `backend/scripts/migrate-identity-roles.ts`, `frontend/components/AdminRoute.tsx`, `frontend/pages/admin/AdminLogin.tsx`

## Deferred
Out of scope for the current remediation slice, kept so the plan stays honest.
- **Developer self service portal**: self service registration portal for external developers to request client credentials without main admin console access · needs a decision · GA

## Legend

**The decision box.** Every feature carries exactly one, the sub task whose label ends with `(spec)`. Its wording varies (`Design it (spec)` normally, `Decide the stack (spec)` on Stack & architecture), so skills locate it by that `(spec)` suffix, never by an exact label. Every other box is an execution box and /architect never ticks one.

**Feature lifecycle**: the scope updates as a feature moves; each row is what it shows and who sets it:

| State | Set by | The feature shows |
|---|---|---|
| `planned` · needs a decision | /scope | one box: `Design it (spec): /architect <feature>` |
| `in-progress` (designed) | **/architect at spec capture** | `Design it` ticked; spec linked; `Build it: /develop <feature>` + **2 to 5 milestones**; the tier's closing boxes (`Verify it` Alpha+, `Test it` Beta+, `Review it` + `Document it` GA); any surfaced follow up enrolled |
| `in-progress` (building) | /develop | milestone sub boxes tick one by one; code pointer filled |
| `in-progress` (verified) | /check verify | `Build it` + milestones ticked; `Verify it` ticked |
| `done` | **you, when you decide it is** (any skill sets it when you say so); /sync reconciles | boxes you ran ticked, skipped ones marked skipped; the tier's last stage (`Prototype` → after /develop; `Alpha` → after /check verify; `Beta`/`GA` → after /test) is the suggested point to call it done; /sync captures conventions |

- **Next step** = the first unticked box (always a command or a tracked milestone).
- **needs a decision** = run /architect first; otherwise straight to /develop (or /audit for standards & tooling). The tag drops once the spec is captured.
- **Atomic build tasks live in the spec's `## Build plan`, not here**: the scope carries only the milestone rollup.
- **Status** `planned` → `in-progress` → `done`, plus `existing` (pre workflow) and `dropped` (deselected from scope, kept for history).
- **Approach tag** beside a heading (e.g. `· Facade`) overrides the project default for that feature; no tag = inherits it.
- **Workflow tier tag** beside a heading (e.g. `· GA`, `· Prototype`) sets that one feature's rigor above or below the project default; no tag inherits the default. It decides the feature's check boxes and each skill's next suggestion.
- **Workflow** (header line) is the project default, what runs after /develop: **Prototype** = nothing (trust develop's own build time self check); **Alpha** = /check verify; **Beta** = /check verify then /test; **GA** = adds a fresh model /check review then /document. A feature built on an unratified decision (an `Assumed` spec) stays flagged, but that never blocks `done`.
- **Pointer line** (`spec <n> · code in <path>`): the spec link added by /architect, the code path by /develop.
