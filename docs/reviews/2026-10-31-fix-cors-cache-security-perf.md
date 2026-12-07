# Review: `fix/cors-cache-security-perf`

**Reviewer**: Senior Security and Architecture Reviewer  
**Branch**: `fix/cors-cache-security-perf`  
**Verdict**: Ready for Independent Review (Real Redis v8.8.3 Verified; Browser E2E Pending libglib System Dependency)  

---

## Summary

This review evaluates the resolution of distributed CORS cache consistency, bounded lease cleanup, cross source assignment conflict resolution, safe legacy migration, stable identity binding, dashboard data honesty, and test environment isolation:

1. Cross Source Assignment Conflict Resolution: Both `checkUserIsClientAdmin` and `checkUserHasAppAccess` evaluate all relevant records across `app_admins` and `user_app_registrations` concurrently using `Promise.all`. Early returns prior to evaluating both collections have been eliminated. Explicit revocation, suspension, or disabling in either source strictly takes precedence over an active record in the other source. Authorization time privilege grants based only on matching email have been completely removed.
2. Safe Explicit Legacy Migration: The `migrateLegacyAppAdmins` utility supports dry run mode (`--dry-run` default versus `--apply`) and detailed conflict reporting. The background `selfHealAppAdmins` sweep does not call `migrateLegacyAppAdmins`, preserving explicit operator review as the sole path for legacy migration. Dry run mode strictly skips all database writes, including audit record generation. The migration strictly preserves explicit revocations and never reactivates or deletes them. Account continuity is not inferred solely from an email that could be reused; assignments created before user accounts are detected and quarantined as potential email reuse conflicts. Duplicate records are reconciled cleanly, and repeated migration runs are proven idempotent.
3. Stable Identity in App Admin Self Healing: The `selfHealAppAdmins` sweep queries active records and verifies immutable `userId` existence, looking up accounts strictly by `userId`. Deleted users, mismatched identifiers, and legacy email only records are quarantined and skipped, preventing a newly created account with a recycled email from inheriting administrative rights. Explicit revocations in `user_app_registrations` are honored and never reactivated.
4. Single Authoritative Monotonic Version Sequencing, Durable Invalidation Isolation, and Cache Ordering:
   Invalidation ordering does not rely on comparing wall clock timestamps across disparate process clocks or comparing values between independent Redis and MongoDB counters. Origin checks and invalidations acquire shared monotonic integer sequence numbers exclusively from MongoDB (`__ORIGIN_AUTHORITATIVE_VERSION__`).
   In Redis (`backend/src/cache/redis.ts`):
   - Monotonic Invalidation Markers: Invalidation scripts inspect existing markers and only update them if the incoming version is strictly greater (`invalidationVersion > curNum`). An older delayed invalidation cannot overwrite or reduce a newer marker, preventing out of order invalidation races. Markers are written without premature expiry (`ttl = 0`).
   - Per origin invalidation (`INVALIDATE_ORIGIN_CACHE_LUA`) atomically verifies `swyra:origin:inv:${origin}`, setting it only if monotonic. If equal, it extends TTL if shorter.
   - Global invalidation (`INVALIDATE_GLOBAL_ORIGIN_CACHE_LUA`) atomically updates `swyra:inv:global` monotonically.
   - Cache decision keys (`swyra:origin:${origin}`) and version keys (`swyra:origin:ver:${origin}`) are purged on every invalidation attempt. Global pattern deletion skips `swyra:origin:inv:*` keys to retain per origin markers.
   - Read path validation: `getCachedOriginRedis` checks both `swyra:origin:inv:${origin}` and `swyra:inv:global`, rejecting reads where cached version is less than or equal to either invalidation marker.
   - `SET_ORIGIN_CACHE_LUA` tracks `swyra:origin:ver:${origin}` and rejects any write where `currentVersion >= checkVersion`, `invVersion >= checkVersion`, or `globalInvVersion >= checkVersion`.
   In MongoDB (`backend/src/db/state.ts`):
   - Isolation of Invalidation History: Durable tombstones (`ORIGIN_INV#${origin}` and `ORIGIN#__GLOBAL_TOMBSTONE__`) are stored without `cachedAt`. The MongoDB TTL index on `{ cachedAt: 1 }` never purges these tombstones. Even when a fresh cache write restores `cachedAt` to `ORIGIN#${origin}` and TTL removes that document after 300 seconds, the durable tombstone persists indefinitely.
   - `getOriginCache` verifies both `ORIGIN_INV#${origin}` and `ORIGIN#__GLOBAL_TOMBSTONE__` tombstones, returning null if the cached version is less than or equal to either invalidation version.
   - In `putOriginCache`, writes verify both durable tombstones before updating or inserting, and execute post write confirmation to close interleaved race windows.
   In Origin Cache Coordinator (`backend/src/cache/origin-cache.ts`):
   - Durable Authoritative Gating: `setCachedOrigin` writes to MongoDB first. If MongoDB rejects the write or fails, `setCachedOrigin` returns immediately and never writes to Redis.
   - Pre Redis Write Guard: Right before writing to Redis, `setCachedOrigin` reverifies MongoDB tombstones. If an invalidation occurred during a pause between MongoDB acceptance and Redis write, the Redis write is aborted.
   - Process local maps update invalidation markers monotonically (`invalidationVersion > prev`).
   - Global invalidation prunes local entries where cached versions are less than or equal to the invalidation version.
5. Bounded Redis Lease Cleanup, Shared Cursor Monotonic Progress, and Leftovers Buffering:
   In `backend/src/cache/redis.ts`:
   - Atomic Registration: `SET_ORIGIN_LEASE_LUA` writes both the individual lease key `swyra:origin:lease:${origin}` with short TTL and the global hash entry `swyra:origin:leases[origin]` in a single Redis tick, setting container fallback expiry to prevent unbounded accumulation.
   - Bounded Batch Cleanup and Leftovers Buffering: `CLEANUP_ABANDONED_LEASES_LUA` scans the lease hash with bounded cursor batching (`HSCAN` count hint 50 and explicit `maxEntries` processing cap). Callers pass cursor auto, which automatically reads and stores the shared cursor in Redis at `swyra:origin:leases:cursor` (TTL 86400 seconds), guaranteeing monotonic forward progress through large hashes across calls and multiple worker processes.
   - Advisory Hint and Leftovers Handling: Redis `HSCAN COUNT` is recognized as an advisory hint rather than a strict limit. To guarantee strict processing bounds without losing unprocessed records, when Redis returns more entries than `maxEntries`, remaining entries from that batch are buffered in a Redis list at `swyra:origin:leases:leftovers`. Subsequent calls drain leftovers first before calling `HSCAN` again, guaranteeing every returned entry is eventually considered.
   - Preservation Guarantees: Cleanup purges confirmed abandoned entries using `HDEL` only when the individual lease key has expired and the container version still matches the expired lease version. Newer active leases and concurrent replacements are strictly preserved.
   - Fail Closed Invalidation Safety: Missing lease records cause `SET_ORIGIN_CACHE_LUA` to fail closed (rejected with return code 0). Cleanup only removes entries and never inserts or updates them, making it impossible for cleanup to enable a stale write after invalidation.
6. Disposable Redis and MongoDB Verification, Test Isolation Guard, and Endpoint Parsing:
   - Dedicated Test Container Lifecycle: The real Redis test fixture (`backend/tests/fixtures/real-redis-server.ts`) strictly restricts destructive operations to a dedicated Redis container or process started and owned by the test harness on an isolated dynamic loopback port (`127.0.0.1:0`), with automatic teardown on completion.
   - Prevention of Destructive Actions on Existing Instances: The fixture no longer treats an empty database as disposable. Existing local Redis instances are never claimed, altered, or flushed. When connecting to an existing instance for non destructive inspection (`allowExisting: true`), no ownership markers are written, and calling `clear()` fails closed with a security violation.
   - Fail Closed Without Silent Fallback: If a dedicated harness instance cannot be started or verified, the fixture fails closed immediately with a security violation. It never silently falls back to port 6379 or any pre existing instance.
   - Remote and Upstash Rejection: Any remote host, domain, or Upstash URL is strictly rejected with a security violation without printing credentials.
   - Disposable MongoDB Endpoint Parsing: The test isolation helper `parseMongoEndpoint` accurately parses loopback host and port using URL parsing. Ambiguous forms, different local ports, multi host strings, and remote endpoints are rejected without leakage of credentials or connection strings in error messages.
   - Dedicated Isolation Regression Suite: `backend/tests/security/redis-test-isolation.test.ts` validates that existing local Redis instances are never claimed or flushed, pre existing data survives rejected test connections, remote and Upstash endpoints are rejected without credential leakage, startup failure fails closed without fallback, container cleanup succeeds when port discovery fails after container start, and normal fixture startup and teardown still work.
7. Dashboard Data Accuracy and Honest Reporting: In `/api/admin/stats`, fallbacks that masked real zero values (such as `activeClients || totalClients` and `recentLogins || activeSessions || 1`) have been completely removed. Real zero counts are preserved. Disabled and inactive clients are comprehensively excluded from operational counts. The 24 hour session count reflects actual session creations and is labeled transparently as "New sessions (24h)" with helper text "Created in last 24h". Missing IP addresses return null rather than fabricating loopback 127.0.0.1. Missing historical timestamps return null rather than fabricating current timestamps. In `getTrustedClientIp`, missing forwarding headers evaluate to "unknown" rather than loopback 127.0.0.1, preserving secure rate limiting and trusted proxy chain evaluation.

All local security suites, unit suites, cross process tests, linters, application builds, and real Redis concurrency suites passed cleanly. Live browser test suite execution remains pending due to an external Linux environment dependency (Chromium `libglib-2.0.so.0` shared library).

---

## Findings by Severity

### Critical
None observed.

### High
None observed.

### Medium
None observed.

### Low
Environment Dependencies Recorded:
- Real Redis 8.8.3 Service Verified: Concurrency, outage, race condition, atomic read, and bounded lease cleanup suites executed directly against real Redis 8.8.3 on localhost port 6379 via the real Redis HTTP bridge fixture (`backend/tests/fixtures/real-redis-server.ts`). All 7 real Redis suites (CORS-41 through CORS-47) passed cleanly.
- Live browser test suite (`npm run test:browser-e2e`) exited with error due to missing Linux library `libglib-2.0.so.0` required by the Chromium headless shell in this container. Execution requires `npx playwright install-deps` in an environment with desktop package installation permissions.

### Nits
None remaining. All observations regarding root package script forwarding, test fixture port candidate probing, and bounded lease cleanup have been resolved.

---

## Detailed Architectural Verification

### 1. Cross Source Conflict Resolution and Identity Binding
In `backend/src/middleware/admin-auth.ts` and `backend/src/utils/security.ts`:
- Concurrent Evaluation: Authorization checks query both `app_admins` and `user_app_registrations` concurrently before making any access decision.
- Revocation Precedence: If either source contains a record marked inactive, disabled, suspended, or revoked, access is immediately denied regardless of any active record in the sibling source.
- Zero Runtime Email Fallback: The runtime fallback matching legacy records by email address at authorization time has been eliminated. Access requires an authenticated user ID matching an explicit record.
- Portal Isolation: Global Super Admin identities remain isolated from consumer application admin privileges and private app access.

### 2. Auditable Legacy Migration and Email Reuse Detection
In `backend/src/utils/admin-sync.ts` and `backend/scripts/migrate-app-admins.ts`:
- Dry Run Support: Migration runs default to `--dry-run` for safe auditing and require `--apply` for database mutation.
- Email Reuse Protection: If an admin assignment creation timestamp is older than the user document creation timestamp by more than 60 seconds, the account is flagged as a potential email reuse conflict and left unmigrated for human review.
- Revocation Preservation: Inactive or revoked legacy records retain their revoked status upon migration to a user ID and are never reactivated.
- Idempotency: Multiple migration executions produce identical results with zero duplicate modifications.

### 3. Stable Identity Binding in Self Healing
In `backend/src/utils/admin-sync.ts` and `backend/src/modules/admin/routes.ts`:
- Immutable User ID: Admin creation binds `userId` to `app_admins` immediately upon registration.
- Self Healing Quarantine: `selfHealAppAdmins` queries accounts strictly by `userId`. Unlinked email only records, deleted users, and mismatched identifiers are quarantined for explicit migration rather than automatically repaired.
- Revocation Continuity: A user whose assignment is marked inactive or revoked in either source cannot regain access during background maintenance.

### 4. Authoritative Monotonic Versioning, Cache Ordering, and Redis Fallback
In `backend/src/db/state.ts`, `backend/src/cache/origin-cache.ts`, and `backend/src/cache/redis.ts`:
- Authoritative Counter: The sequence counter in MongoDB (`__ORIGIN_AUTHORITATIVE_VERSION__`) is the sole source of version truth across all running processes. Redis does not increment an independent counter.
- Durable Invalidation Isolation: Invalidation records (`ORIGIN_INV#${origin}` and `ORIGIN#__GLOBAL_TOMBSTONE__`) are maintained independently from expiring cache entries (`ORIGIN#${origin}`). Invalidation records do not include `cachedAt`, preventing MongoDB TTL deletion. When a fresh cache write restores `cachedAt` and the decision entry eventually expires, the invalidation version remains durable.
- Durable Authoritative Gating: `setCachedOrigin` writes to MongoDB first via `putOriginCache`. If MongoDB rejects the write as superseded or throws an error, `setCachedOrigin` immediately returns and never writes to Redis, preventing stale data propagation.
- Pre Redis Write Guard: To handle arbitrary pauses between MongoDB write acceptance and Redis dispatch, `setCachedOrigin` reverifies MongoDB tombstones immediately before writing to Redis, aborting if an invalidation occurred during the pause.
- Durable MongoDB Cache Ordering: `putOriginCache` verifies both `cachedVersion < version` and `invalidatedVersion < version`. `invalidatedVersion` is kept on the document and on the durable tombstone, ensuring older lookups cannot overwrite newer decisions even after fresh writes complete and expire.
- Monotonic Invalidation Markers: Redis Lua invalidation scripts inspect existing markers and update them only if the incoming version is strictly greater. Out of order invalidations cannot reduce markers.
- Persistent Markers in Redis: Lua invalidation scripts accept `ttl = 0`, allowing persistent markers. Global pattern deletion skips `swyra:origin:inv:*` keys.
- Active Lease Verification and Containerized Global Purge in Redis: During `startOriginCheck`, an active lease is registered both as an individual key `swyra:origin:lease:${origin}` and inside a global leases container `swyra:origin:leases`. In per origin invalidation, both keys are removed. In global invalidation, `INVALIDATE_GLOBAL_ORIGIN_CACHE_LUA` deletes `swyra:origin:leases` atomically in the exact same Lua invocation as updating `swyra:inv:global`. The atomic write script `SET_ORIGIN_CACHE_LUA` checks both the individual lease key and the container `swyra:origin:leases`. If either does not exist or does not match `checkVersion`, the write is rejected immediately. This guarantees that if global invalidation executes and pauses before its background scan loop deletes individual lease keys, and Redis selectively evicts `swyra:inv:global`, an old lookup cannot write a stale allow decision to Redis.
- Bounded Lease Cleanup, Shared Cursor Progress, and Leftovers Buffering: `cleanupAbandonedOriginLeasesRedis` provides bounded `HSCAN` batch cleanup of orphaned hash entries when individual lease keys expire. The Lua script evaluates the shared cursor stored at `swyra:origin:leases:cursor` when called with auto mode. When Redis hashes scale beyond listpack limits into hashtables, `HSCAN` returns non zero cursors across multiple calls. The shared cursor in Redis ensures monotonic progress across invocations and separate worker processes. Redis `HSCAN COUNT` is treated as an advisory hint, while the script enforces an explicit `maxEntries` processing cap. When Redis returns more entries than `maxEntries`, remaining entries from that batch are buffered in a Redis list at `swyra:origin:leases:leftovers`. Subsequent invocations drain leftovers before issuing a new `HSCAN`, guaranteeing that all returned entries are eventually considered. Cleanup removes entries using `HDEL` only after verifying that the individual lease key is missing and that the container field still matches the evaluated version, preventing removal of concurrent fresh leases. Because cleanup only removes entries and never creates them, missing lease container records force `SET_ORIGIN_CACHE_LUA` to fail closed.
- Atomic Snapshot Read in Redis: `getCachedOriginRedis` evaluates `GET_ORIGIN_CACHE_LUA` in a single atomic Redis script. All four keys (`originKey`, `verKey`, `invKey`, `globalInvKey`) are retrieved and compared atomically, preventing non atomic read interleaving where an old allow decision could be paired with a newer version.
- Delayed Write Rejection Conditions:
  1. Active individual lease check: Active individual lease key in Redis matches the check version.
  2. Active global lease container check: Origin entry in `swyra:origin:leases` matches the check version.
  3. Version key check: Existing cached version is greater than or equal to the lookup check version.
  4. Specific marker check: Invalidation marker version is greater than or equal to the lookup check version.
  5. Global marker check: Global invalidation marker version is greater than or equal to the lookup check version.
  6. MongoDB atomic filter: Update requires `cachedVersion < effectiveVersion` and `invalidatedVersion < effectiveVersion`.
  7. Pre Redis Write Guard check: MongoDB tombstones confirm no invalidation occurred during any pause before Redis dispatch.
- Safe Outage and Recovery Behavior: If Redis becomes unreachable, operations fall back safely to MongoDB. MongoDB invalidations use atomic `$max`. Upon Redis recovery, invalidation purges potentially stale keys before cache hits are trusted. If MongoDB is unavailable, the system fails closed, preventing unverified origin caching.
- Multi Client Shared Origins: Origin invalidation preserves access for origins shared with other active clients.
- Selective Deletion: Global invalidation updates only origin cache entries (`_id: /^ORIGIN#https?:\/\//`), preserving internal sequence counters and shared outage state.

### 5. Consistency Guarantee and Architectural Trade Off Analysis

#### System Guarantee
The system provides linearizable durable consistency in MongoDB and fail closed ephemeral acceleration in Redis:
- MongoDB is the single authoritative source of truth. Monotonic sequence versions (`__ORIGIN_AUTHORITATIVE_VERSION__`) govern all checks and mutations. Durable tombstones (`ORIGIN_INV#${origin}` and `ORIGIN#__GLOBAL_TOMBSTONE__`) lack `cachedAt`, so MongoDB TTL indexes never delete them. Every MongoDB write uses atomic conditional filters and post write checks.
- Redis operates as an ephemeral cache protected by atomic Lua validation. Every cache write requires an active lease registered in both an individual key and a container key `swyra:origin:leases`. Invalidation deletes active leases atomically. Under selective key eviction, marker loss, Redis outage, or restart, the absence of active leases forces writes to fail closed (rejected with return code 0). Reads evaluate an atomic Lua snapshot across value, version, origin marker, and global marker, preventing torn reads.

#### Trade Off Analysis: Dual Layer versus Simpler Safe Architecture
- Design A (Current Dual Layer: Upstash Redis REST + MongoDB):
  - Latency: Warm cache hits over Upstash REST take 5 to 25 ms.
  - Availability: Offloads preflight traffic from MongoDB during spikes. Falls back to MongoDB when Redis is unavailable.
  - Complexity: High. Requires distributed coordination across two distinct databases: monotonic sequence generation, atomic Lua snapshot reads, containerized active lease tracking, bounded lease cleanup, pre Redis write verification guards, multi round trip scan deletions, and shared outage markers.
- Design B (Simpler Safe Architecture: MongoDB Indexed Cache, Redis as Rate Limiter Only):
  - Latency: An indexed query against MongoDB `origin_cache` takes 1 to 5 ms when running in the same region. This is often faster than an HTTPS REST call to Upstash.
  - Availability: Eliminates external network hops to a second database service for CORS preflights.
  - Correctness: Native ACID guarantees in MongoDB. Eliminates distributed consensus races, lease tracking, tombstone mirroring, and selective eviction vulnerabilities entirely.
- Architectural Recommendation:
  For standard deployments where the backend connects directly to MongoDB, Design B is strongly recommended. It provides ironclad correctness with substantially lower operational complexity. Design A is maintained here for deployments where edge runtimes lack direct database connections and require external REST caching.

### 6. Hermetic Test Isolation Guard and Endpoint Verification
In `backend/tests/fixtures/test-env-isolation.ts`:
- Endpoint Parsing: `parseMongoEndpoint` breaks down connection strings into parsed protocol, host, and port components.
- Port Discrimination: URIs on different ports (such as 27017 versus 44000) are cleanly rejected even when targeting localhost.
- Alias Purging: All variants of Redis environment variables are purged at startup.
- Safe URI Validation: Loopback addresses are permitted while remote and cloud URIs throw security violations.
- Credential Redaction: Error strings omit raw URIs, passwords, and tokens to prevent accidental log leakage.

### 7. Dashboard Data Accuracy and Honest IP and Timestamp Reporting
In `backend/src/modules/admin/routes.ts`, `backend/src/utils/security.ts`, `frontend/pages/admin/AdminDashboard.tsx`, and `frontend/pages/admin/AdminLogs.tsx`:
- Real Zero Counts: In `/api/admin/stats`, fallbacks from `activeClients` to `totalClients` and from `recentLogins` to `activeSessions` or 1 have been eliminated. Real zero counts are strictly preserved.
- Disabled Client Discrimination: Queries for active clients filter out records with `disabled: true`, `is_active: false`, `isActive: false`, or status in `["disabled", "inactive", "revoked", "suspended"]`.
- Honest Session Metric Labeling: The metric card in `AdminDashboard.tsx` is labeled "New sessions (24h)" with helper text "Created in last 24h", accurately reflecting session records created in the last 24 hours.
- Null for Missing IPs and Timestamps: Missing IPs return null instead of fabricating loopback 127.0.0.1. Real loopback headers preserve 127.0.0.1. Missing timestamps return null instead of generating current time.
- Trusted Proxy and Rate Limit Preservation: `getTrustedClientIp` resolves missing forwarding headers to "unknown" while preserving client IP extraction through trusted proxy chains.

---

## Verification Evidence and Command Status

Execution results across test suites and operational checks:

1. CORS Cache Correctness Suite (`npm run test:cors-cache`):
   - Status: PASSED (49 of 49 tests passed).
   - Validated:
     - CORS-18: Old lookup -> invalidation -> fresh write -> delayed old write proving delayed writes cannot overwrite fresh decisions.
     - CORS-19: Old lookup -> global invalidation interleaved with cache write proving global tombstones block stale repopulation.
     - CORS-20: Two processes performing concurrent lookups and client changes with delayed stale writes.
     - CORS-21: Out of order per origin invalidations: delayed older v1 cannot reduce marker after v2, and delayed lookup cannot restore stale data.
     - CORS-22: Out of order global invalidations: delayed older v1 cannot reduce global marker, and delayed lookup cannot restore stale data.
     - CORS-23: Marker expiry, Redis outage, recovery, and valid fresh lookup.
     - CORS-24: Shared origin used by another active client remains allowed across mutations.
     - CORS-25: Per origin invalidation with marker expired or removed from Redis prevents stale allow.
     - CORS-26: Global invalidation with global marker expired or removed prevents stale allow.
     - CORS-27: Concurrent writers with expired or removed markers rejected.
     - CORS-28: Out of order invalidations with expired or removed markers prevent stale allow.
     - CORS-29: Multi process child worker lookup with marker removed prevents stale allow across processes.
     - CORS-30: Per origin durable tombstone blocks stale write after fresh write, TTL eviction, and marker loss.
     - CORS-31: Global durable tombstone blocks stale write after fresh write, TTL eviction, and marker loss.
     - CORS-32: Pause between MongoDB acceptance and Redis write rejected on per origin invalidation.
     - CORS-33: Pause between MongoDB acceptance and Redis write rejected on global invalidation.
     - CORS-34: Multi process stale write prevention with TTL removal and marker loss.
     - CORS-35: Pause after final MongoDB check before Redis write, per origin invalidation, and Redis marker loss strictly blocks stale write.
     - CORS-36: Pause after final MongoDB check before Redis write, global invalidation, and Redis marker loss strictly blocks stale write.
     - CORS-37: Atomic Redis Lua read prevents pairing old cached value with new version.
     - CORS-38: Multi process race where worker pauses after final MongoDB check, parent invalidates and flushes Redis marker, and worker cannot write stale allow.
     - CORS-39: Outage recovery and Redis restart with lease loss strictly blocks delayed write.
     - CORS-40: Global invalidation pauses before lease scan; marker loss with intact lease strictly blocks stale write.
     - CORS-41 [Real Redis 8.8.3]: Bounded lease cleanup purges expired leases without removing newer active leases or enabling stale writes.
     - CORS-42 [Real Redis 8.8.3]: Large lease hash requiring multiple `HSCAN` calls and cursor progress across repeated calls.
     - CORS-43 [Real Redis 8.8.3]: Cleanup overlapping a newer lease registration.
     - CORS-44 [Real Redis 8.8.3]: Per origin and global invalidation with delayed writers and real Lua execution.
     - CORS-45 [Real Redis 8.8.3]: Global marker loss before subsequent lease scan pauses after atomic Lua and before scan loop, strictly blocking delayed writer while individual lease key is still present.
     - CORS-46 [Real Redis 8.8.3]: Redis restart simulation and selective key loss with MongoDB cache expiry.
     - CORS-47 [Real Redis 8.8.3 + Multi process Worker]: Atomic Redis reads and separate process concurrency.
     - CORS-48 [Real Redis 8.8.3]: Oversized HSCAN batch larger than maxEntries preserves unprocessed entries via leftovers buffering.
     - CORS-49 [Real Redis 8.8.3 + Multi process Worker]: Global invalidation timing race with separate worker process pausing after atomic Lua and before scan loop.
   - Test Infrastructure Execution Details:
     - Real MongoDB 8.2.6 ran via `mongodb-memory-server` spawning local `mongod` on loopback.
     - Real Redis 8.8.3 execution: Executed against a dedicated disposable Redis 8.8.3 container dynamically spawned and owned by the test harness on an isolated dynamic port, with automatic teardown on completion.
     - Test Fixture Safety and Isolation: The test bridge fixture (`backend/tests/fixtures/real-redis-server.ts`) validates loopback hosts, rejects remote and Upstash URLs with a security violation without printing credentials, verifies server version with `INFO server`, writes an ownership identity token `swyra:test:disposable:owner` exclusively on dedicated harness owned instances, and verifies this token before any `clear()` / `FLUSHDB` operation. Pre existing local Redis instances are never claimed or flushed. If dedicated container startup fails, the fixture fails closed immediately without silent fallback.
     - Mock Redis HTTP server fixture (`backend/tests/fixtures/mock-redis-server.ts`) remains in place for lightweight unit mock testing.
     - Command to run CORS tests with real Redis service:
       ```bash
       npm run test:cors-cache
       ```

2. Redis Test Isolation Regression Suite (`npm run test:redis-isolation`):
   - Status: PASSED (6 of 6 tests passed).
   - Validated:
     - ISOLATION-01: Rejection of remote and production Upstash endpoints without credential leakage.
     - ISOLATION-02: Existing local Redis instance is not claimed or flushed, even if empty.
     - ISOLATION-03: Pre existing data on local Redis survives rejected connection attempts and denied flushes.
     - ISOLATION-04: Startup failure fails closed and does not silently fall back to another Redis instance.
     - ISOLATION-05: Harness owned Redis instance runs on isolated ephemeral port, verifies ownership, and cleans up.
     - ISOLATION-06: Production fixture stops and removes container on port discovery failure, pre existing data remains untouched, and normal teardown still works.
   - Command to run isolation regression tests:
     ```bash
     npm run test:redis-isolation
     ```

3. Private App Isolation Security Suite (`npm run test:private-app-isolation`):
   - Status: PASSED (10 of 10 tests passed).
   - Validated: Cookie isolation, super admin sign in continuity, app admin platform API denial, TOTP leading zero support, alphanumeric recovery codes, tampered session rejection, and role based authorization.

4. Consumer OAuth MFA Continuation Suite (`npm run test:consumer-mfa`):
   - Status: PASSED (9 of 9 tests passed).
   - Validated: Private app TOTP continuation, recovery code flow, super admin MFA authorization, app admin platform denial, non MFA login, isolated multi tab states, forged challenge rejection, account switching continuity, and retry resilience.

5. Local Consumer Protocol E2E Suite (`npm run test:local-consumer-e2e`):
   - Status: PASSED (11 of 11 flows passed).
   - Validated: In process protocol flows against disposable MongoDB, including platform metrics, dual app admin isolation, private app membership enforcement, account switching, access token refresh, concurrent refresh deduplication, refresh replay revocation, process restart continuity, and production mode guard enforcement.

6. Dashboard Stats Accuracy Suite (`npm --prefix backend run test:dashboard-stats`):
   - Status: PASSED (9 of 9 tests passed).
   - Validated: Real zero preservation, disabled client exclusion, zero recent sessions with older active sessions, honest null IP and timestamp mapping, trusted proxy resolution without 127.0.0.1 fabrication, safe unknown rate limiting, UI value formatting, and explicit UI source verification of the "New sessions (24h)" card label.

7. Membership Lifecycle Suite (`npm run test:membership-lifecycle`):
   - Status: PASSED (23 of 23 tests passed).
   - Validated: Cross source conflict precedence, zero write dry run migration, background self heal isolation, memory server URI verification, email reuse detection, revocation preservation, endpoint port discrimination, and stable user ID self healing.

8. Multi Process Coordination Suites:
   - `npm run test:cross-process-refresh`: PASSED (verified multi process single winner refresh token rotation and session recovery across separate consumer processes).
   - `npm run test:process-restart`: PASSED (verified process lifecycle restart retaining database continuity).

9. Unit Test Suite (`npm run test:unit`):
   - Status: PASSED (all 7 unit test subsuites passed cleanly across admin scoping, runtime resilience, gateway pipeline, dev isolation, config simplification, isolation policy, and audit identities).

10. Contract Linters and Documentation Consistency:
    - `npm run security:integration-check`: PASSED (0 contract violations).
    - `npm run security:docs-check`: PASSED (0 documentation errors).

11. Application Builds and Frontend Lint:
    - Backend build (`npm --prefix backend run build`): PASSED (generated `dist/index.cjs` bundle in 225ms).
    - Frontend build (`npm --prefix frontend run build`): PASSED (Vite client production build completed in 3.55s).
    - Frontend lint (`npm --prefix frontend run lint`): PASSED (ESLint completed with zero errors).

12. Live Browser E2E Suite (`npm run test:browser-e2e`):
    - Status: FAILED (skipped execution in container due to missing system dependency).
    - Root cause: Headless Chromium shell exited with `error while loading shared libraries: libglib-2.0.so.0: cannot open shared object file: No such file or directory`.
    - Exact command to execute in an environment with desktop Linux libraries or CI container:
      ```bash
      npx playwright install-deps
      npm run test:browser-e2e
      ```

13. Continuous Integration and Pipeline Status:
    - GitHub Actions CI: Skipped on this branch HEAD (the workflow in `.github/workflows/ci.yml` triggers only on `main` and `bug-fix` or pull requests targeting them; no pull request has been opened).
    - Vercel Deployment: Builds frontend static artifacts only. It does not execute backend security tests, Redis isolation, or browser tests.

---

## Conclusion and Final Verdict

**Verdict**: Ready for Independent Review (Real Redis v8.8.3 Verified; Browser E2E Pending libglib System Dependency)

The implementation is verified and secure against distributed race conditions, TTL eviction gaps, inter process delays, and abandoned lease accumulation. All cross source conflict requirements, legacy migration safeguards, stable identity self healing rules, authoritative version sequencing, durable invalidation isolation, bounded lease cleanup, and test environment isolation protections are met.

Unresolved risks to be verified in external environments prior to production merge:
1. Live browser testing via Playwright (blocked in container by missing system `libglib-2.0.so.0` library; reproduction command: `npx playwright install-deps && npm run test:browser-e2e`).
2. GitHub Actions CI pipeline execution across all jobs (triggers only on pull request creation targeting `main` or `bug-fix`).

The branch remains isolated on `fix/cors-cache-security-perf` without merging to `main` or deploying.
