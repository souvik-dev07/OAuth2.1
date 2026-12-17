# SWYRA Auth V2 — Database Scalability & Logging Architecture Audit

**Target Commit:** `340b496` (branch `v2`)
**Audit Mode:** Read-only architectural, empirical, and code audit (no application code modified, no paid AWS resources created, no deployments).
**Runtime Observed:** Node.js `v26.15.0`, MongoDB `8.0-ubi8-slim` (disposable local Docker container `127.0.0.1:27018`).

---

## 1. Executive Summary & Approval Recommendation

SWYRA Auth V2 currently writes every authentication telemetry event (`auth_events`) and administrative audit event (`admin_audit`) **synchronously** into MongoDB on the request critical path via `insertOne` (`backend/src/modules/admin/logs/audit-events.ts`), updating **8 B-tree indexes** per `auth_events` insert (`backend/src/infrastructure/database/indexes.ts#L150-L157`).

While this is simple for single-node deployments, it introduces three concrete scalability and correctness risks under AWS Lambda scale-out and high-throughput workloads:
1. **Write Amplification & Latency Overhead:** Disabling `recordAuthEvent` reduced successful email login latency from **305.05 ms to 86.08 ms** (measured in-process against disposable MongoDB; includes warm-up/index overhead on first run) and eliminated **1 insert + 2 queries** per login.
2. **Lambda Connection-Pool Exhaustion:** `backend/src/infrastructure/database/mongo.ts` configures `maxPoolSize: 10, minPoolSize: 1` per Node.js process. At 100 / 500 / 1,000 concurrent Lambda execution environments, worst-case MongoDB connections reach **1,000 / 5,000 / 10,000**, exceeding Atlas M0/M2/M5 (500) and M10 (1,500) connection limits.
3. **Security-Control & Privacy Defects in `auth_events`:**
   - **Export Bug (`owner-export.ts#L101-L113`):** Sorts `auth_events` by `{ createdAt: -1 }`, which is unindexed and absent on `recordAuthEvent` documents (they store `timestamp`), causing unindexed sorts and `createdAt: null` in user exports.
   - **Suboptimal Risk Query (`trusted-devices.ts#L71-L80`):** Queries `$or: [{ timestamp: { $gte } }, { createdAt: { $gte } }]` on every login risk evaluation.
   - **Privacy Deletion Gap (`deletion-cleanup.ts`):** Account deletion does not delete or anonymize `auth_events` (`userId`, `ipAddress`, `userAgent`), leaving PII up to the 90-day TTL.

**Recommendation:** **APPROVE migration** to the proposed **Portable Hot/Cold Logging Architecture** (bounded async batching + durable SQS/outbox delivery for critical security/admin events + 7–14 day MongoDB hot tier with 3–4 indexes + gzipped NDJSON S3 cold archive), and fix the 3 `auth_events` security/privacy defects (`owner-export.ts`, `trusted-devices.ts`, `deletion-cleanup.ts`) before production scale-out.

> **P11a Remediation Status (Implemented & Verified):** The 3 `auth_events` security/privacy defects, critical audit outbox (`audit-outbox.ts`), configurable Lambda pool defaults (`maxPoolSize: 2, minPoolSize: 0`), `{ userId: 1, outcome: 1, timestamp: -1 }` compound index, and safe `timestamp_-1` removal are implemented and verified in [v2-logging-qualification.md](v2-logging-qualification.md) (`7/7` PASS). S3 cold archival remains deferred to P11b.

---

## 2. MongoDB Read/Write Inventory per Endpoint

### 2.1 Security-Critical State vs. Telemetry / Audit Logs

| Category | Collections | Durability Requirement | Request Path Behavior |
|---|---|---|---|
| **Security-Critical State** | `user`, `account`, `session`, `oauthClient`, `oauthAccessToken`, `oauthRefreshToken`, `oauthConsent`, `verification`, `registration_intents`, `totp_used_codes`, `webauthn_credentials`, `trusted_devices`, `user_app_registrations`, `account_keys`, `deletion_ledger`, `protected_profiles` | **ACID / Immediate Consistency** | Must remain synchronous on the request path with transactional / CAS guarantees. |
| **Critical Security & Admin Audit** | `admin_audit`, security-critical `auth_events` (`token_replay_detected`, `lockdown_triggered`, `account_deleted`, `mfa_disabled`) | **Durable (at-least-once)** | Currently synchronous `insertOne` (`catch` logs error and drops!). Should move to durable outbox / SQS delivery. |
| **High-Volume Telemetry** | Routine `auth_events` (`login_success`, `login_failed`, `oauth_authorize`, `password_screening_*`) | **Best-effort / Bounded Loss OK** | Currently synchronous `insertOne` updating 8 indexes. Should be buffered/batched asynchronously off the critical path. |

### 2.2 All `recordAuthEvent` and `recordAdminAudit` Call Sites (`backend/src/`)

- **Login & Credentials:**
  - `backend/src/modules/authentication/credentials/sign-in.ts`: L76, L129, L153, L202, L232, L333, L379, L406, L418 (`recordAuthEvent`)
  - `backend/src/modules/authentication/credentials/sign-up.ts`: L24, L77, L97, L197 (`recordAuthEvent`)
  - `backend/src/modules/authentication/credentials/rate-limit.ts`: L51 (`recordAuthEvent`)
  - `backend/src/modules/authentication/credentials/compromised-password.ts`: L135 (`recordAuthEvent`)
- **MFA, Devices & Contexts:**
  - `backend/src/modules/authentication/mfa/two-factor.ts`: L146, L211 (`recordAuthEvent`)
  - `backend/src/modules/identity/devices/devices.ts`: L485 (`recordAuthEvent`)
  - `backend/src/modules/identity/contexts/contexts.ts`: L56, L62 (`recordAuthEvent`)
- **OAuth Engine:**
  - `backend/src/modules/oauth/authorization/authorize.ts`: L141, L275 (`recordAuthEvent`)
  - `backend/src/modules/oauth/tokens/token-claim.ts`: L103 (`recordAuthEvent` — refresh token replay detection)
  - `backend/src/modules/oauth/tokens/token-families.ts`: L124 (`recordAdminAudit`)
- **Admin Console (`recordAdminAudit`):**
  - `backend/src/modules/admin/users/users.ts`: L170
  - `backend/src/modules/admin/users/app-users.ts`: L165, L246
  - `backend/src/modules/admin/clients/clients.ts`: L206, L277
  - `backend/src/modules/admin/clients/client-detail.ts`: L270
  - `backend/src/modules/admin/clients/app-config.ts`: L200
  - `backend/src/modules/admin/access/app-admins.ts`: L217
  - `backend/src/modules/admin/access/app-admins-update.ts`: L158, L237

---

## 3. Measured Endpoint Latency & Database Operations

Measured in-process (`app.fetch`) against disposable Docker MongoDB (`127.0.0.1:27018`, `admin().serverStatus().opcounters` delta per single request):

| Endpoint / Flow | HTTP | Measured Latency (ms) | `insert` | `query` | `update` | `delete` | `auth_events` Added |
|---|---:|---:|---:|---:|---:|---:|---:|
| `POST /api/auth/sign-in/email` (with audit) | 200 | 305.05 | 4 | 14 | 1 | 0 | 1 |
| `POST /api/auth/sign-in/email` (audit disabled via `__simulateAuthEventStoreFailure`) | 200 | 86.08 | 3 | 12 | 1 | 0 | 0 |
| `POST /api/auth/sign-in/email` (failed password, with audit) | 401 | 78.06 | 1 | 7 | 0 | 0 | 1 |
| `GET /api/auth/get-session` | 200 | 39.87 | 1 | 4 | 0 | 0 | 0 |
| `GET /api/auth/oauth2/authorize` (PKCE S256, `skipConsent: true`) | 302 | 129.08 | 4 | 17 | 1 | 0 | 0 |
| `POST /api/auth/oauth2/token` (`authorization_code`) | 200 | 85.55 | 4 | 23 | 3 | 1 | 0 |
| `POST /api/auth/oauth2/token` (`refresh_token`) | 200 | 45.38 | 3 | 19 | 2 | 0 | 0 |
| `GET /api/auth/oauth2/userinfo` | 200 | 16.91 | 0 | 10 | 0 | 0 | 0 |

**Key Observations:**
- Successful login writes **4 documents** (session, auth_event, and internal auth/device records) and executes **14 queries**. Removing synchronous `auth_events` cuts 1 insert (across 8 indexes) and 2 queries (`ensureTtlIndexes` / metadata checks).
- Failed login writes **1 document** solely for `auth_events` (7 queries for user lookup, rate-limit/risk checks). Under credential-stuffing attacks, `auth_events` absorbs 100% of failed-login write IOPS.
- OAuth `token` exchange (`23 queries, 4 inserts, 3 updates, 1 delete`) and `refresh` (`19 queries, 3 inserts, 2 updates`) are dominated by Better Auth / OAuth token-family and session state, not `auth_events` (0 `auth_events` added on the standard `/api/auth/oauth2/token` path unless `token-claim.ts` replay or `authorize.ts` denial fires).

---

## 4. Connection Pool, Index Overhead & Dashboard Query Analysis

### 4.1 Connection Pool (`backend/src/infrastructure/database/mongo.ts`)
- Configured options: `maxPoolSize: 10`, `minPoolSize: 1`, `serverSelectionTimeoutMS: 10000`, `socketTimeoutMS: 30000`, `maxIdleTimeMS: 60000`.
- Observed disposable MongoDB server status during measurement: `connections: { current: 14, available: 19646, totalCreated: 289, rejected: 0, active: 3, queuedForEstablishment: 0 }`.
- Checkout wait time was negligible locally (`queuedForEstablishment: 0`), because concurrency was single-process.

### 4.2 `auth_events` Index Amplification (`backend/src/infrastructure/database/indexes.ts#L150-L157`)
`auth_events` maintains **8 indexes** (`authEventsIndexCount: 8` verified via `listIndexes()`):
1. `_id_` (default)
2. `{ timestamp: 1 }` with `expireAfterSeconds: 7776000` (90 days)
3. `{ timestamp: -1 }`
4. `{ eventType: 1, timestamp: -1 }`
5. `{ outcome: 1, timestamp: -1 }`
6. `{ clientId: 1, timestamp: -1 }`
7. `{ userId: 1, timestamp: -1 }`
8. `{ sessionId: 1, timestamp: -1 }`

Every `recordAuthEvent()` call triggers 8 B-tree index updates and 90 days of retention in primary MongoDB working-set RAM.

### 4.3 Admin Dashboard Aggregation (`backend/src/modules/admin/logs/logs-service.ts#L43-L77`)
`getAggregatedLogs` executes 3 parallel count queries (`auth_events.countDocuments`, `admin_audit.countDocuments`, `session.aggregate([..., {$count: "total"}])`) followed by an `auth_events.aggregate(pipeline)` using `$unionWith` across `auth_events`, `admin_audit`, and `session`, then `$sort: { timestamp: -1 }`, `$skip`, `$limit`. As `auth_events` grows over 90 days, `$unionWith` + unindexed/deep `$skip` pagination degrades linearly and competes for WiredTiger cache with active OAuth tokens and sessions.

---

## 5. AWS Lambda Scale-Out & Connection Budget Model

With `maxPoolSize: 10, minPoolSize: 1` per Lambda execution environment (`mongo.ts`):

| Concurrent Lambda Environments | Min Idle Mongo Connections (`minPoolSize: 1`) | Max Mongo Connections (`maxPoolSize: 10`) | Atlas M0/M2/M5 (500 limit) | Atlas M10 (1,500 limit) | Atlas M30 (3,000 limit) |
|---:|---:|---:|---|---|---|
| **10** | 10 | 100 | Safe (20%) | Safe (7%) | Safe (3%) |
| **50** | 50 | 500 | **At Limit (100%)** | Safe (33%) | Safe (17%) |
| **100** | 100 | 1,000 | **EXHAUSTED (200%)** | Warning (67%) | Safe (33%) |
| **500** | 500 | 5,000 | **EXHAUSTED (1,000%)** | **EXHAUSTED (333%)** | **EXHAUSTED (167%)** |
| **1,000** | 1,000 | 10,000 | **EXHAUSTED (2,000%)** | **EXHAUSTED (667%)** | **EXHAUSTED (333%)** |

**Redis Budget:** HTTP-based Upstash REST (`@upstash/redis`) consumes **0 persistent TCP sockets** per Lambda. Self-hosted TCP `ioredis` consumes **1–2 persistent TCP sockets per Lambda** (1,000–2,000 sockets at 1,000 concurrent Lambdas).

**Mitigation for Lambda MongoDB:** Set `maxPoolSize: 2` (or `1` when using `NODE_ENV=production` on Lambda, since a single Lambda handles 1 concurrent request per execution environment!), `minPoolSize: 0`, and `maxIdleTimeMS: 10000` when running in serverless mode (`AWS_LAMBDA_FUNCTION_NAME` detected).

---

## 6. Security Controls Depending on `auth_events` & `admin_audit`

| Control | Source File & Lines | Current Query / Behavior | Audit Finding |
|---|---|---|---|
| **Suspicious-Login Detection** | `backend/src/security/device/trusted-devices.ts#L71-L80` | `auth_events.countDocuments({ userId, outcome: "failure", $or: [{ timestamp: { $gte: fifteenMinAgo } }, { createdAt: { $gte: fifteenMinAgo } }] })` | **Suboptimal Index Usage:** `createdAt` has no index on `auth_events`, forcing suboptimal `$or` branch evaluation. Should query `{ userId, outcome: "failure", timestamp: { $gte } }` or move to a Redis sliding-window counter. |
| **User Privacy Data Export** | `backend/src/modules/identity/privacy/owner-export.ts#L101-L113` | `auth_events.find({ userId: ownerUserId }).sort({ createdAt: -1 }).limit(1000)` | **Confirmed Bug:** `auth_events` documents store `timestamp`, not `createdAt`. Export returns `createdAt: null` and performs an unindexed sort. |
| **Account Deletion Cleanup** | `backend/src/modules/identity/privacy/deletion-cleanup.ts` | Deletes user, sessions, tokens, devices, protected profiles, keys | **Privacy Gap:** Does **not** delete or anonymize `auth_events` (`userId`, `ipAddress`, `userAgent`). Personal metadata persists in `auth_events` up to 90 days post-deletion. |
| **Audit Store Failure Handling** | `backend/src/modules/admin/logs/audit-events.ts#L192-L218` | `try { await col.insertOne(...) } catch (err) { console.error(...) }` | **Silent Drop:** Acceptable for high-volume telemetry, but `admin_audit` and critical security events (`token_replay_detected`, `account_deleted`) are silently lost on transient DB errors. |

---

## 7. Proposed Portable Hot/Cold Logging Architecture

To decouple request-path latency from audit storage while preserving durability for compliance events and portability across AWS and self-hosted Docker:

```
┌──────────────────────────────────────────────────────────────────────────┐
│                        SWYRA Auth Request Path                           │
│                                                                          │
│  1. High-Volume Telemetry (login_success, login_failed, rate_limit)      │
│     └─▶ Bounded Ring Buffer (e.g., max 500 events / flush every 2s)      │
│         └─▶ Async Bulk `insertMany({ ordered: false })` or drop-oldest   │
│                                                                          │
│  2. Security-Critical & Admin Audit (admin_audit, replay, deletion)      │
│     └─▶ Durable Outbox / SQS FIFO (AWS) or Redis Stream / Mongo Outbox   │
│         └─▶ Leased Worker flushes to Hot Tier + Cold Archive             │
└────────────────────────────────────┬─────────────────────────────────────┘
                                     │
         ┌───────────────────────────┴───────────────────────────┐
         ▼                                                       ▼
┌─────────────────────────────────┐             ┌─────────────────────────────────┐
│     HOT TIER (MongoDB)          │             │     COLD TIER (S3 / MinIO)      │
│  - Retention: 7–14 days TTL     │             │  - Format: gzipped NDJSON       │
│  - Indexes: 4 max               │  (hourly    │  - Partition:                   │
│    (_id_, timestamp TTL,        │   export    │    logs/YYYY/MM/DD/HH/<id>.gz   │
│     userId+timestamp,           │   worker)   │  - Lifecycle: S3 Glacier /      │
│     eventType+timestamp)        │             │    365-day expiration           │
│  - Powers Admin Console &       │             │  - Queryable via Athena /       │
│    15-min risk checks           │             │    DuckDB / CLI export          │
└─────────────────────────────────┘             └─────────────────────────────────┘
```

### Evaluation Across Required Criteria
1. **Durability & Duplicate Delivery:** Critical `admin_audit` and security-critical `auth_events` carry a deterministic `eventId` (UUIDv7/ULID) and are persisted via an outbox/SQS consumer using `bulkWrite` with `$setOnInsert` upsert on `eventId` so retries are idempotent (at-least-once delivery, zero duplicates). Routine telemetry uses a bounded in-memory buffer (`drop-oldest` on overflow) so traffic spikes never OOM the process.
2. **Crash Recovery & Event Ordering:** Lambda `SIGTERM` / Node graceful shutdown flushes the in-memory telemetry buffer (bounded 500 ms timeout) before exit. Events carry monotonic `timestamp` + `eventId` rather than relying on insertion order.
3. **Privacy, Retention & Deletion Compliance:**
   - **Hot Tier:** 14-day TTL reduces MongoDB working-set size by **~84%** (14 vs. 90 days) and index overhead by **50%** (4 vs. 8 indexes).
   - **Account Deletion:** Deletion workflow immediately executes `auth_events.updateMany({ userId }, { $set: { userId: "deleted", ipAddress: null, userAgent: null, targetIdentifier: null } })` (anonymizing PII in hot tier while preserving aggregate anomaly counts).
   - **Cold Tier:** Strip raw IP/UA or encrypt per-day/per-tenant or document S3 object-lifecycle retention boundaries explicitly (since immutable S3/Glacier archives cannot efficiently rewrite single-user lines without tombstones).
4. **Storage Costs (1M auth events/day ≈ 500 bytes/doc):**
   - **Current (90 days in MongoDB + 8 indexes):** ~45 GB raw + ~45 GB indexes = **~90 GB** Atlas/EBS hot storage.
   - **Proposed (14 days Hot + 365 days gzipped S3):** ~7 GB raw + ~3.5 GB indexes = **~10.5 GB** MongoDB hot storage + ~18 GB gzipped S3 (~10:1 compression on JSON) at ~$0.41/month S3 Standard.
5. **Dashboard Query Performance:** Reducing `auth_events` to 14 days keeps hot queries in WiredTiger RAM and eliminates 4 redundant single-field indexes. Replacing `$unionWith` on `session` with dedicated tabbed/cursor pagination avoids full-collection `$skip` scans.

---

## 8. Existing vs. Proposed Architecture Comparison & Acceptance Criteria

| Dimension | Existing Architecture (`340b496`) | Proposed Hot/Cold Architecture | Acceptance Criterion |
|---|---|---|---|
| **Login DB Writes** | 4 inserts (`auth_events` synchronous) | 3 inserts on request path; 1 batched async | P95 login latency reduced; 0 synchronous telemetry inserts on request path |
| **`auth_events` Indexes** | 8 indexes | 4 indexes | `listIndexes()` <= 4 on `auth_events` |
| **Hot Retention** | 90 days in MongoDB | 7–14 days in MongoDB + S3 gzipped NDJSON | TTL index = 14d; hourly archive worker verified against local S3/MinIO |
| **Lambda Pool Sizing** | `maxPoolSize: 10, minPoolSize: 1` | `maxPoolSize: 2, minPoolSize: 0` on Lambda | 500 concurrent Lambdas <= 1,000 max connections |
| **Critical Audit Durability** | Fire-and-forget `catch (console.error)` | Outbox / SQS + idempotent `eventId` upsert | Simulated DB outage recovers 100% of queued `admin_audit` events without duplicates |
| **Export & Deletion Bugs** | `owner-export` sorts `createdAt`; `deletion-cleanup` skips `auth_events` | Both fixed (`timestamp` sort + PII anonymization) | Regression tests verify export timestamps & post-deletion `auth_events` anonymization |
