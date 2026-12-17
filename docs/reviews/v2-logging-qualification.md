# SWYRA Auth V2 — P11a Audit Log Security, Privacy & Database Scalability Qualification

**Baseline Commit:** `340b496` (branch `v2`)
**Runtime:** Node.js `v26.15.0`, MongoDB `8.0-ubi8-slim` (disposable local Docker container `127.0.0.1:27018`)
**Scope:** P11a hardening (no S3 migration, no paid infrastructure, no unrelated refactoring).

---

## 1. Implemented Changes

1. **Canonical Export Ordering (`backend/src/modules/identity/privacy/owner-export.ts`):**
   - Replaced unindexed `{ createdAt: -1 }` sort on `auth_events` with `{ timestamp: -1, createdAt: -1 }` and normalized `timestamp ?? createdAt` before bounded descending sort, preserving compatibility with legacy `createdAt`-only records.
2. **Compound Index Risk Query (`backend/src/security/device/trusted-devices.ts`, `backend/src/infrastructure/database/indexes.ts`):**
   - Replaced `$or: [{ timestamp: { $gte } }, { createdAt: { $gte } }]` with `{ userId, outcome: "failure", timestamp: { $gte: fifteenMinAgo } }` backed by `{ userId: 1, outcome: 1, timestamp: -1 }`.
3. **Account Deletion PII Redaction (`backend/src/modules/identity/privacy/deletion-cleanup.ts`):**
   - Phase 2 deletion now redacts `auth_events` (`userId: null, targetIdentifier: null, ipAddress: null, userAgent: null, sessionId: null, redactedAt, redactedReason: "account_deleted"`, `$unset: { details: "" }`) and `admin_audit` (`actorUserId: "deleted", actorEmail: null, ipAddress: null, redactedAt, redactedReason: "account_deleted"`).
4. **Durable Critical Audit Outbox (`backend/src/modules/admin/logs/audit-outbox.ts`, `backend/src/modules/admin/logs/audit-events.ts`):**
   - Security-critical `auth_events` (`account_lockout`, `device_risk_high`, `suspicious_login_challenge`, `credential_compromise_lockdown`, `password_reset`, `recovery_code_verify`, `two_factor_verify`, and `oauth_token` denials) and all `admin_audit` events use `eventId`-idempotent upserts (`$setOnInsert`).
   - Primary write failures fall back to `audit_outbox` collection; total MongoDB outages fall back to a bounded 1,000-entry in-memory buffer with explicit `[AUDIT_CRITICAL_OUTBOX_DROP]` error logging on overflow and exponential-backoff `flushAuditOutbox()` recovery.
5. **Configurable MongoDB Pool & Lambda Budget (`backend/src/config/schema.ts`, `backend/src/config/index.ts`, `backend/src/infrastructure/database/mongo.ts`):**
   - Added `MONGO_MAX_POOL_SIZE`, `MONGO_MIN_POOL_SIZE`, `MONGO_SERVER_SELECTION_TIMEOUT_MS`, `MONGO_SOCKET_TIMEOUT_MS`, `MONGO_MAX_IDLE_TIME_MS`, `LAMBDA_RESERVED_CONCURRENCY`, `MONGO_CONNECTION_BUDGET_LIMIT`.
   - Defaults to `maxPoolSize: 2, minPoolSize: 0, maxIdleTimeMS: 10000` when `AWS_LAMBDA_FUNCTION_NAME` is set.
   - `calculateMongoConnectionBudget()` and `resolveMongoPoolOptions()` fail closed at boot if `concurrency * maxPoolSize > budgetLimit`.
6. **Index Audit & Safe Migration (`backend/src/infrastructure/database/indexes.ts`):**
   - Removed redundant `{ timestamp: -1 }` (superseded by TTL `{ timestamp: 1 }`) and added `dropRedundantAuthEventIndexes(db)` which drops `timestamp_-1` only after verifying `timestamp_1` exists.

---

## 2. MongoDB `explain("executionStats")` Verification (5,000 synthetic `auth_events` docs)

| Query | Winning Plan | Index Used | `nReturned` | `totalDocsExamined` | `executionTimeMillis` |
|---|---|---|---:|---:|---:|
| Legacy `$or` failure query | `FETCH` (multi-branch) | — | 19 | 100 | 1 |
| **Hardened compound failure query** | **`FETCH` + `IXSCAN`** | **`userId_1_outcome_1_timestamp_-1`** | **19** | **19** | **0** |
| Admin time-reverse sort (`.limit(50)`) after dropping `timestamp_-1` | `LIMIT` + `FETCH` + reverse `IXSCAN` | `timestamp_1` | 50 | 50 | 0 |

---

## 3. Warm A/B Benchmarks & Pool Checkout Latency

### 3.1 Login A/B (10 warmup + 50 warm `200 OK` samples per arm, distinct accounts/IPs)

| Arm | `p50` (ms) | `p95` (ms) | `p99` (ms) | Throughput (req/s) | `inserts/req` | `queries/req` | `updates/req` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Sync `auth_events` (`200 OK`) | 76.13 | 81.32 | 88.16 | 13.14 | 4.00 | 12.02 | 1.74 |
| Without sync `auth_events` (`200 OK`) | 72.17 | 77.69 | 79.57 | 13.77 | 3.00 | 12.00 | 1.00 |

### 3.2 Risk Query A/B (20 warmup + 200 warm samples per arm, 5,000 docs)

| Arm | `p50` (ms) | `p95` (ms) | `p99` (ms) | Throughput (req/s) |
|---|---:|---:|---:|---:|
| Legacy `$or` query | 1.04 | 1.61 | 1.96 | 919.84 |
| **Compound `IXSCAN` query** | **0.88** | **1.36** | **1.47** | **1,104.33 (+20.1%)** |

### 3.3 MongoDB CMAP Connection Checkout Latency (10-way concurrency × 20 rounds, 201 samples)

| `maxPoolSize` | `p50` (ms) | `p95` (ms) | `p99` (ms) |
|---:|---:|---:|---:|
| `2` (Lambda default) | 0.96 | 2.05 | 2.81 |
| `10` (Standalone default) | 0.03 | 2.00 | 5.35 |

---

## 4. Regression Test Results (`tests/unit/p11a-audit-scalability.test.ts`)

**Result:** **7/7 PASS**
1. `owner-export` canonical `timestamp` ordering + legacy `createdAt` fallback: **PASS**
2. Suspicious-login `IXSCAN` (`userId_1_outcome_1_timestamp_-1`, 6/6 docs examined) + concurrent failure detection: **PASS**
3. Account deletion `auth_events` and `admin_audit` PII redaction: **PASS**
4. Critical audit outbox outage buffering + idempotent `eventId` recovery: **PASS**
5. Lambda pool config defaults (`2/0`) + deployment budget validation: **PASS**
6. Safe redundant `timestamp_-1` index removal (`dropRedundantAuthEventIndexes`): **PASS**
7. Unauthorized `/api/admin/logs` access rejected fail-closed (`401`): **PASS**

---

## 5. P11b Durable Asynchronous Audit & Hot/Cold Storage Qualification

### 5.1 P11b Implemented Changes
1. **Durable Fallback WAL & Scheduled Audit Worker (`audit-wal.ts`, `workers/audit.ts`, `node-server.ts`):**
   - Total DB outages persist critical audit events to an append-only local WAL (`AUDIT_FALLBACK_WAL_PATH`) rather than volatile-only RAM, replayed idempotently on recovery via `flushAuditOutbox()`.
   - `startAuditWorker()` runs periodic outbox, telemetry batch, and optional archive passes on `node-server.ts`.
2. **Authoritative Failure State Separation (`trusted-devices.ts`, `sign-in.ts`):**
   - `recordAuthoritativeLoginFailure()` synchronously updates `auth_failure_counters` (TTL-indexed) on invalid credentials so `evaluatePreIssuanceLoginRisk()` enforces `repeated_auth_failures >= 5` immediately regardless of `AUDIT_ASYNC_MODE` delivery lag.
3. **Canonical Legacy Export Ordering & Resurrection Prevention (`owner-export.ts`, `audit-outbox.ts`):**
   - `prepareOwnerExport()` queries canonical `timestamp` and legacy `createdAt`-only records separately, merges and sorts descending **before** slicing `maxSecurityEvents`.
   - `flushAuditOutbox()` and `flushTelemetryBatch()` check `deletion_ledger` before writing and redact deleted-user PII before delivery.
4. **Atomic Leased Outbox & Dead-Letter Recovery (`audit-outbox.ts`):**
   - `claimAuditOutboxItem()` uses atomic `findOneAndUpdate` with `leaseOwner`, `leaseExpiry`, and `$inc: { fence: 1 }`; `requeueDeadLetterAuditEvents()` recovers dead-lettered entries.
5. **Immutable Hot/Cold Archive (`audit-archive.ts`, `logs-service.ts`):**
   - `validateAuditRetentionPolicy()` requires explicit `hotRetentionDays` and `coldRetentionDays >= hotRetentionDays` before archival.
   - `archiveHotAuditBatch()` writes immutable gzipped JSONL batch objects (`LocalFsArchiveStore` / `S3CompatibleArchiveStore` via Node SigV4) indexed in `audit_archive_manifests`; `queryArchivedLogs()` fetches only matching batch objects.
   - `redactArchivedUserPii()` and `deletion-cleanup.ts` scrub queued `audit_outbox`, `auth_failure_counters`, hot `auth_events`/`admin_audit`, and archived `.jsonl.gz` batches + manifest tombstones.
6. **Monitoring & Worker Connection Budget (`mongo.ts`):**
   - `calculateMongoConnectionBudget()` accounts for `monitoringSocketsPerProcess` (default `2`) and `workerProcesses * (workerMaxPoolSize + monitoringSocketsPerProcess)`.

### 5.2 Sync vs. Async Logging Benchmark (50 warm `200 OK` login samples/arm, disposable MongoDB)

| Arm | `p50` (ms) | `p95` (ms) | `p99` (ms) | Throughput (req/s) | `inserts/req` | `queries/req` | `updates/req` | Queue Depth | Worker Flush (ms) | Worker CPU (ms) | RSS (MB) | Heap (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `sync_logging` | 76.63 | 83.42 | 84.42 | 13.03 | 4.00 | 14.00 | 1.00 | 0 | 0 | 0 | 217.2 | 81.7 |
| `async_batched_logging` | 77.00 | 139.95 | 147.18 | 11.41 | **3.00 (-25%)** | 14.06 | 1.24 | 50 | **13.54** | **11.22** | 226.5 | 89.8 |

### 5.3 P11b Regression Suite (`tests/security/p11b-async-audit-and-archive.test.ts`)

**Result:** **10/10 PASS**
1. DB outage durable WAL write & idempotent recovery: **PASS**
2. Concurrent worker atomic claims, lease fencing & DLQ requeue: **PASS**
3. Authoritative failure state triggers `repeated_auth_failures` with `0` `auth_events` rows: **PASS**
4. Canonical legacy export ordering merges before pagination (`securityEventsTruncated=true`): **PASS**
5. Queued events never resurrect deleted-account PII (`deletion_ledger` redaction): **PASS**
6. Immutable `.jsonl.gz` archive batching, selective retrieval (`1/2` batches scanned), & deletion redaction: **PASS**
7. Deployment connection budget with monitoring sockets & worker processes (`408 <= 500`): **PASS**
8. Atomic WAL rotation (`drainAuditWalAtomically`) never truncates concurrent appends & Lambda `/tmp` is never treated as durable: **PASS**
9. Telemetry batch preserved on DB failure (`flushTelemetryBatch` peek-then-splice) & scrubbed on concurrent account deletion: **PASS**
10. Hot/cold `eventId` deduplication, stable page-2 pagination, `ArchiveIntegrityError` on tampered `.jsonl.gz`, `enforceAuditRetention`, and off-by-default `AUDIT_ASYNC_MODE='false'` / `AUDIT_ARCHIVE_ENABLED='false'`: **PASS**

### 5.4 Matched Concurrent Benchmark (`c=10`, 80 warm `200 OK` login samples/arm, disposable MongoDB)

| Arm | `p50` (ms) | `p95` (ms) | `p99` (ms) | Throughput (req/s) | `inserts/req` | `queries/req` | Queue Depth | Worker Flush (ms) | Worker CPU (ms) | RSS (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `sync_c10` | 267.38 | 285.11 | 288.40 | 36.19 | 4.00 | 14.00 | 0 | 0 | 0 | 238.5 |
| `async_c10` | 262.60 | 288.30 | 293.52 | 36.82 | **3.00 (-25%)** | 14.00 | 80 | 46.26 | 27.99 | 266.8 |

---

## 6. P11c Final Audit Reliability Qualification (`5e1c37c`+)

### 6.1 P11c Fixes
1. **Fail-Closed Critical Audit Outage (`audit-outbox.ts`):** Total MongoDB/SQS/WAL outage throws `CriticalAuditOutageError` rather than reporting volatile-only events as `queued: true`.
2. **Real SQS Consumer & DLQ (`audit-sqs.ts`, `audit-outbox.ts`, `workers/audit.ts`):** Added `receiveAuditSqsMessages`, `deleteAuditSqsMessage`, and `consumeAuditSqsBatch` wired into `startAuditWorker` when `AUDIT_QUEUE_URL` is configured, with visibility-timeout retries, `eventId` idempotency, and `maxReceiveCount` DLQ transition into `audit_outbox`.
3. **Cold Archive Object Cleanup (`audit-archive.ts`):** `enforceAuditRetention(database, store, policy)` deletes actual `.jsonl.gz` objects (`LocalFsArchiveStore` / `S3CompatibleArchiveStore` with `versionId` support) before removing manifest records.
4. **Bounded >20 Manifest Pagination (`audit-archive.ts`, `logs-service.ts`):** Removed the `.limit(20)` cap on `audit_archive_manifests`, implemented early-stop bounded cursor reads, computed `totalArchiveCount` from manifest metadata, and fixed `logs-service.ts` empty-hot-tier early return when `includeArchive=true`.

### 6.2 P11c Regression Suite (`tests/security/p11c-audit-reliability-qualification.test.ts`)
**Result:** **4/4 PASS**
1. Total MongoDB/SQS/WAL outage fails closed (`CriticalAuditOutageError`): **PASS**
2. Real HTTP SQS delivery, consumer crash/retry, duplicate `eventId` idempotency, and `maxReceiveCount` DLQ redrive: **PASS**
3. Cold archive retention deletes actual `.jsonl.gz` objects and preserves manifests on object-delete failure: **PASS**
4. Historical pagination & totals across 25 manifests (`50` events, page 6) with bounded reads (`<= 4` batches for page 1): **PASS**

### 6.3 Repeated E2E Load Test with Active Worker (`3` rounds × `60` samples × `c=10`, disposable MongoDB)

| Arm | Round | `p50` (ms) | `p95` (ms) | `p99` (ms) | Throughput (req/s) | Total Mongo Writes | Inserts | Drain Lag (ms) | Dropped | CPU (ms) | RSS (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `sync_e2e_worker_off` | 1 | 267.71 | 302.30 | 307.37 | 35.98 | 300 | 240 | 0 | 0 | 5,745.94 | 231.5 |
| `sync_e2e_worker_off` | 2 | 263.88 | 277.34 | 277.50 | 36.92 | 300 | 240 | 0 | 0 | 5,590.54 | 248.9 |
| `sync_e2e_worker_off` | 3 | 260.19 | 280.63 | 290.88 | 36.01 | 300 | 240 | 0 | 0 | 5,642.79 | 264.0 |
| `async_e2e_worker_active` | 1 | 273.61 | 361.45 | 417.22 | 30.64 | 300 | 180 | 184.76 | 0 | 6,462.32 | 283.0 |
| `async_e2e_worker_active` | 2 | 260.99 | 279.07 | 280.87 | 38.25 | 300 | 180 | 168.73 | 0 | 5,494.07 | 299.9 |
| `async_e2e_worker_active` | 3 | 246.95 | 261.47 | 293.44 | 38.28 | 300 | 180 | 167.51 | 0 | 5,433.72 | 313.4 |

### 6.4 Release Default Status
`AUDIT_ASYNC_MODE=false` and `AUDIT_ARCHIVE_ENABLED=false` remain the production defaults.

---

## 7. P11d Direct-to-Archive Operational Telemetry & 3-Arm Qualification (`08d5cae`+)

### 7.1 P11d Implemented Changes
1. **Direct-to-Archive Operational Telemetry (`audit-direct-telemetry.ts`, `audit-events.ts`, `workers/audit.ts`):**
   - When `AUDIT_TELEMETRY_MODE=direct_archive` (default `sync`), eligible operational telemetry (`sign_in`, `oauth_authorize`, `oauth_token` success, `sign_out`) is buffered and flushed directly to `.jsonl.gz` archive storage with **0 individual `auth_events` MongoDB inserts**.
   - Security-critical and required account events (`admin_audit`, `isCriticalAuthEvent`, `sign_up`, `two_factor_challenge`, `device_risk_elevated`) remain synchronous durable MongoDB audits.
   - Lambda `/tmp` / local FS is rejected when `AWS_LAMBDA_FUNCTION_NAME` is set.
2. **S3 Object Version ID Tracking & Deletion (`audit-archive.ts`):**
   - `S3CompatibleArchiveStore.putObject()` captures `x-amz-version-id` into `audit_archive_manifests.versionIds`; `enforceAuditRetention()` deletes all historical `versionIds`.
3. **TTL Safety & Mixed Hot/Cold Totals (`audit-archive.ts`, `logs-service.ts`):**
   - `validateAuditRetentionPolicy()` enforces `hotRetentionDays < 90` (`1..89`) so MongoDB's 90-day TTL cannot expire records prior to archival.
   - `logs-service.ts` subtracts `archivedHotCount` when computing mixed hot/cold `totalCount` across filtered queries.
4. **Explicit CI Wiring (`.github/workflows/ci.yml`):**
   - Added `test:p11a-audit-scalability`, `test:p11b-async-audit`, `test:p11c-audit-reliability`, and `test:p11d-direct-archive` to `.github/workflows/ci.yml`.

### 7.2 P11d Regression Suite (`tests/security/p11d-direct-archive-telemetry.test.ts`)
**Result:** **4/4 PASS**
1. `direct_archive` routes operational telemetry to `.jsonl.gz` (`0` `auth_events` inserts) while keeping `device_risk_high` and `sign_up` in MongoDB: **PASS**
2. `direct_archive` preserves batch on archive store failure: **PASS**
3. `S3CompatibleArchiveStore` captures `x-amz-version-id` and deletes all historical `versionIds` on retention: **PASS**
4. `hotRetentionDays >= 90` rejected; mixed hot/cold `outcome=failure` pagination returns exact `totalCount=3`: **PASS**

### 7.3 3-Arm Performance Qualification (`c = 1, 10, 25, 50`, `3` rounds per level, disposable MongoDB)

| Mode | `c` | `p50` (ms) | `p95` (ms) | `p99` (ms) | `req/s` | Reads/rnd | Writes/rnd | Inserts/rnd | Cmds/rnd | Conns | MaxQ | Drain (ms) | Dropped | CPU (ms) | RSS (MB) | Heap (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `sync` | 1 | 76.38 | 89.85 | 89.85 | 12.94 | 210.33 | 75.00 | 60.00 | 31.33 | 16 | 0 | 0 | 0 | 1011.3 | 231.0 | 85.8 |
| `sync` | 10 | 291.81 | 317.64 | 335.43 | 33.52 | 703.00 | 250.00 | 200.00 | 101.00 | 16 | 0 | 0 | 0 | 5124.2 | 273.6 | 126.7 |
| `sync` | 25 | 619.22 | 632.68 | 638.58 | 39.30 | 700.00 | 250.00 | 200.00 | 102.67 | 16 | 0 | 0 | 0 | 4544.7 | 315.5 | 177.8 |
| `sync` | 50 | 1212.07 | 1217.54 | 1219.64 | 40.95 | 700.00 | 250.00 | 200.00 | 101.00 | 16 | 0 | 0 | 0 | 4407.1 | 368.4 | 214.7 |
| `async_mongo` | 1 | 72.56 | 79.65 | 79.65 | 13.71 | 225.00 | 75.00 | 45.00 | 38.33 | 16 | 3 | 133.79 | 0 | 958.0 | 378.8 | 217.7 |
| `async_mongo` | 10 | 271.32 | 298.62 | 300.22 | 35.86 | 750.00 | 250.00 | 150.00 | 109.33 | 16 | 10 | 152.66 | 0 | 4928.4 | 395.3 | 106.6 |
| `async_mongo` | 25 | 756.36 | 765.25 | 790.96 | 33.12 | 750.00 | 250.00 | 150.00 | 109.67 | 16 | 25 | 189.61 | 0 | 5536.1 | 350.9 | 145.9 |
| `async_mongo` | 50 | 1399.31 | 1408.93 | 1414.80 | 35.33 | 750.00 | 250.00 | 150.00 | 109.67 | 16 | 50 | 191.98 | 0 | 5336.9 | 350.1 | 107.6 |
| `direct_archive` | 1 | 75.91 | 87.17 | 87.17 | 13.18 | 216.33 | **66.33** | 51.33 | 37.33 | 16 | 3 | 146.40 | 0 | 989.1 | 350.3 | 129.6 |
| `direct_archive` | 10 | 294.85 | 318.49 | 331.05 | 32.99 | 706.00 | **206.00** | 156.00 | 110.67 | 16 | 10 | 113.61 | 0 | 5282.5 | 319.0 | 147.9 |
| `direct_archive` | 25 | 733.98 | 741.02 | 778.57 | 33.66 | 702.00 | **202.00** | 152.00 | 109.00 | 16 | 25 | 143.28 | 0 | 5338.9 | 355.3 | 199.9 |
| `direct_archive` | 50 | 1435.38 | 1442.91 | 1446.41 | 34.56 | 701.33 | **201.33** | 151.33 | 110.67 | 16 | 50 | 172.07 | 0 | 5349.0 | 405.3 | 234.1 |

- **MongoDB Write Reduction:** `direct_archive` reduced total MongoDB writes from `250` to `201.33–206` per 50-request round (**-19.5%**), and compressed `495` operational telemetry events into `31,304` bytes (`63.2` bytes/event).

### 7.4 Release Recommendation & Remaining Blockers
- **Decision:** **CONDITIONAL GO** with `AUDIT_ASYNC_MODE=false`, `AUDIT_ARCHIVE_ENABLED=false`, and `AUDIT_TELEMETRY_MODE=sync` as production defaults.
- **Remaining Blocker for Enabling `direct_archive` / `AUDIT_ARCHIVE_ENABLED` in AWS Production:** Live AWS SQS (`AUDIT_QUEUE_URL`) and versioned S3 (`AUDIT_S3_BUCKET`) endpoint qualification against real AWS IAM/S3/SQS (local mocks/filesystem stores do not constitute live AWS qualification).
