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
