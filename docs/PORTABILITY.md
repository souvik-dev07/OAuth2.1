# SWYRA Auth V2 Portability Audit

**Date:** 2026-12-11  
**Branch:** `v2`  
**Scope:** Identify remaining provider specific dependencies outside the cloud independent asynchronous mail architecture. No unrelated provider migrations were performed in this task.

---

## 1. Upstash Redis REST vs. Native Redis / Valkey (Implemented)

- **Adapter & Configuration:**
  - `backend/src/infrastructure/redis/types.ts` defines the minimal `RedisEvalAdapter` and `RateLimiterAdapter` interfaces.
  - `backend/src/infrastructure/redis/tcp-client.ts` wraps maintained `ioredis` (`lazyConnect: true`, `connectTimeout: 2000`, `commandTimeout: 2000`, `maxRetriesPerRequest: 1`, `enableOfflineQueue: false`) for `redis://` and `rediss://` (TLS 1.2+ verified, IP SAN safe), ACL/legacy `AUTH`, non-default DB `SELECT`, `EVAL`, `SCAN`, `DEL`, and `TcpSlidingWindowLimiter` (using Redis server-side `TIME` to eliminate client clock skew).
  - `backend/src/infrastructure/redis/redis.ts` selects `"upstash"`, `"tcp"`, or `"disabled"` via `REDIS_PROVIDER` (`auto` | `upstash` | `tcp` | `disabled`, `backend/src/config/schema.ts` & `backend/src/config/index.ts`), preserving `REDIS_KEY_PREFIX` namespace isolation, `origin-lua.ts` scripts, `rateLimiters.*`, and HTTP-level MongoDB fallback on outages.
  - `docker-compose.yml` provides an optional `valkey` service (`docker compose --profile redis up`) so self hosted deployments run native Valkey/Redis without AWS or Upstash credentials.
- **Measured Performance (`ioredis`, `redis:8.8.3-alpine`, `n = 50`):**
  - `TcpRedisClient.eval`: `p50: 0.13 ms`, `p95: 0.24 ms` (`TcpSlidingWindowLimiter` with server `TIME`: `p50: 0.15 ms`, `p95: 0.41 ms`).
  - Upstash HTTP bridge `eval`: `p50: 1.23 ms`, `p95: 3.62 ms`.
  - Bundle & cold module load (`dist/index.cjs`: `5,840,338` bytes, `+507,087` bytes for `ioredis`): `apiTcp` `253.9 ms` (`119.2 MB` RSS) vs `apiDisabled` `277.6 ms` (`118.6 MB` RSS).
  - Verified against real `redis:8.8.3-alpine` and `valkey/valkey:8-alpine` (`rediss://` TLS, ACL `AUTH`, DB `/2` isolation, 2 concurrent OS processes, and HTTP MongoDB fallback).

## 2. AWS KMS vs. Self Hosted Key Provider (OpenBao Transit Implemented)

- **Adapter & Configuration:**
  - `backend/src/modules/identity/accounts/openbao-account-key-provider.ts` implements `AccountKeyProvider` using native `fetch` against OpenBao Transit (`aes256-gcm96`, `associated_data` bound to `swyra_account_id:<accountId>`, key rotation via `POST /keys/:name/rotate`, KV v2 compare-and-set (`cas`) state transitions committing a monotonic `scheduled_destruction` fence before deleting Transit material, pre-decryption and post-wrap/post-unwrap KV lifecycle fences closing concurrent provisioning/wrapping/decryption/destruction races, malformed/deleted-state rejection, and `DELETE /keys/:name` destruction).
  - `backend/src/modules/identity/accounts/key-provider-factory.ts` selects `openbao`, `aws_kms` (native `fetch` + SigV4 `createAwsKmsHttpClient` + durable per-account `account_key_bindings` ownership store `createMongoAwsKmsKeyStore` in `aws-kms-account-key-provider.ts` with strict unique `{ accountId }` and `{ keyRef }` indexes in `indexes.ts`; unsafe shared `AWS_KMS_KEY_ID` resolver removed and destructive operations blocked on shared or ambiguously owned keys), `in_memory` (disallowed in production), or `disabled` via `ACCOUNT_KEY_PROVIDER` (`backend/src/config/schema.ts` & `backend/src/config/index.ts`). `resolveRuntimeProtectedDeps` wires it into registration, protected profiles, OAuth JWT issuance, UserInfo, refresh, export, email change, and `startDeletionReconcileWorker` (`backend/src/workers/deletion.ts` -> `runDeletionReconcilePass`), failing closed (`assertNoProtectedProfileWithoutProvider`) if protected records exist while the provider is unavailable or disabled.
  - `backend/src/modules/identity/privacy/deletion-cleanup.ts` (`collectAccountKeyInventory` + `parseEnvelopeKeyRef`) discovers keys across `user.keyRef`, top-level `identity_profiles.keyRef`, object/JSON-stringified `nameEnvelope`/`emailEnvelope`, and `export_jobs` `account_key` artifacts, failing closed (`key_not_found`) if protected records exist with empty inventory.
  - `docker-compose.yml` pins `openbao/openbao:2.7.3` (`entrypoint: ["bao"]`) with Raft persistent storage + TLS listener config (`docker/openbao/config.hcl`), and least-privilege ACL policy (`docker/openbao/swyra-policy.hcl`); verified in `p6b-openbao-account-key-provider.test.ts` (`startOpenBaoTlsScopedServer`, scoped token returns `403` on `/v1/sys/mounts`). Architecture, operational costs, and backup caveats are documented in [0010-self-hosted-account-key-provider.md](specs/0010-self-hosted-account-key-provider.md).
- **Measured Performance (`openbao/openbao:2.7.3`):**
  - `wrapDataKey` (`n = 30`): `p50: 10.59 ms`, `p95: 19.66 ms`; `unwrapDataKey` (`n = 30`): `p50: 7.18 ms`, `p95: 11.81 ms`; `20` concurrent accounts: `130.38 ms` (`+2,809` bytes to `dist/index.cjs`).
  - Live HTTP endpoints: `GET /api/identity/me` (`n = 20`) `p50: 24.16 ms`, `p95: 32.92 ms`; `PATCH /api/identity/me` (`n = 10`) `p50: 33.98 ms`, `p95: 35.06 ms`.
  - OAuth lifecycle with OpenBao (`RS256`, `n = 10` after warmup): `POST /api/auth/oauth2/token` (`authorization_code`) `p50: 117.52 ms`, `p95: 123.48 ms`; `POST /api/auth/oauth2/token` (`refresh_token`) `p50: 88.25 ms`, `p95: 98.96 ms`; `GET /api/auth/oauth2/userinfo` `p50: 30.49 ms`, `p95: 37.33 ms`.
- **Destruction & Migration Constraints:** Deleting a Transit key prevents live unwrap of restored MongoDB `identity_profiles` (`key_destroyed`), but OpenBao Raft/storage snapshots taken before deletion would still contain the key unless snapshot retention/purge policies are enforced alongside `deletion_ledger`. Migrating existing envelopes requires re-sealing via `sealProtectedField` under the target provider.

## 3. Optional Google OAuth Configuration (Implemented)

- **Implementation:**
  - `backend/src/config/schema.ts` & `backend/src/config/index.ts` make `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` optional (`config.google.enabled`) and reject partially configured pairs at startup.
  - `backend/src/infrastructure/better-auth/auth.ts` registers `socialProviders.google` only when `config.google.enabled` is true (preserving `disableSignUp` / `disableImplicitSignUp` and existing Google-linked `account` records).
  - `GET /api/auth/capabilities` (`backend/src/modules/oauth/routes.ts`) and `GET /api/identity/registration/config` (`registration-shared.ts`) expose `socialProviders.google`, and `frontend/src/features/authentication/SignIn.tsx` hides the Google button when disabled.

## 4. Provider-Independent Password Screening (Implemented)

- **Implementation & Formats:**
  - `backend/src/modules/authentication/credentials/password-screening-provider.ts` defines `PasswordScreeningProvider` (`lookupSha1Prefix`), `HibpPasswordScreeningProvider`, `SelfHostedPrefixPasswordScreeningProvider`, and `registerPasswordScreeningProvider`. Malformed, empty, HTML, or truncated responses return `ok: false` and are never classified as `screened_clean`.
  - `backend/src/modules/authentication/credentials/offline-password-dataset.ts` implements `OfflineDatasetPasswordScreeningProvider` (`SWYRAPWD` v1: 16-byte header + `16^5` 8-byte prefix index table on disk + sorted 22-byte suffix records) using positional reads (`O(bucket)` memory, never loading the dataset into Lambda RAM) and atomic `manifest.json` + `sha256` hot-swapping. Because positional slot lookups (`0.107 ms` p50) already run in sub-millisecond time with zero RSS growth, a Bloom filter pre-check is unnecessary.
  - `compromised-password.ts`, `sign-up.ts`, `registration-complete.ts`, `oauth/routes.ts` (reset/change password), and `sign-in.ts` (local/private screening lockdown via `handleCompromisedAccountLockdown`) enforce screening with `PASSWORD_SCREENING_OUTAGE_POLICY`.
- **Measured Offline Dataset Benchmark (`10,000` entries):** `datasetSizeBytes: 8,608,624` bytes, `buildMs: 337.21 ms`, `hitLookupMs p50: 0.128 ms` (`p95: 0.376 ms`), `missLookupMs p50: 0.107 ms` (`p95: 0.315 ms`), `rssDeltaBytes: 0`.

## 5. Cloud Specific Ingress & `ML-KEM` Transport

- **Evidence:**
  - `backend/template.yaml:93-143` provisions AWS HTTP API v2 (`DevHttpApi`) and `FunctionUrlConfig` (`AuthType: AWS_IAM` when `EnableHttpApi=true`).
  - `backend/src/security/validation/security.ts` (`getTrustedClientIp`, `TRUSTED_PROXY_CIDRS`) trusts forwarded headers only from configured proxy CIDRs.
- **Required Changes:** Provide a reference reverse proxy configuration (Nginx / Envoy / Caddy with `X25519MLKEM768` TLS 1.3 and strict header stripping) for self hosted TLS termination, and CloudFront or PQC capable ingress for AWS `ML-KEM`.
- **Migration Constraints:** Never expose `node-server.cjs` directly to the public internet without trusted proxy CIDR enforcement and HTTPS termination (`NODE_ENV=production` requires `Secure` cookies and `https://` URLs).

## P9 ML-KEM Hybrid TLS (Self-Hosted & AWS Boundary)

- **Self-Hosted Node.js / OpenSSL 3.5+ Termination**: `backend/src/security/crypto/hybrid-tls.ts` and `backend/src/entrypoints/node-server.ts` support native TLS 1.3 `X25519MLKEM768` hybrid post-quantum key exchange when `TLS_CERT_PATH` and `TLS_KEY_PATH` are configured:
  - `TLS_PQ_MODE=hybrid_preferred` (default): prefers `X25519MLKEM768` with controlled fallback to `X25519`/`P-256` for classical clients.
  - `TLS_PQ_MODE=hybrid_strict`: requires `X25519MLKEM768` and rejects classical-only clients at handshake.
- **AWS Boundary**: Default API Gateway HTTP API (`execute-api`) and Lambda Function URL endpoints terminate TLS at AWS edge; CloudFront/ACM custom domain policies control edge TLS negotiation.
- **Local Qualification vs. Deployed Endpoint**: Locally verified against Node `v26.15.0` / OpenSSL `3.5.10` (`TLS_AES_256_GCM_SHA384`, `X25519MLKEM768`, `N=50` handshakes: classical `p50=1.16ms` / `p95=2.36ms` vs. hybrid `p50=1.31ms` / `p95=1.82ms`, RSS delta `3.18MB`). Deployed AWS endpoint PQ TLS qualification requires live CloudFront/ACM configuration.

### Production Qualification Boundaries (P7–P9)
- **AWS Edge TLS**: Self-hosted Node.js (`X25519MLKEM768` via OpenSSL 3.5.10) is locally verified. Deployed AWS edge TLS (CloudFront / API Gateway / ACM custom domain policies) requires live AWS edge qualification and is not covered by local tests.
- **Infrastructure-Level DDoS Protection**: Application-level rate limiting (`createRateLimiter`, `BoundedEmergencyLimiter`) and trusted proxy CIDR enforcement do not replace L3/L4/L7 infrastructure DDoS mitigation (WAF, Shield, CDN).
- **Cryptographic Erasure & Backup Retention**: Account key destruction prevents future decryption of new or unbacked-up ciphertext, but does not erase plaintext or key material retained in historical database/KMS snapshots or backups until backup retention expires.

## P11b Portable Durable Audit & Hot/Cold Archive Storage

- **Durable Outbox & Local WAL**: `backend/src/modules/admin/logs/audit-outbox.ts`, `audit-sqs.ts`, and `audit-wal.ts` persist critical audit events to MongoDB `audit_outbox` (with atomic `leaseOwner`/`fence` claims) and fall back to SQS (`AUDIT_QUEUE_URL`, with `startAuditWorker` consuming via `consumeAuditSqsBatch` and moving `maxReceiveCount` failures to DLQ) or, on non-Lambda persistent hosts, an atomically rotated local WAL (`AUDIT_FALLBACK_WAL_PATH`, using `renameSync` + `fsyncSync`). Lambda `/tmp` is never treated as durable storage, total MongoDB/SQS/WAL outages fail closed (`CriticalAuditOutageError`), and `AUDIT_ASYNC_MODE` / `AUDIT_ARCHIVE_ENABLED` default to `'false'`.
- **S3-Compatible Cold Archive (`audit-archive.ts`)**: `LocalFsArchiveStore` (self-hosted/CI) and `S3CompatibleArchiveStore` (AWS S3 / MinIO / R2 using Node `crypto` SigV4 without `@aws-sdk/client-s3`) store immutable `.jsonl.gz` batches indexed by `audit_archive_manifests` (capturing `x-amz-version-id` into `versionIds` for historical version deletion) and support `AUDIT_TELEMETRY_MODE=direct_archive` (`audit-direct-telemetry.ts`) for non-security operational telemetry. Live AWS SQS/S3 qualification remains separate from local disposable tests.
- **Connection Budget (`mongo.ts`)**: `calculateMongoConnectionBudget()` accounts for `maxPoolSize`, `monitoringSocketsPerProcess` (default `2`), and background worker processes (`startAuditWorker`, `startDeletionReconcileWorker`, `startExportWorker`).
