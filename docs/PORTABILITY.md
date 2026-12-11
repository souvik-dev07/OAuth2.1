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

## 2. AWS KMS vs. Self Hosted Key Provider

- **Evidence:**
  - `backend/src/modules/identity/accounts/aws-kms-account-key-provider.ts:52` implements `AwsKmsAccountKeyProvider` using `@aws-sdk/client-kms` (`EncryptCommand` / `DecryptCommand` bound to `EncryptionContext`).
  - `backend/src/modules/identity/accounts/account-key-provider.ts` defines the `AccountKeyProvider` interface and `LocalAccountKeyProvider` (`AES-256-GCM` master key wrapping for local tests).
- **Required Changes:** Qualify a production self hosted `AccountKeyProvider` backed by HashiCorp Vault Transit, a local HSM (PKCS#11), or a dedicated KMS sidecar with strict key rotation and encryption context binding.
- **Migration Constraints:** Existing `identity_profiles` documents store `wrappedDek` tied to the originating `kekId` and `aad`; migrating providers requires rewrapping DEKs or retaining multi key decryption until retired.

## 3. Mandatory Google OAuth Configuration

- **Evidence:**
  - `backend/src/config/schema.ts:17` defines `GOOGLE_CLIENT_ID: z.string()` and `GOOGLE_CLIENT_SECRET: z.string()` as mandatory non optional strings.
  - `backend/src/infrastructure/better-auth/auth.ts` configures `socialProviders.google` unconditionally.
- **Required Changes:** Make `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` optional in `envSchema` and register `socialProviders.google` only when both are configured.
- **Migration Constraints:** Self hosted deployments without a Google Cloud project currently must supply placeholder strings unless made optional; existing Google linked `account` records must remain readable if Google login is disabled later.

## 4. External HIBP Password Screening

- **Evidence:**
  - `backend/src/modules/authentication/credentials/compromised-password.ts:43` calls `https://api.pwnedpasswords.com/range/${prefix}` (5 character SHA-1 k-anonymity prefix, 2 second timeout).
  - `backend/src/config/schema.ts:62` exposes `PASSWORD_SCREENING_OUTAGE_POLICY` (`fail_open_audited` | `fail_closed`).
- **Required Changes:** Optional offline breached password bloom/prefix dataset or internal mirror for air gapped self hosted deployments.
- **Migration Constraints:** Offline datasets require periodic updates and must preserve k-anonymity / zero plaintext password logging.

## 5. Cloud Specific Ingress & `ML-KEM` Transport

- **Evidence:**
  - `backend/template.yaml:93-143` provisions AWS HTTP API v2 (`DevHttpApi`) and `FunctionUrlConfig` (`AuthType: AWS_IAM` when `EnableHttpApi=true`).
  - `backend/src/security/validation/security.ts` (`getTrustedClientIp`, `TRUSTED_PROXY_CIDRS`) trusts forwarded headers only from configured proxy CIDRs.
- **Required Changes:** Provide a reference reverse proxy configuration (Nginx / Envoy / Caddy with `X25519MLKEM768` TLS 1.3 and strict header stripping) for self hosted TLS termination, and CloudFront or PQC capable ingress for AWS `ML-KEM`.
- **Migration Constraints:** Never expose `node-server.cjs` directly to the public internet without trusted proxy CIDR enforcement and HTTPS termination (`NODE_ENV=production` requires `Secure` cookies and `https://` URLs).
