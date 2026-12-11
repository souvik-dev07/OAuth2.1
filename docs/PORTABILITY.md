# SWYRA Auth V2 Portability Audit

**Date:** 2026-12-11  
**Branch:** `v2`  
**Scope:** Identify remaining provider specific dependencies outside the cloud independent asynchronous mail architecture. No unrelated provider migrations were performed in this task.

---

## 1. Upstash Redis REST vs. Native Redis / Valkey

- **Evidence:**
  - `backend/src/infrastructure/redis/redis.ts:1` imports `@upstash/redis` (`Redis`).
  - `backend/src/infrastructure/redis/redis.ts:73` warns when `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN` are unset in production and falls back to MongoDB rate limiting.
  - `backend/src/config/schema.ts:27-29` validates `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`, and `UPSTASH_REDIS_API_KEY`.
  - `backend/src/cache/redis-origin.ts` and `backend/src/cache/origin-lua.ts` depend on the Upstash REST client and Upstash Lua `eval` semantics.
- **Required Changes:** Introduce a thin Redis client adapter supporting `ioredis` / `redis` TCP (`REDIS_TCP_URL`) alongside Upstash REST so self hosted Docker Compose deployments can run native Redis or Valkey without an Upstash account.
- **Migration Constraints:** Preserve `REDIS_KEY_PREFIX` namespace isolation and atomic Lua script semantics for CORS origin invalidation (`origin-lua.ts`) and distributed rate limiting (`rateLimiters.*`).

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
