# SWYRA Auth V2 — AWS Staging & Production Cutover Runbook

**Date:** 2026-12-17  
**Target Branch / Baseline:** `v2` (`dd0905c`)  
**Scope:** Staging configuration, secret management, transactional mail, edge TLS, WAF, migration, and rollback.

---

## 1. Origin Access & Secret Management (`SA-003` Staging Closure)
- **Origin Guard:** `backend/template.yaml` defaults `EnableHttpApi: "true"`, which sets `FunctionUrlConfig.AuthType: AWS_IAM` and routes public traffic exclusively through API Gateway HTTP API v2.
- **Gateway Perimeter:** Set `INTERNAL_GATEWAY_SECRET` (>= 32 chars, comma-separated rotation supported) at the edge/proxy; direct Lambda URL calls without `AWS_IAM` receive `403`.
- **Secrets Migration (Required Before Staging/Prod):** Replace raw CloudFormation `Parameters` (`BetterAuthSecret`, `InternalGatewaySecret`, `SmtpPass`, `ResendApiKey`, `MongoUri`, `UpstashRedisRestToken`, `IdentityOtpVerifierKeyRef`, `IdentityLookupKeyRef`, `IdentityMailPayloadKeyRef`) with AWS Secrets Manager dynamic references (`{{resolve:secretsmanager:...}}`) or KMS-encrypted SSM `SecureString` parameters.

## 2. Transactional Mail Configuration
- Set `IDENTITY_REGISTRATION_MODE=verified` only after configuring a live provider:
  - **SES:** `IDENTITY_MAIL_TRANSPORT=ses`, verified `IDENTITY_MAIL_FROM`, and `ses:SendEmail` IAM permission on `MailWorkerFunction`.
  - **Approved SMTP / Signed Webhook:** Configure `SMTP_HOST`/`SMTP_PORT`/`SMTP_USER`/`SMTP_PASS` or `IDENTITY_MAIL_PROVIDER_URL` (`https://` public IP only; `SA-002` blocks RFC1918/metadata SSRF) + `IDENTITY_MAIL_WEBHOOK_KEY_REF`.
- SQS `MailQueue` (`VisibilityTimeout: 180`, `maxReceiveCount: 5`) + `MailDeadLetterQueue` (`14d` retention) handle retries and DLQ isolation.

## 3. Edge TLS & WAF (Infrastructure-Level DDoS)
- **Edge TLS:** Attach a CloudFront distribution in front of API Gateway with an ACM certificate and a TLS 1.3 security policy supporting `X25519MLKEM768` where AWS edge supports it (`SecurityPolicy` must be verified against live AWS CloudFront before declaring production edge PQ TLS).
- **WAF / Shield:** Enable AWS WAF rate-based rules at CloudFront/API GW for `/api/auth/*`, `/api/identity/*`, and `/api/auth/oauth2/token` to complement application-level Redis Sliding Window and Token Bucket limiters.

## 4. Redis / Upstash & Degraded-Mode Guarantees
- **Primary:** Configure `REDIS_PROVIDER=upstash` (`UPSTASH_REDIS_REST_URL`/`TOKEN`) or `REDIS_PROVIDER=tcp` (`REDIS_TCP_URL=rediss://...`).
- **Degraded Mode:**
  - Pre-auth / Auth / Admin Sliding Windows (`signIn`, `recovery*`, `totp*`, `oauthToken`, `oauthAuthorize`) fall back to MongoDB `rate_limits` TTL collection, and **fail closed (`429`)** on dual Redis+Mongo outage.
  - Authenticated hierarchical Token Buckets (`user`, `app`, `global`) fall back to `BoundedEmergencyLimiter` (in-process bounded LRU/FIFO, max 10,000 keys) on Redis outage—never failing open.

## 5. Migration & Rollback Plan
1. **Pre-Cutover:** Run `npm --prefix backend run migrate:roles:apply` and `npm --prefix backend run migrate:signing-keys:apply` against the target database.
2. **Canary / Cutover:** Deploy with isolated `REDIS_KEY_PREFIX=swyra-v2-prod` so V1 (`swyra:*`) cache keys remain untouched.
3. **Rollback:** Switch DNS/CloudFront origin back to V1 (`main`, `941f807`); `v2-aead` and `REDIS_KEY_PREFIX` isolation ensure zero V1 state corruption.
