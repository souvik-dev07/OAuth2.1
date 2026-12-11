# 0009 · Cloud Independent Asynchronous Mail Architecture

**Status:** Accepted  
**Date:** 2026-12-11  
**Branch:** `v2`

## Summary

Decouple all mail delivery (registration OTP, resend, password reset, contact email change, and verification fallback) from HTTP request handlers so the authentication API never executes SMTP or webhook I/O inline and the API bundle stays free of `nodemailer` and AWS SDK dependencies.

## Decision

1. **API Enqueue (`backend/src/infrastructure/mail/outbox-enqueue.ts`):**
   - HTTP routes write AES-256-GCM encrypted jobs to MongoDB `mail_outbox` (`status: "queued"`, monotonic `fence`, `deadline`, `nextAttemptAt`).
   - Optional SQS wake up (`backend/src/infrastructure/mail/sqs-notifier.ts`) uses pure `node:crypto` AWS SigV4 over `fetch()` when `MAIL_QUEUE_URL` is configured. Failed SQS publication leaves the durable MongoDB job `queued` for reconciliation.
   - `NODE_ENV=test` with `IDENTITY_MAIL_TRANSPORT=test_sink` uses `mail-test-sink.ts` without importing `nodemailer`.
2. **Independent Workers:**
   - **Self hosted (`backend/src/entrypoints/mail-worker.ts`, `backend/src/workers/mail.ts`):** Standalone Node.js process (`dist/mail-worker.cjs`) polling `mail_outbox` with zero AWS credentials required and graceful `SIGTERM`/`SIGINT` draining.
   - **AWS (`backend/src/entrypoints/mail-lambda.ts`):** Optional SQS + DLQ Lambda (`dist/mail-lambda/index.cjs`) with `ReportBatchItemFailures` and a `rate(1 minute)` EventBridge reconciliation pass, both sharing `runMailOutboxPass` with a `20_000 ms` invocation budget.
3. **SMTP Reliability (`backend/src/infrastructure/mail/smtp-transport.ts`):**
   - Resolves `SMTP_HOST` via `dns.promises.lookup(..., { family: 4 })` while preserving TLS `servername` SNI and `rejectUnauthorized: true` (`TLSv1.2+`), eliminating `EDNS` timeouts.
   - Enforces implicit TLS on `465`, `requireTLS: true` on non-`465` ports, port `25` rejection in production, bounded timeouts, and socket teardown (`uncertainDelivery: true`).
