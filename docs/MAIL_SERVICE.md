# V2 email verification and delivery service

**Status:** Implemented & locally qualified (`approved_smtp` via Nodemailer in independent worker, `signed_webhook`, `test_sink`, durable encrypted MongoDB outbox, optional AWS SQS + EventBridge reconciliation). Updated 2026-12-11.  
See [0009-async-mail-architecture.md](specs/0009-async-mail-architecture.md) and [PORTABILITY.md](PORTABILITY.md) for architecture and portability details.

## 1. Implementation Modules (`backend/src/infrastructure/mail/` & `entrypoints/`)

- `types.ts`: Shared `EmailMessage`, `EmailSender`, and `PROVIDER_TIMEOUT_MS` (`5000 ms`).
- `outbox-enqueue.ts` & `sqs-notifier.ts`: API side outbox writer (`enqueueTransactionalEmail`, `dispatchQueuedMailAfterCommit`) and pure `node:crypto` SigV4 SQS wake up notifier (`MAIL_QUEUE_URL` optional). Keeps `nodemailer` and `@aws-sdk/client-sqs` completely out of the API bundle (`dist/index.cjs` `5.1mb`).
- `smtp-transport.ts`: Native Nodemailer `approved_smtp` adapter using OS `dns.promises.lookup(..., { family: 4 })` with TLS `servername` SNI (fixing `EDNS` timeouts), implicit TLS on `465`, mandatory `requireTLS: true` on non-`465` ports, strict `rejectUnauthorized: true` (`TLSv1.2+`), port `25` rejection, bounded timeouts, socket teardown on timeout (`uncertainDelivery: true`), and permanent (`535`/`5xx`) vs transient (`4xx`/network) classification.
- `webhook-transport.ts`: HMAC-SHA256 `signed_webhook` / `ses` HTTP adapter.
- `mail-service.ts`: Durable `mail_outbox` worker (`processNextMailOutboxJob`, `runMailOutboxPass` with `20_000 ms` invocation budget) shared by both workers.
- `entrypoints/mail-worker.ts` & `workers/mail.ts`: Independent self hosted Node.js mail worker (`dist/mail-worker.cjs`, `2.5mb`, zero AWS credentials required).
- `entrypoints/mail-lambda.ts`: Optional AWS SQS + DLQ + EventBridge `rate(1 minute)` reconciliation Lambda (`dist/mail-lambda/index.cjs`, `2.5mb`).

## 1. Boundary and deployment choice

The IdP generates intent/code/proof and decides who may receive mail. The mail service only delivers an approved purpose/template to an approved recipient. Provider acceptance, click tracking and delivery callbacks cannot mark an account verified or complete MFA.

Provider-neutral `EmailSender.send(message, idempotencyKey, deadline)` adapter. AWS SES is the reference cloud transport; SMTP-compatible provider is a self-host option with the same deadlines/budgets. Local development uses a test sink bound to loopback, never a production provider by default. Do not log codes to stdout as a development shortcut that can reach production.

```mermaid
flowchart TD
    API["Identity operation"] --> Budget{"Distributed send budget"}
    Budget -->|"Denied"| Limit["Generic bounded response"]
    Budget -->|"Reserved"| Outbox["Encrypted durable outbox"]
    Outbox --> Worker["Leased mail worker"]
    Worker --> Current{"Generation and deadline valid?"}
    Current -->|"No"| Drop["Suppress and remove payload"]
    Current -->|"Yes"| Provider["SES or approved transport"]
    Provider --> Events["Authenticated delivery events"]
    Events --> Suppress["Bounce and complaint suppression"]
```

## 2. Message purposes and templates

| Purpose | Required content | Security rule |
|---|---|---|
| Registration verification | Code, expiry, request context, ignore-if-not-you notice | No password/account created yet; never include code in URL |
| Contact change | New-address code, old-address notification | Old contact remains until verified commit |
| Password reset | One-use HTTPS reset link with fixed IdP host | No GET mutation, no redirect from user input |
| Admin/private invitation | Registered app name, intended role, expiring invitation | Claim requires mailbox proof/account auth; no temporary password mail |
| New session/risk notification | Coarse time/browser and safe review link | No accusation from a fingerprint change alone |
| MFA/recovery/password change | Security event and safe review link | Email cannot disable TOTP or grant admin authority |
| Export ready | Owner-authenticated dashboard link | No attachment/public data URL |
| Deletion accepted/status | Scope and irreversible/pending state | Notify before suppressing jobs; no recovery token that resurrects deleted identity |

Templates are versioned, text+HTML, escaped and accessible. Sender/subject are fixed per purpose. No user-supplied headers or raw HTML. URLs are built from typed issuer/UI configuration with an allowlist. Do not fetch arbitrary avatar/template assets on send.

## 3. Encrypted outbox and worker algorithm

Record `jobId`, `operationId`, template/purpose/version, recipient lookup key, encrypted short-lived recipient+payload, intent/generation if applicable, deadline, status, attemptCount, leaseOwner/fence/leaseExpiry and providerMessageId. Encrypt pre-account payloads using a dedicated short-lived mail/intent key domain, not a nonexistent account DEK. Keep those keys separate from OTP verifier keys.

1. Identity operation atomically reserves budgets and writes outbox with intent/action state. Duplicate browser requests use one idempotency key. A budget-store failure denies sensitive send work; no worker bypass.
2. Worker conditionally claims a lease, checks deadline, generation, suppression/deletion state and global send ceiling before decrypt/send. A stale worker cannot ack/retry after losing its fence.
3. Provider request has a 5-second timeout and a job deadline no later than code expiry. Retries: at most three attempts, exponential backoff with jitter, only while usable lifetime remains. Rate limits/known pre-acceptance transient failures may retry; permanent validation/suppression errors do not.
4. A network timeout may have occurred after provider acceptance. Prefer provider idempotency; otherwise bounded retry can deliver duplicate copies of the same current code. Do not mint a new code or refund budgets because delivery is uncertain. Exactly-once mail delivery is not promised.
5. On send acceptance remove OTP/reset payload content as soon as no longer required for bounded retries; keep minimized operational metadata. Late outbox jobs for superseded codes are discarded. Dead letters contain encrypted references and error category, never plaintext codes.

## 4. Transport and callback security

Current `EMAIL_DELIVERY_WEBHOOK_URL` must be server-configured HTTPS without loopback in production, time-bounded, and checked for non-2xx errors. V2 transport adds authenticated service requests: mTLS or a dedicated signing secret, timestamp, nonce, body digest and replay window. Headers/secrets live in typed backend configuration and deployment secrets, never frontend variables.

Callback events verify provider signature using its official SDK, event timestamp/issuer and event ID replay cache. Validate expected message IDs/purpose and cap body size. A callback cannot choose arbitrary user IDs, redirect URIs or verification state. Hard bounce/complaint triggers a durable recipient suppression record; never leak suppression/existence to anonymous callers.

Reference sender DNS: DKIM signing, SPF for authorized sending, and DMARC alignment/policy. Verify sender domain, production provider access and complaint handling before opening signup. Reference: [SES DMARC guidance](https://docs.aws.amazon.com/ses/latest/dg/send-email-authentication-dmarc.html).

## 5. Limits, outages and observability

Default mailbox budgets: cooldown 60 seconds, three sends/15 minutes, ten/day across intents and purposes where appropriate; verification guesses also have an aggregate budget. Add source IP/prefix/browser and deployment-global budgets from [ABUSE_DEFENSE.md](ABUSE_DEFENSE.md). Risk signals cannot bypass or solely trigger mail.

If queue/provider is unavailable: do not create accounts, do not call verification successful, return generic delivery-unavailable/retry state within the privacy contract. Existing sign-ins not requiring email should continue if their own security dependencies work. Isolate the queue so mail outage does not consume all web workers.

Measure queue age, intent deadline misses, send acceptance/delivery/bounce rates, per-purpose costs, throttles and dead-letter counts. Logs use random job/request IDs and purpose/error category only. An operator diagnostic cannot return recipient or token to an ordinary admin.

Test with a real local sink and controlled provider sandbox: wrong/replayed code, resend generation ordering, queue outage before/after commit, worker crash after send, timeout uncertainty, duplicate callbacks, forged callback signature, suppression, expiry before send, deletion cancellation and mailbox-flood budgets. Live mailbox delivery is separate evidence from an HTTP transport mock.

## Final Async Mail Hardening (2026-12-11)

- `runMailOutboxPass` enforces `executionDeadlineMs` before claiming any job (`maxDurationMs <= 0` processes `0` jobs), bounds MongoDB `maxTimeMS` and DNS lookups (60s IPv4 cache, `PROVIDER_TIMEOUT_MS = 10_000`), and clamps retries strictly before `min(job.deadline, intent.otpExpiresAt)`.
- `outbox-enqueue.ts` dispatches `notifyMailQueueIfConfigured` without blocking HTTP handlers (`0 ms` SQS wait); `template.yaml` sets `VisibilityTimeout: 180` and `ScalingConfig.MaximumConcurrency: 2`.
- Self-hosted Gmail SMTP (`smtp.gmail.com:465`) accepted registration OTP (`8,138.6 ms`), password reset (`5,328.6 ms`), and email change (`2,127.2 ms`) without AWS credentials; `/api/identity/registration/start` with SMTP blackholed (`192.0.2.1`) measured `p50: 19.4 ms`, `p95: 43 ms` (`n = 10`, all `HTTP 202`).

## Extensible Email Provider Registry & Resend Adapter

- `backend/src/infrastructure/mail/provider-registry.ts` isolates provider selection from `mail-service.ts`, registering `test_sink`, `approved_smtp` (Nodemailer), `signed_webhook`, and `resend` (`backend/src/infrastructure/mail/resend-transport.ts`, native `fetch` with `RESEND_API_KEY` and `Idempotency-Key`, rejecting malformed HTTP 200 JSON/missing `id` as `resend_malformed_response` with `uncertainDelivery: true`).
- Unsupported providers (such as unimplemented `ses` or unknown names) fail closed with `permanent: true, category: "mail_provider_unsupported"` and are validated at worker startup via `validateRegisteredMailProvider` in `mail-worker.ts` and `mail-lambda.ts`. `SWYRA_PROCESS_ROLE=api` in `template.yaml` restricts `SMTP_*` and `RESEND_API_KEY` credentials exclusively to `MailWorkerFunction`.
- **Implementing a custom provider:** Create an independent module implementing `EmailSender` from `backend/src/infrastructure/mail/types.ts` (`send(message, idempotencyKey, deadlineMs)` returning `{ providerMessageId }`, honoring `deadlineMs` and tagging transient vs. permanent errors), register it at worker startup via `registerMailProvider("my_provider", mySender)` before `validateRegisteredMailProvider` / `startMailWorker` executes, and set `IDENTITY_MAIL_TRANSPORT=my_provider` (validated as `[a-z0-9_]+` in `envSchema`). Keep custom provider imports in worker entrypoints (`mail-worker.ts`, `mail-lambda.ts`) so `dist/index.cjs` remains free of mail provider SDKs.
