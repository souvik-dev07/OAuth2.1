import crypto from "node:crypto";
import { getDb } from "../database/mongo";
import { config } from "../../config";
import { decryptMailPayload } from "../../modules/authentication/registration/registration-crypto";
import { isGlobalMailBudgetAvailable } from "../../modules/authentication/registration/registration-budgets";
import { PROVIDER_TIMEOUT_MS, type EmailMessage, type EmailSender } from "./types";
import { smtpSender } from "./smtp-transport";
import { webhookSender } from "./webhook-transport";
import {
  clearTestMailSink,
  deliverToTestSink,
  getTestMailSinkMessages,
  isMailWorkerAutoDispatchEnabled,
  recordEmailChangeMailForTesting,
  recordPasswordResetMailForTesting,
  renderOutboxEmail,
  setMailWorkerAutoDispatchForTesting,
} from "./mail-test-sink";

export type { EmailMessage, EmailSender };
export {
  clearTestMailSink,
  getTestMailSinkMessages,
  isMailWorkerAutoDispatchEnabled,
  recordEmailChangeMailForTesting,
  recordPasswordResetMailForTesting,
  setMailWorkerAutoDispatchForTesting,
};

const MAX_DELIVERY_ATTEMPTS = 3;
const LEASE_DURATION_MS = 30_000;
let transportOverride: EmailSender | null = null;

export function setTestMailTransportOverride(sender: EmailSender | null): void {
  transportOverride = sender;
}

const defaultSender: EmailSender = {
  async send(message, idempotencyKey, deadlineMs) {
    const remaining = deadlineMs - Date.now();
    if (remaining <= 0) {
      const e: any = new Error("Deadline exceeded before transport send");
      e.permanent = true;
      e.category = "deadline_expired";
      throw e;
    }
    const timeoutMs = Math.min(PROVIDER_TIMEOUT_MS, remaining);
    const transport = config.identity.mailTransport;

    if (transport === "test_sink") {
      return deliverToTestSink(message, idempotencyKey, timeoutMs);
    }
    if (transport === "approved_smtp") {
      return smtpSender.send(message, idempotencyKey, deadlineMs);
    }
    return webhookSender.send(message, idempotencyKey, deadlineMs);
  },
};

export async function sendTransactionalEmail(
  msg: Omit<EmailMessage, "from"> & { from?: string },
  opts?: { idempotencyKey?: string; deadlineMs?: number }
): Promise<{ providerMessageId: string }> {
  const sender = transportOverride || defaultSender;
  const fullMessage: EmailMessage = {
    ...msg,
    from: msg.from || config.identity.mailFrom,
  };
  const idempotencyKey = opts?.idempotencyKey || crypto.randomUUID();
  const deadlineMs = opts?.deadlineMs ?? Date.now() + 10_000;
  return sender.send(fullMessage, idempotencyKey, deadlineMs);
}

async function discardJob(col: any, jobId: string, leaseOwner: string, fence: number, reason: string, maxTimeMS?: number): Promise<void> {
  await col.updateOne(
    { jobId, leaseOwner, fence, status: "sending" },
    { $set: { status: "discarded", dropReason: reason, updatedAt: new Date() }, $unset: { encryptedPayload: "", leaseOwner: "", leaseExpiry: "" } },
    maxTimeMS ? { maxTimeMS } : undefined
  );
}

async function releaseClaimedJob(col: any, jobId: string, leaseOwner: string, fence: number): Promise<void> {
  await col.updateOne(
    { jobId, leaseOwner, fence, status: "sending" },
    { $set: { status: "queued", nextAttemptAt: new Date(), updatedAt: new Date() }, $unset: { leaseOwner: "", leaseExpiry: "" } }
  );
}

/**
 * Claims and processes a single due outbox job using monotonic lease fencing,
 * inline deadline checks, suppression checks, and expiry-aware bounded retries.
 */
export async function processNextMailOutboxJob(
  databaseArg?: any,
  opts?: { jobId?: string; executionDeadlineMs?: number; signal?: AbortSignal }
): Promise<boolean> {
  if (opts?.signal?.aborted) return false;
  if (opts?.executionDeadlineMs !== undefined && Date.now() >= opts.executionDeadlineMs) {
    return false;
  }

  const database = databaseArg || await getDb();
  const outboxCol = database.collection("mail_outbox");
  const now = new Date();
  const leaseOwner = crypto.randomUUID();
  const getDbBudgetMs = () =>
    opts?.executionDeadlineMs !== undefined
      ? Math.max(50, Math.min(5000, opts.executionDeadlineMs - Date.now()))
      : undefined;

  const dueFilter: Record<string, any> = {
    $or: [
      { status: "queued", nextAttemptAt: { $lte: now } },
      { status: "sending", leaseExpiry: { $lt: now } },
    ],
  };
  if (opts?.jobId) {
    dueFilter.jobId = opts.jobId;
  }

  const claimed = await outboxCol.findOneAndUpdate(
    dueFilter,
    {
      $set: { status: "sending", leaseOwner, leaseExpiry: new Date(now.getTime() + LEASE_DURATION_MS), updatedAt: now },
      $inc: { fence: 1 },
    },
    { sort: { nextAttemptAt: 1, createdAt: 1 }, returnDocument: "after", ...(getDbBudgetMs() ? { maxTimeMS: getDbBudgetMs() } : {}) }
  );
  const job = claimed && (claimed.value !== undefined ? claimed.value : claimed);
  if (!job) return false;

  const fence = job.fence as number;
  const jobDeadlineMs = new Date(job.deadline).getTime();
  if (jobDeadlineMs <= Date.now()) {
    await discardJob(outboxCol, job.jobId, leaseOwner, fence, "deadline_expired", getDbBudgetMs());
    return true;
  }

  if (opts?.signal?.aborted || (opts?.executionDeadlineMs !== undefined && Date.now() >= opts.executionDeadlineMs)) {
    await releaseClaimedJob(outboxCol, job.jobId, leaseOwner, fence);
    return false;
  }

  const isRegistration = job.purpose === "registration" && Boolean(job.intentId);
  const dbBudget = getDbBudgetMs();
  const [intent, suppression, globalOk] = await Promise.all([
    isRegistration ? database.collection("registration_intents").findOne({ intentId: job.intentId }, dbBudget ? { maxTimeMS: dbBudget } : undefined) : Promise.resolve(null),
    database.collection("mail_suppressions").findOne({ emailLookup: job.emailLookup, active: true }, dbBudget ? { maxTimeMS: dbBudget } : undefined),
    isGlobalMailBudgetAvailable(database),
  ]);

  const otpExpiresAtMs = isRegistration && intent?.otpExpiresAt ? new Date(intent.otpExpiresAt).getTime() : Infinity;
  if (isRegistration && (!intent || intent.status !== "pending" || intent.generation !== job.generation || otpExpiresAtMs <= Date.now())) {
    await discardJob(outboxCol, job.jobId, leaseOwner, fence, "superseded_or_expired_intent", getDbBudgetMs());
    return true;
  }
  if (suppression) {
    await discardJob(outboxCol, job.jobId, leaseOwner, fence, "recipient_suppressed", getDbBudgetMs());
    return true;
  }
  if (!globalOk) {
    await discardJob(outboxCol, job.jobId, leaseOwner, fence, "global_daily_cap", getDbBudgetMs());
    return true;
  }
  if (!job.encryptedPayload) {
    await discardJob(outboxCol, job.jobId, leaseOwner, fence, "missing_payload", getDbBudgetMs());
    return true;
  }

  if (opts?.signal?.aborted || (opts?.executionDeadlineMs !== undefined && Date.now() >= opts.executionDeadlineMs)) {
    await releaseClaimedJob(outboxCol, job.jobId, leaseOwner, fence);
    return false;
  }

  const effectiveJobDeadlineMs = Math.min(jobDeadlineMs, otpExpiresAtMs);
  const sendDeadlineMs = opts?.executionDeadlineMs !== undefined
    ? Math.min(effectiveJobDeadlineMs, opts.executionDeadlineMs)
    : effectiveJobDeadlineMs;

  const plaintext = decryptMailPayload(job.encryptedPayload, { jobId: job.jobId, generation: job.generation, purpose: job.purpose });
  const message = renderOutboxEmail(plaintext);
  const sender = transportOverride || defaultSender;
  const attemptsDone = (job.attemptCount ?? 0) + 1;

  try {
    const { providerMessageId } = await sender.send(message, job.idempotencyKey, sendDeadlineMs);
    await outboxCol.updateOne(
      { jobId: job.jobId, leaseOwner, fence, status: "sending" },
      {
        $set: { status: "sent", providerMessageId, attemptCount: attemptsDone, sentAt: new Date(), updatedAt: new Date() },
        $unset: { encryptedPayload: "", leaseOwner: "", leaseExpiry: "" },
      }
    );
  } catch (err: any) {
    const remainingJobMs = effectiveJobDeadlineMs - Date.now();
    const isTransient = err?.permanent !== true && (err?.transient === true || err?.name === "TimeoutError" || err?.name === "AbortError" || err instanceof TypeError);
    const canRetry = isTransient && attemptsDone < MAX_DELIVERY_ATTEMPTS && remainingJobMs > 100;
    if (canRetry) {
      const rawBackoff = Math.min(5000, 150 * (2 ** (attemptsDone - 1)) + crypto.randomInt(0, 100));
      const backoffMs = Math.min(Math.max(10, remainingJobMs - 50), rawBackoff);
      await outboxCol.updateOne(
        { jobId: job.jobId, leaseOwner, fence, status: "sending" },
        {
          $set: {
            status: "queued",
            attemptCount: attemptsDone,
            nextAttemptAt: new Date(Date.now() + backoffMs),
            lastErrorCategory: String(err?.category || "transient_error").slice(0, 64),
            uncertainDelivery: Boolean(err?.uncertainDelivery),
            updatedAt: new Date(),
          },
          $unset: { leaseOwner: "", leaseExpiry: "" },
        }
      );
    } else if (isRegistration && otpExpiresAtMs <= Date.now()) {
      await discardJob(outboxCol, job.jobId, leaseOwner, fence, "superseded_or_expired_intent");
    } else {
      await outboxCol.updateOne(
        { jobId: job.jobId, leaseOwner, fence, status: "sending" },
        {
          $set: {
            status: "dead_letter",
            attemptCount: attemptsDone,
            errorCategory: String(err?.category || (err?.permanent ? "permanent_error" : "attempts_or_deadline_exhausted")).slice(0, 64),
            failedAt: new Date(),
            updatedAt: new Date(),
          },
          $unset: { encryptedPayload: "", leaseOwner: "", leaseExpiry: "" },
        }
      );
    }
  }
  return true;
}

export async function runMailOutboxPass(
  maxJobs = 10,
  opts?: { maxDurationMs?: number; jobId?: string; signal?: AbortSignal }
): Promise<number> {
  const startedAt = Date.now();
  const maxDurationMs = opts?.maxDurationMs ?? 20_000;
  const executionDeadlineMs = startedAt + maxDurationMs;
  if (opts?.signal?.aborted || maxDurationMs <= 0 || Date.now() >= executionDeadlineMs) {
    return 0;
  }

  const database = await getDb();
  let count = 0;
  for (let i = 0; i < maxJobs; i++) {
    if (opts?.signal?.aborted || Date.now() >= executionDeadlineMs) {
      break;
    }
    const processed = await processNextMailOutboxJob(database, {
      jobId: opts?.jobId && i === 0 ? opts.jobId : undefined,
      executionDeadlineMs,
      signal: opts?.signal,
    });
    if (!processed) break;
    count++;
  }
  return count;
}
