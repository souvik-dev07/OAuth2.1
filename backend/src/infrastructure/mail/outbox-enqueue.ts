import crypto from "node:crypto";
import { getDb } from "../database/mongo";
import { config } from "../../config";
import {
  computeEmailLookup,
  decryptMailPayload,
  encryptMailPayload,
  normalizeRegistrationEmail,
} from "../../modules/authentication/registration/registration-crypto";
import {
  deliverToTestSink,
  isMailWorkerAutoDispatchEnabled,
  renderOutboxEmail,
} from "./mail-test-sink";
import { notifyMailQueueIfConfigured } from "./sqs-notifier";
import type { EmailMessage } from "./types";

/**
 * Enqueues a transactional email (password reset, email change, verification) into the
 * encrypted MongoDB mail_outbox without executing SMTP on the HTTP request path.
 */
export async function enqueueTransactionalEmail(
  msg: Omit<EmailMessage, "from"> & { from?: string },
  opts?: { idempotencyKey?: string; deadlineMs?: number; operationId?: string }
): Promise<{ jobId: string }> {
  const jobId = crypto.randomUUID();
  const idempotencyKey = opts?.idempotencyKey || `tx:${jobId}`;
  const now = new Date();
  const deadline = new Date(opts?.deadlineMs ?? Date.now() + 15 * 60 * 1000);

  if (config.env === "test" && config.identity.mailTransport === "test_sink") {
    const fullMsg: EmailMessage = { ...msg, from: msg.from || config.identity.mailFrom };
    await deliverToTestSink(fullMsg, idempotencyKey, 5000);
    return { jobId };
  }

  const normalized = normalizeRegistrationEmail(msg.to) || msg.to.trim().toLowerCase();
  const emailLookup = computeEmailLookup(normalized);
  const encryptedPayload = encryptMailPayload(
    {
      email: normalized,
      code: "",
      purpose: msg.purpose,
      templateVersion: msg.templateVersion,
      requestContext: msg.subject,
      expiresMinutes: 15,
      subject: msg.subject,
      text: msg.text,
      html: msg.html,
    },
    { jobId, generation: 1, purpose: msg.purpose }
  );

  const database = await getDb();
  await database.collection("mail_outbox").insertOne({
    jobId,
    operationId: opts?.operationId || jobId,
    idempotencyKey,
    purpose: msg.purpose,
    templateVersion: msg.templateVersion,
    emailLookup,
    encryptedPayload,
    intentId: null,
    generation: 1,
    deadline,
    status: "queued",
    attemptCount: 0,
    fence: 0,
    nextAttemptAt: now,
    createdAt: now,
    updatedAt: now,
  });

  void notifyMailQueueIfConfigured(jobId).catch(() => false);
  return { jobId };
}

/**
 * In NODE_ENV=test with test_sink transport, drains queued test_sink outbox jobs
 * without pulling Nodemailer into the API bundle.
 * In all live transports (approved_smtp, signed_webhook, ses), HTTP handlers never execute mail I/O.
 */
export async function dispatchQueuedMailAfterCommit(jobId?: string): Promise<void> {
  if (config.env === "test" && config.identity.mailTransport === "test_sink" && isMailWorkerAutoDispatchEnabled()) {
    const database = await getDb();
    const outboxCol = database.collection("mail_outbox");
    const now = new Date();
    const leaseOwner = crypto.randomUUID();
    for (let i = 0; i < 5; i++) {
      const claimed = await outboxCol.findOneAndUpdate(
        { status: "queued", nextAttemptAt: { $lte: now } },
        { $set: { status: "sending", leaseOwner, leaseExpiry: new Date(now.getTime() + 30_000), updatedAt: now }, $inc: { fence: 1 } },
        { sort: { nextAttemptAt: 1, createdAt: 1 }, returnDocument: "after" }
      );
      const job = claimed && (claimed.value !== undefined ? claimed.value : claimed);
      if (!job) break;
      const suppressed = await database.collection("mail_suppressions").findOne({ emailLookup: job.emailLookup, active: true });
      if (suppressed || !job.encryptedPayload) {
        await outboxCol.updateOne(
          { jobId: job.jobId, leaseOwner, fence: job.fence, status: "sending" },
          { $set: { status: "discarded", dropReason: suppressed ? "recipient_suppressed" : "missing_payload", updatedAt: new Date() }, $unset: { encryptedPayload: "" } }
        );
        continue;
      }
      const plaintext = decryptMailPayload(job.encryptedPayload, { jobId: job.jobId, generation: job.generation, purpose: job.purpose });
      const message = renderOutboxEmail(plaintext);
      const { providerMessageId } = await deliverToTestSink(message, job.idempotencyKey, 5000);
      await outboxCol.updateOne(
        { jobId: job.jobId, leaseOwner, fence: job.fence, status: "sending" },
        {
          $set: { status: "sent", providerMessageId, attemptCount: (job.attemptCount ?? 0) + 1, sentAt: new Date(), updatedAt: new Date() },
          $unset: { encryptedPayload: "", leaseOwner: "", leaseExpiry: "" },
        }
      );
    }
    return;
  }

  if (jobId) {
    void notifyMailQueueIfConfigured(jobId).catch(() => false);
  }
}
