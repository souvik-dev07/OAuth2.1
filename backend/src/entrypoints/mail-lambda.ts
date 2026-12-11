import { config } from "../config";
import { getDb } from "../infrastructure/database/mongo";
import { processNextMailOutboxJob, runMailOutboxPass } from "../infrastructure/mail/mail-service";
import { validateRegisteredMailProvider } from "../infrastructure/mail/provider-registry";

export async function handler(event: any) {
  validateRegisteredMailProvider(config.identity.mailTransport);
  const startedAt = Date.now();
  const maxDurationMs = 20_000;
  const executionDeadlineMs = startedAt + maxDurationMs;

  if (Array.isArray(event?.Records) && event.Records.length > 0) {
    const db = await getDb();
    const batchItemFailures: Array<{ itemIdentifier: string }> = [];

    for (const record of event.Records) {
      if (Date.now() >= executionDeadlineMs) {
        if (record?.messageId) batchItemFailures.push({ itemIdentifier: String(record.messageId) });
        continue;
      }
      try {
        const parsed = typeof record?.body === "string" ? JSON.parse(record.body) : record?.body;
        const jobId = typeof parsed?.jobId === "string" ? parsed.jobId : undefined;
        if (jobId) {
          await processNextMailOutboxJob(db, { jobId, executionDeadlineMs });
          const doc = await db.collection("mail_outbox").findOne({ jobId }, { projection: { status: 1 } });
          if (doc && (doc.status === "queued" || doc.status === "sending")) {
            batchItemFailures.push({ itemIdentifier: String(record.messageId) });
          }
        }
      } catch {
        if (record?.messageId) batchItemFailures.push({ itemIdentifier: String(record.messageId) });
      }
    }
    return { batchItemFailures };
  }

  // Scheduled EventBridge reconciliation pass for failed SQS publishes or expired leases
  const processed = await runMailOutboxPass(5, { maxDurationMs });
  return { reconciled: processed };
}
