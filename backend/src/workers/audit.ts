import { getDb } from "../infrastructure/database/mongo";
import { consumeAuditSqsBatch, flushAuditOutbox, flushTelemetryBatch } from "../modules/admin/logs/audit-outbox";
import { flushDirectTelemetryToArchive } from "../modules/admin/logs/audit-direct-telemetry";
import type { ArchiveObjectStore, AuditRetentionPolicy } from "../modules/admin/logs/audit-archive";

export interface AuditWorkerHandle {
  stop: () => Promise<void>;
}

export function startAuditWorker(opts?: {
  pollIntervalMs?: number;
  batchSize?: number;
  stopTimeoutMs?: number;
  onError?: (err: unknown) => void;
  archivePass?: () => Promise<number>;
  directArchiveStore?: ArchiveObjectStore;
  directArchivePolicy?: AuditRetentionPolicy;
}): AuditWorkerHandle {
  const pollIntervalMs = Math.max(200, opts?.pollIntervalMs ?? 2000);
  const batchSize = Math.max(1, opts?.batchSize ?? 50);
  const stopTimeoutMs = Math.max(200, opts?.stopTimeoutMs ?? 5000);

  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let inFlight: Promise<void> | null = null;

  const runPass = async () => {
    const flushedOutbox = await flushAuditOutbox(undefined, batchSize);
    const flushedTelemetry = await flushTelemetryBatch(undefined, batchSize);
    let directArchived = 0;
    if (opts?.directArchiveStore && opts?.directArchivePolicy) {
      const db = await getDb();
      const res = await flushDirectTelemetryToArchive(db, opts.directArchiveStore, opts.directArchivePolicy, {
        maxBatch: batchSize,
      });
      directArchived = res.archivedCount;
    }
    let sqsProcessed = 0;
    const queueUrl = (process.env.AUDIT_QUEUE_URL || "").trim();
    if (queueUrl) {
      const db = await getDb();
      const sqsRes = await consumeAuditSqsBatch(db, queueUrl, { maxMessages: Math.min(10, batchSize) });
      sqsProcessed = sqsRes.processed;
    }
    if (opts?.archivePass) {
      await opts.archivePass();
    }
    return flushedOutbox + flushedTelemetry + directArchived + sqsProcessed;
  };

  const tick = async () => {
    if (stopped) return;
    try {
      const processed = await runPass();
      if (!stopped) {
        const delay = processed >= batchSize ? 50 : pollIntervalMs;
        timer = setTimeout(() => {
          inFlight = tick();
        }, delay);
      }
    } catch (err) {
      opts?.onError?.(err);
      if (!stopped) {
        timer = setTimeout(() => {
          inFlight = tick();
        }, Math.min(10_000, pollIntervalMs * 2));
      }
    }
  };

  inFlight = tick();

  return {
    async stop() {
      stopped = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (inFlight) {
        let stopTimer: ReturnType<typeof setTimeout> | null = null;
        await Promise.race([
          inFlight.catch(() => {}),
          new Promise<void>((resolve) => {
            stopTimer = setTimeout(resolve, stopTimeoutMs);
          }),
        ]);
        if (stopTimer) clearTimeout(stopTimer);
      }
      await runPass().catch(() => {});
    },
  };
}
