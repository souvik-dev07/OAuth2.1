import crypto from "node:crypto";
import { getDb } from "../../../infrastructure/database/mongo";

export const CRITICAL_AUTH_EVENT_TYPES = new Set([
  "account_lockout",
  "device_risk_high",
  "suspicious_login_challenge",
  "credential_compromise_lockdown",
  "password_reset",
  "recovery_code_verify",
  "two_factor_verify",
]);

export interface AuditOutboxEntry {
  eventId: string;
  targetCollection: "auth_events" | "admin_audit";
  doc: Record<string, unknown>;
  status: "pending" | "dead_letter";
  attempts: number;
  nextAttemptAt: Date;
  createdAt: Date;
  lastError?: string;
}

const MAX_MEMORY_OUTBOX = 1000;
const MAX_OUTBOX_ATTEMPTS = 10;
const memoryOutbox: AuditOutboxEntry[] = [];
const outboxStats = {
  queuedToDb: 0,
  queuedToMemory: 0,
  flushed: 0,
  droppedFromMemory: 0,
  deadLettered: 0,
};

export function isCriticalAuthEvent(event: { eventType?: string; outcome?: string }): boolean {
  if (event.eventType && CRITICAL_AUTH_EVENT_TYPES.has(event.eventType)) {
    return true;
  }
  return event.eventType === "oauth_token" && event.outcome === "denied";
}

export function getAuditOutboxStats() {
  return {
    ...outboxStats,
    memoryQueueLength: memoryOutbox.length,
  };
}

export function resetAuditOutboxForTest(): void {
  memoryOutbox.length = 0;
  outboxStats.queuedToDb = 0;
  outboxStats.queuedToMemory = 0;
  outboxStats.flushed = 0;
  outboxStats.droppedFromMemory = 0;
  outboxStats.deadLettered = 0;
}

function enqueueMemoryOutbox(entry: AuditOutboxEntry): void {
  if (memoryOutbox.length >= MAX_MEMORY_OUTBOX) {
    memoryOutbox.shift();
    outboxStats.droppedFromMemory += 1;
    console.error(
      `[AUDIT_CRITICAL_OUTBOX_DROP] In-memory audit outbox full (${MAX_MEMORY_OUTBOX}); dropped oldest event`
    );
  }
  memoryOutbox.push(entry);
  outboxStats.queuedToMemory += 1;
}

async function upsertIdempotentAudit(
  database: any,
  targetCollection: "auth_events" | "admin_audit",
  eventId: string,
  doc: Record<string, unknown>
): Promise<void> {
  await database.collection(targetCollection).updateOne(
    { eventId },
    { $setOnInsert: { ...doc, eventId } },
    { upsert: true }
  );
}

export async function writeCriticalAuditEvent(
  targetCollection: "auth_events" | "admin_audit",
  doc: Record<string, unknown>,
  opts?: { simulateFailure?: boolean; database?: any }
): Promise<{ delivered: boolean; queued: boolean; eventId: string }> {
  const eventId = typeof doc.eventId === "string" && doc.eventId ? doc.eventId : crypto.randomUUID();
  const payload = { ...doc, eventId };

  try {
    if (opts?.simulateFailure) {
      throw new Error("Simulated critical audit store failure");
    }
    const db = opts?.database ?? (await getDb());
    await upsertIdempotentAudit(db, targetCollection, eventId, payload);
    return { delivered: true, queued: false, eventId };
  } catch (primaryErr: any) {
    const errMsg = primaryErr?.message || String(primaryErr);
    const entry: AuditOutboxEntry = {
      eventId,
      targetCollection,
      doc: payload,
      status: "pending",
      attempts: 1,
      nextAttemptAt: new Date(Date.now() + 1000),
      createdAt: new Date(),
      lastError: errMsg,
    };

    try {
      if (opts?.simulateFailure) {
        throw primaryErr;
      }
      const db = opts?.database ?? (await getDb());
      await db.collection("audit_outbox").updateOne(
        { eventId },
        { $setOnInsert: entry },
        { upsert: true }
      );
      outboxStats.queuedToDb += 1;
      console.warn(`[AUDIT_OUTBOX] Primary write failed; queued ${eventId} to audit_outbox: ${errMsg}`);
      return { delivered: false, queued: true, eventId };
    } catch {
      enqueueMemoryOutbox(entry);
      console.error(`[AUDIT_OUTBOX] MongoDB unreachable; buffered critical event ${eventId} in memory: ${errMsg}`);
      return { delivered: false, queued: true, eventId };
    }
  }
}

export async function flushAuditOutbox(database?: any, batchSize = 50): Promise<number> {
  const db = database ?? (await getDb());
  let flushedCount = 0;

  // 1. Drain in-memory buffer first
  while (memoryOutbox.length > 0) {
    const entry = memoryOutbox[0];
    try {
      await upsertIdempotentAudit(db, entry.targetCollection, entry.eventId, entry.doc);
      memoryOutbox.shift();
      outboxStats.flushed += 1;
      flushedCount += 1;
    } catch {
      break;
    }
  }

  // 2. Drain durable audit_outbox collection
  const now = new Date();
  const pending = await db
    .collection("audit_outbox")
    .find({ status: "pending", nextAttemptAt: { $lte: now } })
    .sort({ createdAt: 1 })
    .limit(batchSize)
    .toArray();

  for (const item of pending) {
    try {
      await upsertIdempotentAudit(db, item.targetCollection, item.eventId, item.doc);
      await db.collection("audit_outbox").deleteOne({ _id: item._id });
      outboxStats.flushed += 1;
      flushedCount += 1;
    } catch (err: any) {
      const nextAttempts = (item.attempts || 0) + 1;
      const isDead = nextAttempts >= MAX_OUTBOX_ATTEMPTS;
      if (isDead) outboxStats.deadLettered += 1;
      const backoffMs = Math.min(60_000, 1000 * Math.pow(2, nextAttempts));
      await db.collection("audit_outbox").updateOne(
        { _id: item._id },
        {
          $set: {
            status: isDead ? "dead_letter" : "pending",
            attempts: nextAttempts,
            nextAttemptAt: new Date(Date.now() + backoffMs),
            lastError: err?.message || String(err),
          },
        }
      );
    }
  }

  return flushedCount;
}
