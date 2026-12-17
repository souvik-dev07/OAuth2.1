import crypto from "node:crypto";
import { getDb } from "../../../infrastructure/database/mongo";
import {
  appendAuditWal,
  clearAuditWal,
  drainAuditWalAtomically,
  isEphemeralLambdaRuntime,
  redactUserInAuditWal,
} from "./audit-wal";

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
  _id?: any;
  eventId: string;
  targetCollection: "auth_events" | "admin_audit";
  doc: Record<string, unknown>;
  status: "pending" | "dead_letter";
  attempts: number;
  fence: number;
  leaseOwner?: string;
  leaseExpiry?: Date;
  nextAttemptAt: Date;
  createdAt: Date;
  lastError?: string;
}

const MAX_MEMORY_OUTBOX = 1000;
const MAX_TELEMETRY_BUFFER = 2000;
const MAX_OUTBOX_ATTEMPTS = 10;
const OUTBOX_LEASE_MS = 30_000;

const memoryOutbox: AuditOutboxEntry[] = [];
const telemetryBuffer: Array<Record<string, unknown>> = [];

const outboxStats = {
  queuedToDb: 0,
  queuedToSqs: 0,
  queuedToWal: 0,
  queuedToMemory: 0,
  flushed: 0,
  telemetryBatched: 0,
  telemetryFlushed: 0,
  telemetryDropped: 0,
  telemetryFlushFailures: 0,
  droppedFromMemory: 0,
  deadLettered: 0,
  redactedBeforeDelivery: 0,
  unrecoverableCriticalDrops: 0,
};

export function isCriticalAuthEvent(event: { eventType?: string; outcome?: string }): boolean {
  if (event.eventType && CRITICAL_AUTH_EVENT_TYPES.has(event.eventType)) return true;
  return event.eventType === "oauth_token" && event.outcome === "denied";
}

export function getAuditOutboxStats() {
  return {
    ...outboxStats,
    memoryQueueLength: memoryOutbox.length,
    telemetryBufferLength: telemetryBuffer.length,
  };
}

export function resetAuditOutboxForTest(): void {
  memoryOutbox.length = 0;
  telemetryBuffer.length = 0;
  clearAuditWal();
  outboxStats.queuedToDb = 0;
  outboxStats.queuedToSqs = 0;
  outboxStats.queuedToWal = 0;
  outboxStats.queuedToMemory = 0;
  outboxStats.flushed = 0;
  outboxStats.telemetryBatched = 0;
  outboxStats.telemetryFlushed = 0;
  outboxStats.telemetryDropped = 0;
  outboxStats.telemetryFlushFailures = 0;
  outboxStats.droppedFromMemory = 0;
  outboxStats.deadLettered = 0;
  outboxStats.redactedBeforeDelivery = 0;
  outboxStats.unrecoverableCriticalDrops = 0;
}

export function enqueueTelemetryEvent(doc: Record<string, unknown>): void {
  const eventId = typeof doc.eventId === "string" && doc.eventId ? doc.eventId : crypto.randomUUID();
  if (telemetryBuffer.length >= MAX_TELEMETRY_BUFFER) {
    telemetryBuffer.shift();
    outboxStats.telemetryDropped += 1;
  }
  telemetryBuffer.push({ ...doc, eventId });
  outboxStats.telemetryBatched += 1;
}

function scrubAuthDocPii(doc: Record<string, unknown>, now = new Date()): Record<string, unknown> {
  const { details: _omit, ...rest } = doc;
  return {
    ...rest,
    userId: null,
    targetIdentifier: null,
    ipAddress: null,
    userAgent: null,
    sessionId: null,
    redactedAt: now,
    redactedReason: "account_deleted",
  };
}

function scrubAdminDocPii(doc: Record<string, unknown>, now = new Date()): Record<string, unknown> {
  return {
    ...doc,
    actorUserId: "deleted",
    actorEmail: null,
    ipAddress: null,
    redactedAt: now,
    redactedReason: "account_deleted",
  };
}

export function redactQueuedAuditForUser(userId: string): number {
  let count = 0;
  const now = new Date();
  for (let i = 0; i < telemetryBuffer.length; i++) {
    if (telemetryBuffer[i].userId === userId) {
      telemetryBuffer[i] = scrubAuthDocPii(telemetryBuffer[i], now);
      count += 1;
    }
  }
  for (const entry of memoryOutbox) {
    if (entry.targetCollection === "auth_events" && entry.doc.userId === userId) {
      entry.doc = scrubAuthDocPii(entry.doc, now);
      count += 1;
    } else if (entry.targetCollection === "admin_audit" && entry.doc.actorUserId === userId) {
      entry.doc = scrubAdminDocPii(entry.doc, now);
      count += 1;
    }
  }
  count += redactUserInAuditWal(userId);
  return count;
}

async function redactIfAccountDeleted(
  database: any,
  targetCollection: "auth_events" | "admin_audit",
  doc: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const candidateUid =
    targetCollection === "auth_events"
      ? (typeof doc.userId === "string" && doc.userId ? doc.userId : null)
      : (typeof doc.actorUserId === "string" && doc.actorUserId !== "deleted" ? doc.actorUserId : null);
  if (!candidateUid) return doc;

  const deletionRecord = await database.collection("deletion_ledger").findOne({ userId: candidateUid });
  if (!deletionRecord) return doc;

  outboxStats.redactedBeforeDelivery += 1;
  return targetCollection === "auth_events" ? scrubAuthDocPii(doc) : scrubAdminDocPii(doc);
}

async function upsertIdempotentAudit(
  database: any,
  targetCollection: "auth_events" | "admin_audit",
  eventId: string,
  doc: Record<string, unknown>
): Promise<void> {
  const safeDoc = await redactIfAccountDeleted(database, targetCollection, doc);
  await database.collection(targetCollection).updateOne(
    { eventId },
    { $setOnInsert: { ...safeDoc, eventId } },
    { upsert: true }
  );
}

/**
 * Publishes a critical audit event to SQS (if AUDIT_QUEUE_URL is configured) using Node crypto SigV4
 * when MongoDB is unreachable (essential for stateless Lambda where /tmp is ephemeral).
 */
async function publishAuditToSqsIfConfigured(
  targetCollection: "auth_events" | "admin_audit",
  eventId: string,
  doc: Record<string, unknown>
): Promise<boolean> {
  const queueUrl = (process.env.AUDIT_QUEUE_URL || "").trim();
  const accessKeyId = process.env.AWS_ACCESS_KEY_ID || "";
  const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY || "";
  const sessionToken = process.env.AWS_SESSION_TOKEN || "";
  if (!queueUrl || !accessKeyId || !secretAccessKey) return false;

  let parsed: URL;
  try {
    parsed = new URL(queueUrl);
  } catch {
    return false;
  }

  const region = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || parsed.hostname.split(".")[1] || "ap-south-1";
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const body = new URLSearchParams({
    Action: "SendMessage",
    MessageBody: JSON.stringify({ eventId, targetCollection, doc }),
    Version: "2012-11-05",
  }).toString();

  const hmac = (k: Buffer | string, d: string) => crypto.createHmac("sha256", k).update(d, "utf8").digest();
  const sha256Hex = (d: string) => crypto.createHash("sha256").update(d, "utf8").digest("hex");
  const canonicalHeaders =
    `content-type:application/x-www-form-urlencoded\nhost:${parsed.host}\nx-amz-date:${amzDate}\n` +
    (sessionToken ? `x-amz-security-token:${sessionToken}\n` : "");
  const signedHeaders = sessionToken ? "content-type;host;x-amz-date;x-amz-security-token" : "content-type;host;x-amz-date";
  const canonicalReq = `POST\n${parsed.pathname || "/"}\n\n${canonicalHeaders}\n${signedHeaders}\n${sha256Hex(body)}`;
  const scope = `${dateStamp}/${region}/sqs/aws4_request`;
  const sts = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${sha256Hex(canonicalReq)}`;
  const sigKey = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, dateStamp), region), "sqs"), "aws4_request");
  const sig = crypto.createHmac("sha256", sigKey).update(sts, "utf8").digest("hex");

  try {
    const res = await fetch(queueUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Amz-Date": amzDate,
        ...(sessionToken ? { "X-Amz-Security-Token": sessionToken } : {}),
        Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`,
      },
      body,
      signal: AbortSignal.timeout(1500),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function flushTelemetryBatch(database?: any, maxBatch = 50): Promise<number> {
  if (telemetryBuffer.length === 0) return 0;
  const db = database ?? (await getDb());
  // Peek without removing so a database failure never loses buffered telemetry
  const batch = telemetryBuffer.slice(0, maxBatch);
  const ops = [];
  for (const item of batch) {
    const safe = await redactIfAccountDeleted(db, "auth_events", item);
    ops.push({
      updateOne: {
        filter: { eventId: safe.eventId },
        update: { $setOnInsert: safe },
        upsert: true,
      },
    });
  }
  try {
    await db.collection("auth_events").bulkWrite(ops, { ordered: false });
    telemetryBuffer.splice(0, batch.length);
    outboxStats.telemetryFlushed += ops.length;
    return ops.length;
  } catch (err) {
    outboxStats.telemetryFlushFailures += 1;
    throw err;
  }
}

export async function writeCriticalAuditEvent(
  targetCollection: "auth_events" | "admin_audit",
  doc: Record<string, unknown>,
  opts?: { simulateFailure?: boolean; database?: any }
): Promise<{ delivered: boolean; queued: boolean; durableWal?: boolean; durableQueue?: boolean; eventId: string }> {
  const eventId = typeof doc.eventId === "string" && doc.eventId ? doc.eventId : crypto.randomUUID();
  const payload = { ...doc, eventId };

  try {
    if (opts?.simulateFailure) throw new Error("Simulated critical audit store failure");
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
      fence: 0,
      nextAttemptAt: new Date(Date.now() + 1000),
      createdAt: new Date(),
      lastError: errMsg,
    };

    try {
      if (opts?.simulateFailure) throw primaryErr;
      const db = opts?.database ?? (await getDb());
      await db.collection("audit_outbox").updateOne({ eventId }, { $setOnInsert: entry }, { upsert: true });
      outboxStats.queuedToDb += 1;
      return { delivered: false, queued: true, eventId };
    } catch {
      if (await publishAuditToSqsIfConfigured(targetCollection, eventId, payload)) {
        outboxStats.queuedToSqs += 1;
        return { delivered: false, queued: true, durableQueue: true, eventId };
      }
      if (!isEphemeralLambdaRuntime()) {
        const walOk = appendAuditWal({ eventId, targetCollection, doc: payload, createdAt: new Date().toISOString() });
        if (walOk) {
          outboxStats.queuedToWal += 1;
          return { delivered: false, queued: true, durableWal: true, eventId };
        }
      }
      outboxStats.unrecoverableCriticalDrops += 1;
      if (memoryOutbox.length >= MAX_MEMORY_OUTBOX) {
        memoryOutbox.shift();
        outboxStats.droppedFromMemory += 1;
      }
      memoryOutbox.push(entry);
      outboxStats.queuedToMemory += 1;
      console.error(`[AUDIT_CRITICAL_OUTAGE_UNRECOVERABLE] Durable store & queue unavailable for ${eventId}: ${errMsg}`);
      return { delivered: false, queued: true, durableWal: false, durableQueue: false, eventId };
    }
  }
}

export async function claimAuditOutboxItem(database: any, leaseOwner: string): Promise<AuditOutboxEntry | null> {
  const now = new Date();
  const res = await database.collection("audit_outbox").findOneAndUpdate(
    {
      status: "pending",
      nextAttemptAt: { $lte: now },
      $or: [{ leaseExpiry: { $exists: false } }, { leaseExpiry: null }, { leaseExpiry: { $lt: now } }],
    },
    {
      $set: { leaseOwner, leaseExpiry: new Date(now.getTime() + OUTBOX_LEASE_MS) },
      $inc: { fence: 1 },
    },
    { sort: { createdAt: 1 }, returnDocument: "after" }
  );
  return res && (res.value !== undefined ? res.value : res);
}

export async function flushAuditOutbox(database?: any, batchSize = 50): Promise<number> {
  const db = database ?? (await getDb());
  let flushedCount = 0;

  // 1. Atomically rotate and drain durable local WAL without truncating concurrent writes
  const walRes = await drainAuditWalAtomically(async (rec) => {
    await upsertIdempotentAudit(db, rec.targetCollection, rec.eventId, rec.doc);
  });
  outboxStats.flushed += walRes.delivered;
  flushedCount += walRes.delivered;

  // 2. Drain emergency memory buffer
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

  // 3. Process leased MongoDB audit_outbox items atomically
  const leaseOwner = crypto.randomUUID();
  for (let i = 0; i < batchSize; i++) {
    const item = await claimAuditOutboxItem(db, leaseOwner);
    if (!item) break;
    try {
      await upsertIdempotentAudit(db, item.targetCollection, item.eventId, item.doc);
      await db.collection("audit_outbox").deleteOne({ _id: item._id, leaseOwner, fence: item.fence });
      outboxStats.flushed += 1;
      flushedCount += 1;
    } catch (err: any) {
      const nextAttempts = (item.attempts || 0) + 1;
      const isDead = nextAttempts >= MAX_OUTBOX_ATTEMPTS;
      if (isDead) outboxStats.deadLettered += 1;
      const backoffMs = Math.min(60_000, 1000 * Math.pow(2, nextAttempts));
      await db.collection("audit_outbox").updateOne(
        { _id: item._id, leaseOwner, fence: item.fence },
        {
          $set: {
            status: isDead ? "dead_letter" : "pending",
            attempts: nextAttempts,
            nextAttemptAt: new Date(Date.now() + backoffMs),
            lastError: err?.message || String(err),
          },
          $unset: { leaseOwner: "", leaseExpiry: "" },
        }
      );
    }
  }

  return flushedCount;
}

export async function requeueDeadLetterAuditEvents(database?: any, limit = 100): Promise<number> {
  const db = database ?? (await getDb());
  const docs = await db.collection("audit_outbox").find({ status: "dead_letter" }).limit(limit).toArray();
  if (docs.length === 0) return 0;
  const ids = docs.map((d: any) => d._id);
  const res = await db.collection("audit_outbox").updateMany(
    { _id: { $in: ids }, status: "dead_letter" },
    { $set: { status: "pending", attempts: 0, nextAttemptAt: new Date() }, $unset: { leaseOwner: "", leaseExpiry: "" } }
  );
  return res.modifiedCount || 0;
}
