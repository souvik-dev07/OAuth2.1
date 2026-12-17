import crypto from "node:crypto";
import zlib from "node:zlib";
import { isCriticalAuthEvent } from "./audit-outbox";
import { isEphemeralLambdaRuntime } from "./audit-wal";
import {
  LocalFsArchiveStore,
  validateAuditRetentionPolicy,
  type ArchiveObjectStore,
  type AuditRetentionPolicy,
} from "./audit-archive";

const REQUIRED_ACCOUNT_OR_SECURITY_TYPES = new Set([
  "sign_up",
  "two_factor_challenge",
  "device_risk_elevated",
]);

const MAX_DIRECT_TELEMETRY_BUFFER = 2000;
const directBuffer: Array<Record<string, unknown>> = [];

const directStats = {
  batched: 0,
  flushed: 0,
  dropped: 0,
  flushFailures: 0,
  redactedBeforeArchive: 0,
};

export function isRequiredAccountOrSecurityEvent(event: { eventType?: string; outcome?: string }): boolean {
  if (isCriticalAuthEvent(event)) return true;
  return Boolean(event.eventType && REQUIRED_ACCOUNT_OR_SECURITY_TYPES.has(event.eventType));
}

export function getDirectTelemetryStats() {
  return {
    ...directStats,
    bufferLength: directBuffer.length,
  };
}

export function resetDirectTelemetryForTest(): void {
  directBuffer.length = 0;
  directStats.batched = 0;
  directStats.flushed = 0;
  directStats.dropped = 0;
  directStats.flushFailures = 0;
  directStats.redactedBeforeArchive = 0;
}

export function enqueueDirectTelemetry(doc: Record<string, unknown>): void {
  const eventId = typeof doc.eventId === "string" && doc.eventId ? doc.eventId : crypto.randomUUID();
  if (directBuffer.length >= MAX_DIRECT_TELEMETRY_BUFFER) {
    directBuffer.shift();
    directStats.dropped += 1;
  }
  directBuffer.push({ ...doc, eventId });
  directStats.batched += 1;
}

export function redactDirectTelemetryForUser(userId: string): number {
  let count = 0;
  const now = new Date().toISOString();
  for (let i = 0; i < directBuffer.length; i++) {
    if (directBuffer[i].userId === userId) {
      const { details: _omit, ...rest } = directBuffer[i];
      directBuffer[i] = {
        ...rest,
        userId: null,
        targetIdentifier: null,
        ipAddress: null,
        userAgent: null,
        sessionId: null,
        redactedAt: now,
        redactedReason: "account_deleted",
      };
      count += 1;
    }
  }
  return count;
}

export async function flushDirectTelemetryToArchive(
  database: any,
  store: ArchiveObjectStore,
  policy: AuditRetentionPolicy,
  opts?: { maxBatch?: number }
): Promise<{ batchId: string | null; objectKey: string | null; archivedCount: number }> {
  if (directBuffer.length === 0) {
    return { batchId: null, objectKey: null, archivedCount: 0 };
  }
  if (isEphemeralLambdaRuntime() && store instanceof LocalFsArchiveStore) {
    throw new Error("Lambda /tmp or local filesystem is not durable for direct_archive telemetry");
  }

  const validated = validateAuditRetentionPolicy(policy);
  const maxBatch = Math.max(1, Math.min(opts?.maxBatch ?? 500, 2000));
  const batch = directBuffer.slice(0, maxBatch);

  const candidateUids = Array.from(new Set(batch.map((d) => d.userId).filter((u): u is string => typeof u === "string" && Boolean(u))));
  const deletedSet = new Set<string>();
  if (candidateUids.length > 0) {
    const ledgerDocs = await database
      .collection("deletion_ledger")
      .find({ userId: { $in: candidateUids } }, { projection: { userId: 1 } })
      .toArray();
    for (const l of ledgerDocs) deletedSet.add(String(l.userId));
  }

  const safeDocs = batch.map((d) => {
    if (!d.userId || !deletedSet.has(String(d.userId))) return d;
    directStats.redactedBeforeArchive += 1;
    const { details: _omit, ...rest } = d;
    return {
      ...rest,
      userId: null,
      targetIdentifier: null,
      ipAddress: null,
      userAgent: null,
      sessionId: null,
      redactedAt: new Date().toISOString(),
      redactedReason: "account_deleted",
    };
  });

  const batchId = crypto.randomUUID();
  const timestamps = safeDocs.map((d) => new Date((d.timestamp as any) || Date.now()).getTime());
  const minTs = new Date(Math.min(...timestamps));
  const maxTs = new Date(Math.max(...timestamps));
  const pad = (n: number) => String(n).padStart(2, "0");
  const objectKey = `audit-telemetry/${minTs.getUTCFullYear()}/${pad(minTs.getUTCMonth() + 1)}/${pad(minTs.getUTCDate())}/${pad(minTs.getUTCHours())}/batch-${minTs.getTime()}-${maxTs.getTime()}-${batchId}.jsonl.gz`;

  const jsonl = safeDocs.map((d) => JSON.stringify(d)).join("\n") + "\n";
  const gz = zlib.gzipSync(Buffer.from(jsonl, "utf8"));
  const sha256 = crypto.createHash("sha256").update(gz).digest("hex");

  try {
    const putRes = await store.putObject(objectKey, gz);
    const versionId = putRes?.versionId;
    const clientIds = Array.from(new Set(safeDocs.map((d) => d.clientId).filter(Boolean)));
    const eventTypes = Array.from(new Set(safeDocs.map((d) => d.eventType).filter(Boolean)));
    const now = new Date();
    const expiresAt = new Date(maxTs.getTime() + validated.coldRetentionDays * 24 * 3600 * 1000);

    await database.collection("audit_archive_manifests").insertOne({
      batchId,
      objectKey,
      ...(versionId ? { versionId, versionIds: [versionId] } : {}),
      source: "direct_telemetry",
      minTimestamp: minTs,
      maxTimestamp: maxTs,
      eventCount: safeDocs.length,
      clientIds,
      eventTypes,
      sha256,
      bytesCompressed: gz.length,
      redactedUsers: Array.from(deletedSet),
      createdAt: now,
      expiresAt,
    });

    directBuffer.splice(0, batch.length);
    directStats.flushed += safeDocs.length;
    return { batchId, objectKey, archivedCount: safeDocs.length };
  } catch (err) {
    directStats.flushFailures += 1;
    throw err;
  }
}
