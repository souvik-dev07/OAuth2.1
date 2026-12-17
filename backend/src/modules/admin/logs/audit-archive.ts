import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { toApprovedDisplayLabel } from "../../../security/validation/security";
import type { AggregatedLogsParams, NormalizedLogEntry } from "./logs-types";

export class ArchiveIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ArchiveIntegrityError";
  }
}

export interface AuditRetentionPolicy {
  hotRetentionDays: number;
  coldRetentionDays: number;
}

export function validateAuditRetentionPolicy(policy: Partial<AuditRetentionPolicy>): AuditRetentionPolicy {
  const hot = Number(policy.hotRetentionDays);
  const cold = Number(policy.coldRetentionDays);
  if (!Number.isInteger(hot) || hot < 1 || hot > 365) {
    throw new Error(`Invalid AUDIT_HOT_RETENTION_DAYS: ${policy.hotRetentionDays} (must be integer 1..365)`);
  }
  if (!Number.isInteger(cold) || cold < hot || cold > 3650) {
    throw new Error(`Invalid AUDIT_COLD_RETENTION_DAYS: ${policy.coldRetentionDays} (must be >= hotRetentionDays ${hot})`);
  }
  return { hotRetentionDays: hot, coldRetentionDays: cold };
}

export interface ArchiveObjectStore {
  putObject(key: string, body: Buffer): Promise<void>;
  getObject(key: string): Promise<Buffer>;
}

export class LocalFsArchiveStore implements ArchiveObjectStore {
  constructor(private readonly baseDir: string) {}

  private resolveSafePath(key: string): string {
    const normalized = key.replace(/^\/+/, "");
    const target = path.resolve(this.baseDir, normalized);
    const root = path.resolve(this.baseDir);
    if (!target.startsWith(root + path.sep) && target !== root) {
      throw new Error(`Archive key escapes baseDir: ${key}`);
    }
    return target;
  }

  async putObject(key: string, body: Buffer): Promise<void> {
    const fullPath = this.resolveSafePath(key);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    // Enforce immutable batch objects: refuse to overwrite an existing batch unless explicitly resealing
    fs.writeFileSync(fullPath, body, { flag: "wx", mode: 0o600 });
  }

  async overwriteRedactedObject(key: string, body: Buffer): Promise<void> {
    const fullPath = this.resolveSafePath(key);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, body, { mode: 0o600 });
  }

  async getObject(key: string): Promise<Buffer> {
    return fs.readFileSync(this.resolveSafePath(key));
  }
}

export class S3CompatibleArchiveStore implements ArchiveObjectStore {
  constructor(
    private readonly opts: {
      endpoint: string;
      bucket: string;
      region: string;
      accessKeyId: string;
      secretAccessKey: string;
      sessionToken?: string;
    }
  ) {}

  private signRequest(method: "PUT" | "GET", key: string, payloadHash: string) {
    const base = this.opts.endpoint.replace(/\/$/, "");
    const url = new URL(`${base}/${this.opts.bucket}/${key.replace(/^\/+/, "")}`);
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = amzDate.slice(0, 8);
    const headers: Record<string, string> = {
      host: url.host,
      "x-amz-content-sha256": payloadHash,
      "x-amz-date": amzDate,
      ...(this.opts.sessionToken ? { "x-amz-security-token": this.opts.sessionToken } : {}),
    };
    const signedKeys = Object.keys(headers).sort();
    const canonicalHeaders = signedKeys.map((k) => `${k}:${headers[k]}\n`).join("");
    const signedHeaders = signedKeys.join(";");
    const canonicalReq = `${method}\n${url.pathname}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const scope = `${dateStamp}/${this.opts.region}/s3/aws4_request`;
    const reqHash = crypto.createHash("sha256").update(canonicalReq, "utf8").digest("hex");
    const sts = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${reqHash}`;
    const hmac = (k: Buffer | string, d: string) => crypto.createHmac("sha256", k).update(d, "utf8").digest();
    const sigKey = hmac(hmac(hmac(hmac(`AWS4${this.opts.secretAccessKey}`, dateStamp), this.opts.region), "s3"), "aws4_request");
    const sig = crypto.createHmac("sha256", sigKey).update(sts, "utf8").digest("hex");
    headers.authorization = `AWS4-HMAC-SHA256 Credential=${this.opts.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${sig}`;
    return { url: url.toString(), headers };
  }

  async putObject(key: string, body: Buffer): Promise<void> {
    const hash = crypto.createHash("sha256").update(body).digest("hex");
    const { url, headers } = this.signRequest("PUT", key, hash);
    const res = await fetch(url, { method: "PUT", headers: { ...headers, "content-type": "application/gzip" }, body: new Uint8Array(body) });
    if (!res.ok) throw new Error(`S3 PutObject failed: ${res.status}`);
  }

  async getObject(key: string): Promise<Buffer> {
    const emptyHash = crypto.createHash("sha256").update("").digest("hex");
    const { url, headers } = this.signRequest("GET", key, emptyHash);
    const res = await fetch(url, { method: "GET", headers });
    if (!res.ok) throw new Error(`S3 GetObject failed: ${res.status}`);
    return Buffer.from(await res.arrayBuffer());
  }
}

export async function archiveHotAuditBatch(
  database: any,
  store: ArchiveObjectStore,
  policy: AuditRetentionPolicy,
  opts?: { batchSize?: number; olderThanDate?: Date }
): Promise<{ batchId: string; objectKey: string; archivedCount: number } | null> {
  const validated = validateAuditRetentionPolicy(policy);
  const cutoff = opts?.olderThanDate ?? new Date(Date.now() - validated.hotRetentionDays * 24 * 3600 * 1000);
  const batchSize = Math.max(1, Math.min(opts?.batchSize ?? 500, 2000));

  const docs = await database
    .collection("auth_events")
    .find({ archivedAt: { $exists: false }, timestamp: { $lte: cutoff } })
    .sort({ timestamp: 1 })
    .limit(batchSize)
    .toArray();
  if (docs.length === 0) return null;

  const batchId = crypto.randomUUID();
  // Prevent deleted-account PII from entering cold archive if deletion_ledger was committed before archival
  const candidateUids = Array.from(new Set(docs.map((d: any) => d.userId).filter((u: any) => typeof u === "string" && u)));
  const deletedSet = new Set<string>();
  if (candidateUids.length > 0) {
    const ledgerDocs = await database
      .collection("deletion_ledger")
      .find({ userId: { $in: candidateUids } }, { projection: { userId: 1 } })
      .toArray();
    for (const l of ledgerDocs) deletedSet.add(String(l.userId));
  }
  const safeDocs = docs.map((d: any) => {
    if (!d.userId || !deletedSet.has(String(d.userId))) return d;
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

  const minTs = new Date(safeDocs[0].timestamp);
  const maxTs = new Date(safeDocs[safeDocs.length - 1].timestamp);
  const pad = (n: number) => String(n).padStart(2, "0");
  const objectKey = `audit-archive/${minTs.getUTCFullYear()}/${pad(minTs.getUTCMonth() + 1)}/${pad(minTs.getUTCDate())}/${pad(minTs.getUTCHours())}/batch-${minTs.getTime()}-${maxTs.getTime()}-${batchId}.jsonl.gz`;

  const jsonl = safeDocs.map((d: any) => JSON.stringify(d)).join("\n") + "\n";
  const gz = zlib.gzipSync(Buffer.from(jsonl, "utf8"));
  const sha256 = crypto.createHash("sha256").update(gz).digest("hex");

  await store.putObject(objectKey, gz);

  const clientIds = Array.from(new Set(safeDocs.map((d: any) => d.clientId).filter(Boolean)));
  const eventTypes = Array.from(new Set(safeDocs.map((d: any) => d.eventType).filter(Boolean)));
  const now = new Date();
  const expiresAt = new Date(maxTs.getTime() + validated.coldRetentionDays * 24 * 3600 * 1000);

  await database.collection("audit_archive_manifests").insertOne({
    batchId,
    objectKey,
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

  const ids = docs.map((d: any) => d._id);
  await database.collection("auth_events").updateMany(
    { _id: { $in: ids } },
    { $set: { archivedAt: now, archiveBatchId: batchId } }
  );

  return { batchId, objectKey, archivedCount: safeDocs.length };
}

export async function queryArchivedLogs(
  database: any,
  store: ArchiveObjectStore,
  params: AggregatedLogsParams
): Promise<{ entries: NormalizedLogEntry[]; scannedBatches: number }> {
  const manifestFilter: any = {};
  if (params.from) manifestFilter.maxTimestamp = { $gte: params.from };
  if (params.to) manifestFilter.minTimestamp = { ...(manifestFilter.minTimestamp || {}), $lte: params.to };
  if (params.clientId) manifestFilter.clientIds = params.clientId;
  if (params.action) manifestFilter.eventTypes = params.action;

  const manifests = await database
    .collection("audit_archive_manifests")
    .find(manifestFilter)
    .sort({ maxTimestamp: -1 })
    .limit(20)
    .toArray();

  const entries: NormalizedLogEntry[] = [];
  const searchLower = params.search ? params.search.trim().toLowerCase() : null;

  for (const m of manifests) {
    const gz = await store.getObject(m.objectKey);
    if (m.sha256) {
      const actualSha = crypto.createHash("sha256").update(gz).digest("hex");
      if (actualSha !== m.sha256) {
        throw new ArchiveIntegrityError(`Archive integrity check failed for ${m.objectKey}`);
      }
    }
    const lines = zlib.gunzipSync(gz).toString("utf8").split("\n").filter(Boolean);
    const redactedSet = new Set<string>((m.redactedUsers || []).map(String));

    for (const line of lines) {
      const doc = JSON.parse(line);
      const isRedacted =
        doc.redactedReason === "account_deleted" || Boolean(doc.userId && redactedSet.has(String(doc.userId)));
      const ts = doc.timestamp ? new Date(doc.timestamp) : null;
      if (params.from && ts && ts < params.from) continue;
      if (params.to && ts && ts > params.to) continue;
      if (params.outcome && doc.outcome !== params.outcome) continue;
      if (params.action && doc.eventType !== params.action) continue;
      if (params.clientId && doc.clientId !== params.clientId) continue;

      const userId = isRedacted ? "deleted" : (doc.userId ? String(doc.userId) : "unknown");
      const rawEmail = isRedacted ? null : (doc.targetIdentifier ? String(doc.targetIdentifier) : null);
      const userEmail = rawEmail && rawEmail.includes("@") ? toApprovedDisplayLabel(rawEmail) : rawEmail;
      const ipAddress = isRedacted ? null : (doc.ipAddress ?? null);

      if (searchLower) {
        const hay = `${userId} ${userEmail || ""} ${doc.eventType || ""} ${doc.clientId || ""} ${ipAddress || ""}`.toLowerCase();
        if (!hay.includes(searchLower)) continue;
      }

      entries.push({
        eventId: doc.eventId ? String(doc.eventId) : (doc._id ? String(doc._id) : null),
        userId,
        userEmail,
        action: doc.eventType || "auth_event",
        outcome: doc.outcome || null,
        ipAddress,
        createdAt: ts ? ts.toISOString() : null,
        clientId: doc.clientId ?? null,
        appName: doc.clientName || doc.clientId || "Platform Console",
        reason: isRedacted ? null : (doc.reason ?? null),
        details: isRedacted ? null : (doc.details ?? null),
      });
    }
  }

  entries.sort((a, b) => (b.createdAt || "").localeCompare(a.createdAt || ""));
  return { entries, scannedBatches: manifests.length };
}

export async function redactArchivedUserPii(
  database: any,
  store: ArchiveObjectStore,
  userId: string
): Promise<number> {
  await database.collection("audit_archive_manifests").updateMany(
    {},
    { $addToSet: { redactedUsers: userId } }
  );

  // If using LocalFsArchiveStore or S3CompatibleArchiveStore, rewrite matching batch objects to scrub raw PII
  const manifests = await database.collection("audit_archive_manifests").find({}).toArray();
  let updatedBatches = 0;
  for (const m of manifests) {
    try {
      const gz = await store.getObject(m.objectKey);
      const lines = zlib.gunzipSync(gz).toString("utf8").split("\n").filter(Boolean);
      let modified = false;
      const updatedLines = lines.map((line) => {
        const doc = JSON.parse(line);
        if (String(doc.userId) === userId) {
          modified = true;
          const { details: _omit, ...rest } = doc;
          return JSON.stringify({
            ...rest,
            userId: null,
            targetIdentifier: null,
            ipAddress: null,
            userAgent: null,
            sessionId: null,
            redactedAt: new Date().toISOString(),
            redactedReason: "account_deleted",
          });
        }
        return line;
      });
      if (modified) {
        const newGz = zlib.gzipSync(Buffer.from(updatedLines.join("\n") + "\n", "utf8"));
        const newSha = crypto.createHash("sha256").update(newGz).digest("hex");
        if (store instanceof LocalFsArchiveStore) {
          await store.overwriteRedactedObject(m.objectKey, newGz);
        } else {
          await store.putObject(m.objectKey, newGz);
        }
        await database.collection("audit_archive_manifests").updateOne(
          { _id: m._id },
          { $set: { sha256: newSha, bytesCompressed: newGz.length, updatedAt: new Date() } }
        );
        updatedBatches += 1;
      }
    } catch (err) {
      if (err instanceof ArchiveIntegrityError) throw err;
      // Manifest tombstone redactedUsers still enforces redaction on read
    }
  }
  return updatedBatches;
}

export async function enforceAuditRetention(
  database: any,
  policy: AuditRetentionPolicy
): Promise<{ purgedHotCount: number; purgedExpiredManifests: number }> {
  const validated = validateAuditRetentionPolicy(policy);
  const now = new Date();
  const hotCutoff = new Date(now.getTime() - validated.hotRetentionDays * 24 * 3600 * 1000);
  // Only purge hot records that have already been archived
  const hotRes = await database.collection("auth_events").deleteMany({
    archivedAt: { $exists: true },
    timestamp: { $lt: hotCutoff },
  });
  const coldRes = await database.collection("audit_archive_manifests").deleteMany({
    expiresAt: { $lt: now },
  });
  return {
    purgedHotCount: hotRes.deletedCount || 0,
    purgedExpiredManifests: coldRes.deletedCount || 0,
  };
}
