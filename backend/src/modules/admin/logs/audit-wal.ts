import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface WalAuditRecord {
  eventId: string;
  targetCollection: "auth_events" | "admin_audit";
  doc: Record<string, unknown>;
  createdAt: string;
}

export function getAuditWalPath(): string {
  return process.env.AUDIT_FALLBACK_WAL_PATH || "/tmp/swyra-audit-wal.jsonl";
}

export function isEphemeralLambdaRuntime(): boolean {
  return Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);
}

export function appendAuditWal(record: WalAuditRecord, walPath = getAuditWalPath()): boolean {
  if (isEphemeralLambdaRuntime() && !process.env.AUDIT_FALLBACK_WAL_PATH) {
    // Lambda /tmp is ephemeral across execution environments and not durable storage
    return false;
  }
  try {
    fs.mkdirSync(path.dirname(walPath), { recursive: true });
    const fd = fs.openSync(walPath, "a", 0o600);
    try {
      fs.writeSync(fd, JSON.stringify(record) + "\n", undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return true;
  } catch {
    return false;
  }
}

function parseWalContent(raw: string): WalAuditRecord[] {
  const records: WalAuditRecord[] = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed.eventId === "string" && parsed.doc) {
        records.push(parsed as WalAuditRecord);
      }
    } catch {
      // Skip corrupt partial line at crash tail
    }
  }
  return records;
}

export function readAuditWal(walPath = getAuditWalPath()): WalAuditRecord[] {
  try {
    const dir = path.dirname(walPath);
    const base = path.basename(walPath);
    const records: WalAuditRecord[] = [];
    if (fs.existsSync(dir)) {
      for (const file of fs.readdirSync(dir)) {
        if (file === base || file.startsWith(`${base}.draining.`)) {
          records.push(...parseWalContent(fs.readFileSync(path.join(dir, file), "utf8")));
        }
      }
    }
    return records;
  } catch {
    return [];
  }
}

/**
 * Atomically rotates the active WAL file to a unique draining file before replay
 * so concurrent writers appending to walPath are never truncated.
 */
export async function drainAuditWalAtomically(
  deliver: (record: WalAuditRecord) => Promise<void>,
  walPath = getAuditWalPath()
): Promise<{ delivered: number; remaining: number }> {
  const dir = path.dirname(walPath);
  const base = path.basename(walPath);
  if (!fs.existsSync(dir)) return { delivered: 0, remaining: 0 };

  if (fs.existsSync(walPath)) {
    const drainPath = path.join(dir, `${base}.draining.${process.pid}.${crypto.randomUUID()}`);
    try {
      fs.renameSync(walPath, drainPath);
    } catch {
      // Another worker or missing file
    }
  }

  const drainingFiles = fs
    .readdirSync(dir)
    .filter((f) => f.startsWith(`${base}.draining.`))
    .sort();

  let delivered = 0;
  let remaining = 0;

  for (const file of drainingFiles) {
    const fullPath = path.join(dir, file);
    let records: WalAuditRecord[];
    try {
      records = parseWalContent(fs.readFileSync(fullPath, "utf8"));
    } catch {
      continue;
    }

    const failed: WalAuditRecord[] = [];
    for (const rec of records) {
      try {
        await deliver(rec);
        delivered += 1;
      } catch {
        failed.push(rec);
      }
    }

    if (failed.length === 0) {
      try {
        fs.unlinkSync(fullPath);
      } catch {
        // Ignore if already removed
      }
    } else {
      remaining += failed.length;
      const tmpRetry = `${fullPath}.tmp`;
      fs.writeFileSync(tmpRetry, failed.map((r) => JSON.stringify(r)).join("\n") + "\n", {
        encoding: "utf8",
        mode: 0o600,
      });
      fs.renameSync(tmpRetry, fullPath);
    }
  }

  return { delivered, remaining };
}

export function redactUserInAuditWal(userId: string, walPath = getAuditWalPath()): number {
  const dir = path.dirname(walPath);
  const base = path.basename(walPath);
  if (!fs.existsSync(dir)) return 0;

  let redactedCount = 0;
  for (const file of fs.readdirSync(dir)) {
    if (file !== base && !file.startsWith(`${base}.draining.`)) continue;
    const fullPath = path.join(dir, file);
    try {
      const records = parseWalContent(fs.readFileSync(fullPath, "utf8"));
      let changed = false;
      const updated = records.map((rec) => {
        const matchesAuth = rec.targetCollection === "auth_events" && rec.doc.userId === userId;
        const matchesAdmin = rec.targetCollection === "admin_audit" && rec.doc.actorUserId === userId;
        if (!matchesAuth && !matchesAdmin) return rec;
        changed = true;
        redactedCount += 1;
        if (rec.targetCollection === "auth_events") {
          const { details: _omit, ...rest } = rec.doc;
          return {
            ...rec,
            doc: {
              ...rest,
              userId: null,
              targetIdentifier: null,
              ipAddress: null,
              userAgent: null,
              sessionId: null,
              redactedAt: new Date().toISOString(),
              redactedReason: "account_deleted",
            },
          };
        }
        return {
          ...rec,
          doc: {
            ...rec.doc,
            actorUserId: "deleted",
            actorEmail: null,
            ipAddress: null,
            redactedAt: new Date().toISOString(),
            redactedReason: "account_deleted",
          },
        };
      });
      if (changed) {
        const tmp = `${fullPath}.redact.${crypto.randomUUID()}`;
        fs.writeFileSync(tmp, updated.map((r) => JSON.stringify(r)).join("\n") + "\n", {
          encoding: "utf8",
          mode: 0o600,
        });
        fs.renameSync(tmp, fullPath);
      }
    } catch {
      // Best-effort per file; deletion_ledger still blocks resurrection at delivery
    }
  }
  return redactedCount;
}

export function clearAuditWal(walPath = getAuditWalPath()): void {
  try {
    const dir = path.dirname(walPath);
    const base = path.basename(walPath);
    if (!fs.existsSync(dir)) return;
    for (const file of fs.readdirSync(dir)) {
      if (file === base || file.startsWith(`${base}.draining.`)) {
        fs.unlinkSync(path.join(dir, file));
      }
    }
  } catch {
    // Ignore cleanup errors
  }
}
