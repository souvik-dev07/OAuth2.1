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

export function appendAuditWal(record: WalAuditRecord, walPath = getAuditWalPath()): boolean {
  try {
    fs.mkdirSync(path.dirname(walPath), { recursive: true });
    fs.appendFileSync(walPath, JSON.stringify(record) + "\n", { encoding: "utf8", mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

export function readAuditWal(walPath = getAuditWalPath()): WalAuditRecord[] {
  try {
    if (!fs.existsSync(walPath)) return [];
    const raw = fs.readFileSync(walPath, "utf8");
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
  } catch {
    return [];
  }
}

export function clearAuditWal(walPath = getAuditWalPath()): void {
  try {
    if (fs.existsSync(walPath)) {
      fs.writeFileSync(walPath, "", { encoding: "utf8", mode: 0o600 });
    }
  } catch {
    // Ignore cleanup errors
  }
}
