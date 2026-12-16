import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import type {
  PasswordScreeningPrefixRangeResult,
  PasswordScreeningProvider,
} from "./password-screening-provider";

const MAGIC = Buffer.from("SWYRAPWD", "ascii"); // 8 bytes
const FORMAT_VERSION = 1;
const HEADER_SIZE = 16; // 8 magic + 4 version + 4 entryCount
const PREFIX_COUNT = 0x100000; // 16^5 = 1,048,576 prefixes
const SLOT_SIZE = 8; // 4-byte recordOffset + 4-byte recordCount
const TABLE_BYTES = PREFIX_COUNT * SLOT_SIZE; // 8 MiB on disk, never loaded into RAM
const RECORD_SIZE = 22; // 18-byte padded suffix ("0" + 35 hex chars) + 4-byte uint32 count
const MAX_BUCKET_RECORDS = 1_000_000; // Hard cap to prevent OOM on corrupted slot headers

export interface OfflineDatasetManifest {
  version: string;
  dataFile: string;
  sha256: string;
}

export interface OfflineDatasetEntry {
  sha1Hex: string;
  count?: number;
}

function encodeSuffix18(suffix35: string): Buffer {
  return Buffer.from(`0${suffix35.toUpperCase()}`, "hex");
}

function decodeSuffix35(buf18: Buffer): string {
  return buf18.toString("hex").slice(1).toUpperCase();
}

async function computeFileSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

async function writeFileAtomic(targetPath: string, data: Buffer | string): Promise<void> {
  const dir = path.dirname(targetPath);
  await fsp.mkdir(dir, { recursive: true });
  const tmpPath = `${targetPath}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  await fsp.writeFile(tmpPath, data);
  await fsp.rename(tmpPath, targetPath);
}

/**
 * Builds a versioned, prefix-indexed binary dataset on disk (`SWYRAPWD` v1)
 * and atomically swaps the dataset file and optional manifest.json.
 */
export async function buildOfflinePasswordDataset(params: {
  entries: OfflineDatasetEntry[];
  outPath: string;
  manifestPath?: string;
  version?: string;
}): Promise<{ dataPath: string; manifestPath?: string; sizeBytes: number; entryCount: number; sha256: string }> {
  const buckets = new Map<number, Array<{ suffix18: Buffer; count: number }>>();
  for (const item of params.entries) {
    const hex = item.sha1Hex.trim().toUpperCase();
    if (!/^[0-9A-F]{40}$/.test(hex)) {
      throw new Error(`Invalid SHA-1 digest in offline dataset: ${item.sha1Hex}`);
    }
    const prefixIdx = parseInt(hex.slice(0, 5), 16);
    const suffix18 = encodeSuffix18(hex.slice(5));
    const count = Math.max(1, Math.min(0xffffffff, Math.floor(item.count ?? 1)));
    let list = buckets.get(prefixIdx);
    if (!list) {
      list = [];
      buckets.set(prefixIdx, list);
    }
    list.push({ suffix18, count });
  }

  let totalEntries = 0;
  for (const list of buckets.values()) {
    list.sort((a, b) => a.suffix18.compare(b.suffix18));
    totalEntries += list.length;
  }

  const totalBytes = HEADER_SIZE + TABLE_BYTES + totalEntries * RECORD_SIZE;
  const dir = path.dirname(params.outPath);
  await fsp.mkdir(dir, { recursive: true });
  const tmpPath = `${params.outPath}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  const fh = await fsp.open(tmpPath, "wx");
  try {
    const header = Buffer.alloc(HEADER_SIZE);
    MAGIC.copy(header, 0);
    header.writeUInt32BE(FORMAT_VERSION, 8);
    header.writeUInt32BE(totalEntries, 12);
    await fh.write(header, 0, HEADER_SIZE, 0);

    const table = Buffer.alloc(TABLE_BYTES);
    let recordOffset = 0;
    const sortedBuckets = [...buckets.entries()].sort((a, b) => a[0] - b[0]);
    for (const [prefixIdx, list] of sortedBuckets) {
      const slotPos = prefixIdx * SLOT_SIZE;
      table.writeUInt32BE(recordOffset, slotPos);
      table.writeUInt32BE(list.length, slotPos + 4);
      recordOffset += list.length;
    }
    await fh.write(table, 0, TABLE_BYTES, HEADER_SIZE);

    let writePos = HEADER_SIZE + TABLE_BYTES;
    for (const [, list] of sortedBuckets) {
      const chunk = Buffer.alloc(list.length * RECORD_SIZE);
      for (let i = 0; i < list.length; i++) {
        const off = i * RECORD_SIZE;
        list[i].suffix18.copy(chunk, off);
        chunk.writeUInt32BE(list[i].count, off + 18);
      }
      await fh.write(chunk, 0, chunk.length, writePos);
      writePos += chunk.length;
    }
    await fh.sync();
  } finally {
    await fh.close();
  }

  try {
    await fsp.link(tmpPath, params.outPath);
  } catch (err: any) {
    if (err?.code === "EEXIST") {
      throw new Error(`Immutable dataset file already exists: ${params.outPath}`);
    }
    throw err;
  } finally {
    await fsp.unlink(tmpPath).catch(() => {});
  }
  const sha256 = await computeFileSha256(params.outPath);

  if (params.manifestPath) {
    const manifest: OfflineDatasetManifest = {
      version: params.version || `v-${Date.now()}`,
      dataFile: path.basename(params.outPath),
      sha256,
    };
    await writeFileAtomic(params.manifestPath, JSON.stringify(manifest, null, 2));
  }

  return {
    dataPath: params.outPath,
    manifestPath: params.manifestPath,
    sizeBytes: totalBytes,
    entryCount: totalEntries,
    sha256,
  };
}

/**
 * Provider-independent offline SHA-1 prefix dataset reader.
 * Reads only the 16-byte header, 8-byte prefix slot, and matching bucket via positional reads
 * so Lambda memory stays O(bucket) regardless of dataset size.
 * Supports atomic versioned manifest/file replacement and strict integrity validation.
 */
export class OfflineDatasetPasswordScreeningProvider implements PasswordScreeningProvider {
  readonly id = "offline_dataset";
  private readonly datasetPath: string;
  private cachedMeta: {
    watchMtimeMs: number;
    watchSize: number;
    watchIno: number;
    dataPath: string;
    dataSize: number;
    dataMtimeMs: number;
    dataIno: number;
    entryCount: number;
  } | null = null;

  constructor(opts: { datasetPath: string }) {
    this.datasetPath = opts.datasetPath;
  }

  private async resolveActiveDataset(): Promise<{
    ok: boolean;
    dataPath?: string;
    dataSize?: number;
    reason?: string;
  }> {
    let watchStat: fs.Stats;
    try {
      watchStat = await fsp.stat(this.datasetPath);
    } catch {
      this.cachedMeta = null;
      return { ok: false, reason: "dataset_missing" };
    }

    if (
      this.cachedMeta &&
      this.cachedMeta.watchMtimeMs === watchStat.mtimeMs &&
      this.cachedMeta.watchSize === watchStat.size &&
      this.cachedMeta.watchIno === watchStat.ino
    ) {
      try {
        const cachedDataStat = await fsp.stat(this.cachedMeta.dataPath);
        if (
          cachedDataStat.mtimeMs === this.cachedMeta.dataMtimeMs &&
          cachedDataStat.size === this.cachedMeta.dataSize &&
          cachedDataStat.ino === this.cachedMeta.dataIno
        ) {
          return { ok: true, dataPath: this.cachedMeta.dataPath, dataSize: this.cachedMeta.dataSize };
        }
      } catch {
        // Fall through to full re-validation
      }
      this.cachedMeta = null;
    }

    let dataPath = this.datasetPath;
    let expectedSha256: string | undefined;

    if (!this.datasetPath.endsWith(".json")) {
      this.cachedMeta = null;
      return { ok: false, reason: "manifest_required_for_checksum_verification" };
    }

    if (this.datasetPath.endsWith(".json")) {
      try {
        const raw = await fsp.readFile(this.datasetPath, "utf8");
        const parsed = JSON.parse(raw) as Partial<OfflineDatasetManifest>;
        if (
          !parsed ||
          typeof parsed.version !== "string" ||
          !parsed.version.trim() ||
          typeof parsed.dataFile !== "string" ||
          !parsed.dataFile.trim()
        ) {
          this.cachedMeta = null;
          return { ok: false, reason: "malformed_manifest" };
        }
        if (typeof parsed.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(parsed.sha256)) {
          this.cachedMeta = null;
          return { ok: false, reason: "missing_or_invalid_manifest_checksum" };
        }
        const manifestDir = path.dirname(path.resolve(this.datasetPath));
        const resolvedDataPath = path.resolve(manifestDir, parsed.dataFile);
        if (resolvedDataPath !== manifestDir && !resolvedDataPath.startsWith(`${manifestDir}${path.sep}`)) {
          this.cachedMeta = null;
          return { ok: false, reason: "invalid_manifest_data_path" };
        }
        dataPath = resolvedDataPath;
        expectedSha256 = parsed.sha256.toLowerCase();
      } catch {
        this.cachedMeta = null;
        return { ok: false, reason: "malformed_manifest" };
      }
    }

    let dataStat: fs.Stats;
    try {
      dataStat = await fsp.stat(dataPath);
    } catch {
      this.cachedMeta = null;
      return { ok: false, reason: "dataset_file_missing" };
    }

    if (dataStat.size < HEADER_SIZE + TABLE_BYTES) {
      this.cachedMeta = null;
      return { ok: false, reason: "dataset_truncated" };
    }

    if (expectedSha256) {
      const actualSha = await computeFileSha256(dataPath).catch(() => "");
      if (!actualSha || actualSha.toLowerCase() !== expectedSha256) {
        this.cachedMeta = null;
        return { ok: false, reason: "dataset_checksum_mismatch" };
      }
    }

    const fh = await fsp.open(dataPath, "r");
    try {
      const hdr = Buffer.alloc(HEADER_SIZE);
      const { bytesRead } = await fh.read(hdr, 0, HEADER_SIZE, 0);
      if (bytesRead !== HEADER_SIZE || !hdr.subarray(0, 8).equals(MAGIC)) {
        return { ok: false, reason: "invalid_dataset_magic" };
      }
      const ver = hdr.readUInt32BE(8);
      const entryCount = hdr.readUInt32BE(12);
      const expectedMinSize = HEADER_SIZE + TABLE_BYTES + entryCount * RECORD_SIZE;
      if (ver !== FORMAT_VERSION || dataStat.size !== expectedMinSize) {
        return { ok: false, reason: "invalid_dataset_header_or_size" };
      }
      this.cachedMeta = {
        watchMtimeMs: watchStat.mtimeMs,
        watchSize: watchStat.size,
        watchIno: watchStat.ino,
        dataPath,
        dataSize: dataStat.size,
        dataMtimeMs: dataStat.mtimeMs,
        dataIno: dataStat.ino,
        entryCount,
      };
      return { ok: true, dataPath, dataSize: dataStat.size };
    } finally {
      await fh.close();
    }
  }

  async lookupSha1Prefix(prefix5: string): Promise<PasswordScreeningPrefixRangeResult> {
    const normalized = prefix5.toUpperCase();
    if (!/^[0-9A-F]{5}$/.test(normalized)) {
      return { ok: false, entries: new Map(), reason: "invalid_prefix" };
    }

    const active = await this.resolveActiveDataset();
    if (!active.ok || !active.dataPath || typeof active.dataSize !== "number") {
      return { ok: false, entries: new Map(), reason: active.reason || "dataset_unavailable" };
    }

    const prefixIdx = parseInt(normalized, 16);
    const slotPos = HEADER_SIZE + prefixIdx * SLOT_SIZE;
    const fh = await fsp.open(active.dataPath, "r");
    try {
      const slot = Buffer.alloc(SLOT_SIZE);
      const slotRead = await fh.read(slot, 0, SLOT_SIZE, slotPos);
      if (slotRead.bytesRead !== SLOT_SIZE) {
        return { ok: false, entries: new Map(), reason: "corrupt_slot_read" };
      }
      const recordOffset = slot.readUInt32BE(0);
      const recordCount = slot.readUInt32BE(4);
      if (recordCount === 0) {
        return { ok: true, entries: new Map() };
      }
      if (recordCount > MAX_BUCKET_RECORDS) {
        return { ok: false, entries: new Map(), reason: "corrupt_bucket_too_large" };
      }

      const bucketByteOffset = HEADER_SIZE + TABLE_BYTES + recordOffset * RECORD_SIZE;
      const bucketBytes = recordCount * RECORD_SIZE;
      if (bucketByteOffset + bucketBytes > active.dataSize) {
        return { ok: false, entries: new Map(), reason: "corrupt_bucket_bounds" };
      }

      const buf = Buffer.alloc(bucketBytes);
      const bucketRead = await fh.read(buf, 0, bucketBytes, bucketByteOffset);
      if (bucketRead.bytesRead !== bucketBytes) {
        return { ok: false, entries: new Map(), reason: "truncated_bucket_read" };
      }

      const entries = new Map<string, number>();
      for (let i = 0; i < recordCount; i++) {
        const off = i * RECORD_SIZE;
        const suffix = decodeSuffix35(buf.subarray(off, off + 18));
        const count = buf.readUInt32BE(off + 18);
        if (count > 0) {
          entries.set(suffix, count);
        }
      }
      return { ok: true, entries };
    } catch {
      return { ok: false, entries: new Map(), reason: "dataset_read_error" };
    } finally {
      await fh.close();
    }
  }
}
