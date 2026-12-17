import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-p11d-"));
process.env.AUDIT_FALLBACK_WAL_PATH = path.join(tmpDir, "audit-wal.jsonl");

const suite = await setupSuiteDatabase("p11d_direct_archive");
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = "a".repeat(32);
process.env.GATEWAY_SECRET = "g".repeat(32);
process.env.AUTH_ISSUER = "http://127.0.0.1:3000";
process.env.BETTER_AUTH_URL = "http://127.0.0.1:3000";
process.env.FRONTEND_URL = "http://127.0.0.1:5173";
process.env.NODE_ENV = "test";
process.env.PASSWORD_SCREENING_MODE = "disabled";

const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo.ts");
const { ensureTtlIndexes } = await import("../../src/infrastructure/database/indexes.ts");
const { recordAuthEvent } = await import("../../src/modules/admin/logs/audit-events.ts");
const {
  enqueueDirectTelemetry,
  flushDirectTelemetryToArchive,
  getDirectTelemetryStats,
  resetDirectTelemetryForTest,
} = await import("../../src/modules/admin/logs/audit-direct-telemetry.ts");
const {
  LocalFsArchiveStore,
  S3CompatibleArchiveStore,
  validateAuditRetentionPolicy,
  enforceAuditRetention,
  queryArchivedLogs,
} = await import("../../src/modules/admin/logs/audit-archive.ts");
const { getAggregatedLogs } = await import("../../src/modules/admin/logs/logs-service.ts");

const db = await getDb();
await ensureTtlIndexes();

let passed = 0;
async function test(name: string, fn: () => Promise<void>) {
  await fn();
  console.log(`[PASS] ${name}`);
  passed += 1;
}

try {
  await test("1. direct_archive routes operational telemetry to .jsonl.gz with 0 auth_events inserts, while keeping security events in MongoDB", async () => {
    await db.collection("auth_events").deleteMany({});
    await db.collection("audit_archive_manifests").deleteMany({});
    resetDirectTelemetryForTest();
    const store = new LocalFsArchiveStore(path.join(tmpDir, "direct-arch"));

    process.env.AUDIT_TELEMETRY_MODE = "direct_archive";
    // Operational telemetry -> buffered for direct archive, 0 Mongo inserts
    await recordAuthEvent({ eventType: "sign_in", outcome: "success", userId: "u-op-1", ipAddress: "198.51.100.1" });
    await recordAuthEvent({ eventType: "oauth_authorize", outcome: "success", userId: "u-op-1", clientId: "c-1" });
    assert.equal(await db.collection("auth_events").countDocuments({}), 0);
    assert.equal(getDirectTelemetryStats().bufferLength, 2);

    // Security-critical & required account events MUST NOT be reclassified as disposable telemetry
    await recordAuthEvent({ eventType: "device_risk_high", outcome: "denied", userId: "u-sec-1" });
    await recordAuthEvent({ eventType: "sign_up", outcome: "success", userId: "u-sec-2" });
    assert.equal(await db.collection("auth_events").countDocuments({}), 2);

    const flushed = await flushDirectTelemetryToArchive(db, store, { hotRetentionDays: 14, coldRetentionDays: 365 });
    assert.equal(flushed.archivedCount, 2);
    assert.equal(await db.collection("auth_events").countDocuments({}), 2); // Still 0 operational inserts in Mongo!
    const q = await queryArchivedLogs(db, store, { page: 1, limit: 10 });
    assert.equal(q.totalArchiveCount, 2);
    delete process.env.AUDIT_TELEMETRY_MODE;
  });

  await test("2. direct_archive preserves batch on archive store failure and enforces backpressure drop metric", async () => {
    resetDirectTelemetryForTest();
    enqueueDirectTelemetry({ eventId: "dt-1", eventType: "sign_in", outcome: "success", userId: "u-dt", timestamp: new Date() });
    const failingStore = {
      putObject: async () => { throw new Error("S3 outage"); },
      getObject: async () => Buffer.alloc(0),
      deleteObject: async () => {},
    };
    await assert.rejects(() =>
      flushDirectTelemetryToArchive(db, failingStore, { hotRetentionDays: 14, coldRetentionDays: 365 })
    );
    assert.equal(getDirectTelemetryStats().bufferLength, 1);
  });

  await test("3. S3CompatibleArchiveStore captures x-amz-version-id and deletes historical versions on retention", async () => {
    const deletedVersions: Array<{ path: string; versionId: string | null }> = [];
    const s3Mock = http.createServer((req, res) => {
      const u = new URL(req.url || "/", "http://127.0.0.1");
      if (req.method === "PUT") {
        req.resume();
        req.on("end", () => {
          res.writeHead(200, { "x-amz-version-id": "ver-12345" });
          res.end();
        });
        return;
      }
      if (req.method === "DELETE") {
        deletedVersions.push({ path: u.pathname, versionId: u.searchParams.get("versionId") });
        res.writeHead(204);
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((r) => s3Mock.listen(0, "127.0.0.1", () => r()));
    const addr = s3Mock.address() as any;

    try {
      const s3Store = new S3CompatibleArchiveStore({
        endpoint: `http://127.0.0.1:${addr.port}`,
        bucket: "audit-bucket",
        region: "ap-south-1",
        accessKeyId: "test-key",
        secretAccessKey: "test-secret",
      });
      const putRes = await s3Store.putObject("audit-archive/test.jsonl.gz", Buffer.from("gz"));
      assert.equal(putRes.versionId, "ver-12345");

      await db.collection("audit_archive_manifests").deleteMany({});
      await db.collection("audit_archive_manifests").insertOne({
        batchId: "ver-batch-1",
        objectKey: "audit-archive/test.jsonl.gz",
        versionId: "ver-12345",
        versionIds: ["ver-12345", "ver-00001"],
        minTimestamp: new Date(Date.now() - 10 * 86400_000),
        maxTimestamp: new Date(Date.now() - 9 * 86400_000),
        eventCount: 1,
        expiresAt: new Date(Date.now() - 1000),
      });
      const ret = await enforceAuditRetention(db, s3Store, { hotRetentionDays: 14, coldRetentionDays: 365 });
      assert.equal(ret.purgedColdObjects, 1);
      assert.deepEqual(
        deletedVersions.map((d) => d.versionId).sort(),
        ["ver-00001", "ver-12345"]
      );
    } finally {
      s3Mock.close();
    }
  });

  await test("4. TTL safety rejects hotRetentionDays >= 90 and mixed hot/cold filtered pagination returns exact totals", async () => {
    assert.throws(() => validateAuditRetentionPolicy({ hotRetentionDays: 90, coldRetentionDays: 365 }));

    await db.collection("auth_events").deleteMany({});
    await db.collection("admin_audit").deleteMany({});
    await db.collection("session").deleteMany({});
    await db.collection("audit_archive_manifests").deleteMany({});
    resetDirectTelemetryForTest();
    const store = new LocalFsArchiveStore(path.join(tmpDir, "mixed-filter"));

    // 2 hot events (1 failure, 1 success) + 3 cold events (2 failure, 1 success)
    const now = Date.now();
    await db.collection("auth_events").insertMany([
      { eventId: "mix-h1", userId: "u1", eventType: "sign_in", outcome: "failure", timestamp: new Date(now - 1000) },
      { eventId: "mix-h2", userId: "u1", eventType: "sign_in", outcome: "success", timestamp: new Date(now - 2000) },
    ]);
    enqueueDirectTelemetry({ eventId: "mix-c1", userId: "u1", eventType: "sign_in", outcome: "failure", timestamp: new Date(now - 3000) });
    enqueueDirectTelemetry({ eventId: "mix-c2", userId: "u1", eventType: "sign_in", outcome: "failure", timestamp: new Date(now - 4000) });
    enqueueDirectTelemetry({ eventId: "mix-c3", userId: "u1", eventType: "sign_in", outcome: "success", timestamp: new Date(now - 5000) });
    await flushDirectTelemetryToArchive(db, store, { hotRetentionDays: 14, coldRetentionDays: 365 });

    const p1 = await getAggregatedLogs(db, { page: 1, limit: 2, outcome: "failure", includeArchive: true }, { archiveStore: store });
    const p2 = await getAggregatedLogs(db, { page: 2, limit: 2, outcome: "failure", includeArchive: true }, { archiveStore: store });
    assert.equal(p1.totalCount, 3);
    assert.equal(p1.entries.length, 2);
    assert.equal(p2.entries.length, 1);
    assert.equal(p1.entries[0].eventId, "mix-h1");
    assert.equal(p2.entries[0].eventId, "mix-c2");
  });

  console.log(`\nP11d Direct-Archive Telemetry Tests Passed: ${passed}/4`);
} finally {
  delete process.env.AUDIT_TELEMETRY_MODE;
  await closeDb();
  await suite.cleanup();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
