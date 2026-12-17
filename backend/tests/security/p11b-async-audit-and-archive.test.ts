import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ObjectId } from "mongodb";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-p11b-"));
process.env.AUDIT_FALLBACK_WAL_PATH = path.join(tmpDir, "audit-wal.jsonl");

const suite = await setupSuiteDatabase("p11b_async_audit_archive");
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = "a".repeat(32);
process.env.GATEWAY_SECRET = "g".repeat(32);
process.env.AUTH_ISSUER = "http://127.0.0.1:3000";
process.env.BETTER_AUTH_URL = "http://127.0.0.1:3000";
process.env.FRONTEND_URL = "http://127.0.0.1:5173";
process.env.NODE_ENV = "test";
process.env.PASSWORD_SCREENING_MODE = "disabled";

const { getDb, closeDb, calculateMongoConnectionBudget } = await import("../../src/infrastructure/database/mongo.ts");
const { ensureTtlIndexes } = await import("../../src/infrastructure/database/indexes.ts");
const { prepareOwnerExport } = await import("../../src/modules/identity/privacy/owner-export.ts");
const { recordAuthoritativeLoginFailure, evaluatePreIssuanceLoginRisk } = await import(
  "../../src/security/device/trusted-devices.ts"
);
const {
  writeCriticalAuditEvent,
  CriticalAuditOutageError,
  claimAuditOutboxItem,
  flushAuditOutbox,
  enqueueTelemetryEvent,
  flushTelemetryBatch,
  requeueDeadLetterAuditEvents,
  resetAuditOutboxForTest,
  getAuditOutboxStats,
} = await import("../../src/modules/admin/logs/audit-outbox.ts");
const {
  LocalFsArchiveStore,
  ArchiveIntegrityError,
  validateAuditRetentionPolicy,
  archiveHotAuditBatch,
  queryArchivedLogs,
  redactArchivedUserPii,
  enforceAuditRetention,
} = await import("../../src/modules/admin/logs/audit-archive.ts");
const { getAggregatedLogs } = await import("../../src/modules/admin/logs/logs-service.ts");
const { drainAuditWalAtomically, appendAuditWal, readAuditWal } = await import("../../src/modules/admin/logs/audit-wal.ts");
const { redactQueuedAuditForUser } = await import("../../src/modules/admin/logs/audit-outbox.ts");
const { envSchema } = await import("../../src/config/schema.ts");

const db = await getDb();
await ensureTtlIndexes();

let passed = 0;
async function test(name: string, fn: () => Promise<void>) {
  await fn();
  console.log(`[PASS] ${name}`);
  passed += 1;
}

try {
  await test("1. DB outage writes critical audit events to durable WAL and recovers idempotently", async () => {
    resetAuditOutboxForTest();
    const res = await writeCriticalAuditEvent(
      "admin_audit",
      { actorUserId: "admin-wal", action: "wal_recovery_test", timestamp: new Date() },
      { simulateFailure: true }
    );
    assert.equal(res.delivered, false);
    assert.equal(res.durableWal, true);
    assert.equal(readAuditWal().length, 1);

    const flushed = await flushAuditOutbox(db);
    assert.equal(flushed, 1);
    assert.equal(readAuditWal().length, 0);
    assert.equal(await db.collection("admin_audit").countDocuments({ eventId: res.eventId }), 1);
  });

  await test("2. concurrent worker atomic claims and lease fencing prevent double-delivery", async () => {
    await db.collection("audit_outbox").deleteMany({});
    await db.collection("audit_outbox").insertMany([
      {
        eventId: "conc-evt-1",
        targetCollection: "admin_audit",
        doc: { eventId: "conc-evt-1", action: "conc_1", timestamp: new Date() },
        status: "pending",
        attempts: 0,
        fence: 0,
        nextAttemptAt: new Date(Date.now() - 1000),
        createdAt: new Date(Date.now() - 2000),
      },
      {
        eventId: "conc-evt-2",
        targetCollection: "admin_audit",
        doc: { eventId: "conc-evt-2", action: "conc_2", timestamp: new Date() },
        status: "pending",
        attempts: 0,
        fence: 0,
        nextAttemptAt: new Date(Date.now() - 1000),
        createdAt: new Date(Date.now() - 1000),
      },
    ]);

    const [claimA, claimB, claimC] = await Promise.all([
      claimAuditOutboxItem(db, "worker-A"),
      claimAuditOutboxItem(db, "worker-B"),
      claimAuditOutboxItem(db, "worker-C"),
    ]);
    const claimed = [claimA, claimB, claimC].filter((c): c is NonNullable<typeof c> => Boolean(c));
    assert.equal(claimed.length, 2);
    assert.notEqual(claimed[0].eventId, claimed[1].eventId);
    assert.equal(claimed[0].fence, 1);
    assert.equal(claimed[1].fence, 1);

    // Dead-letter recovery check
    await db.collection("audit_outbox").insertOne({
      eventId: "dlq-evt-1",
      targetCollection: "admin_audit",
      doc: { eventId: "dlq-evt-1", action: "dlq_test", timestamp: new Date() },
      status: "dead_letter",
      attempts: 10,
      fence: 3,
      nextAttemptAt: new Date(),
      createdAt: new Date(),
    });
    const requeued = await requeueDeadLetterAuditEvents(db, 10);
    assert.equal(requeued, 1);
  });

  await test("3. authoritative failure state triggers risk gate immediately despite async audit lag", async () => {
    const uid = "p11b-auth-state-user";
    await db.collection("user").insertOne({ id: uid, email: "state@example.com", role: "user" });
    for (let i = 0; i < 5; i++) {
      await recordAuthoritativeLoginFailure(db, uid);
    }
    // Note: 0 rows in auth_events for uid!
    assert.equal(await db.collection("auth_events").countDocuments({ userId: uid }), 0);
    const risk = await evaluatePreIssuanceLoginRisk(db, {
      user: { id: uid, role: "user" },
      signals: { ipAddress: "198.51.100.77" },
    });
    assert.ok(risk.reasons.includes("repeated_auth_failures"));
    assert.equal(risk.requireStepUp, true);
  });

  await test("4. canonical legacy export ordering merges before pagination", async () => {
    const oid = new ObjectId();
    const uid = oid.toString();
    await db.collection("user").insertOne({ _id: oid, id: uid, email: "merge@example.com", name: "Merge", emailVerified: true });
    // Insert 5 older timestamp docs + 1 newer legacy createdAt-only doc, then paginate maxSecurityEvents=3
    const olderDocs = Array.from({ length: 5 }, (_, i) => ({
      userId: uid,
      eventType: "sign_in",
      outcome: "success",
      timestamp: new Date(`2026-01-0${i + 1}T00:00:00Z`),
    }));
    const newerLegacy = {
      userId: uid,
      eventType: "oauth_authorize",
      outcome: "success",
      createdAt: new Date("2026-12-10T00:00:00Z"),
    };
    await db.collection("auth_events").insertMany([...olderDocs, newerLegacy]);

    const payload = await prepareOwnerExport(db, uid, { maxSecurityEvents: 3 });
    assert.ok(payload);
    assert.equal(payload.bounds.securityEventsTruncated, true);
    assert.equal(payload.securityHistory.length, 3);
    assert.equal(payload.securityHistory[0].createdAt, "2026-12-10T00:00:00.000Z");
  });

  await test("5. queued events never resurrect deleted-account PII", async () => {
    const delUid = "p11b-deleted-resurrect";
    await db.collection("deletion_ledger").insertOne({ userId: delUid, status: "purged", committedAt: new Date() });

    enqueueTelemetryEvent({
      eventId: "resurrect-1",
      userId: delUid,
      eventType: "sign_in",
      outcome: "success",
      targetIdentifier: "victim@example.com",
      ipAddress: "203.0.113.99",
      userAgent: "SecretAgent",
      sessionId: "sess-res",
      timestamp: new Date(),
    });
    const flushed = await flushTelemetryBatch(db, 10);
    assert.equal(flushed, 1);

    const stored = await db.collection("auth_events").findOne({ eventId: "resurrect-1" });
    assert.ok(stored);
    assert.equal(stored.userId, null);
    assert.equal(stored.targetIdentifier, null);
    assert.equal(stored.ipAddress, null);
    assert.equal(stored.userAgent, null);
    assert.equal(stored.sessionId, null);
    assert.equal(stored.redactedReason, "account_deleted");
    assert.ok(getAuditOutboxStats().redactedBeforeDelivery >= 1);
  });

  await test("6. hot/cold archive writes immutable gzipped JSONL batches, queries selectively, and redacts on deletion", async () => {
    assert.throws(() => validateAuditRetentionPolicy({ hotRetentionDays: 30, coldRetentionDays: 10 }));
    const policy = validateAuditRetentionPolicy({ hotRetentionDays: 14, coldRetentionDays: 365 });
    const archiveDir = path.join(tmpDir, "archive");
    const store = new LocalFsArchiveStore(archiveDir);

    const tOld = new Date("2026-01-15T10:00:00Z");
    const tNew = new Date("2026-03-15T10:00:00Z");
    await db.collection("auth_events").insertMany([
      { eventId: "arch-1", userId: "arch-user-1", targetIdentifier: "a@example.com", eventType: "sign_in", outcome: "success", clientId: "c-alpha", timestamp: tOld },
      { eventId: "arch-2", userId: "arch-user-2", targetIdentifier: "b@example.com", eventType: "oauth_token", outcome: "failure", clientId: "c-beta", timestamp: tNew },
    ]);

    const batch1 = await archiveHotAuditBatch(db, store, policy, { olderThanDate: new Date("2026-02-01T00:00:00Z") });
    assert.ok(batch1);
    const batch2 = await archiveHotAuditBatch(db, store, policy, { olderThanDate: new Date("2026-04-01T00:00:00Z") });
    assert.ok(batch2);
    assert.notEqual(batch1.objectKey, batch2.objectKey);

    // Immutability check: putObject with existing key must reject overwrite
    await assert.rejects(() => store.putObject(batch1.objectKey, Buffer.from("tamper")));

    // Selective historical query scans only 1 of 2 batches
    const q = await queryArchivedLogs(db, store, { page: 1, limit: 10, clientId: "c-beta" });
    assert.equal(q.scannedBatches, 1);
    assert.equal(q.entries.length, 1);
    assert.equal(q.entries[0].clientId, "c-beta");

    // Archive redaction on account deletion
    const updatedBatches = await redactArchivedUserPii(db, store, "arch-user-1");
    assert.equal(updatedBatches, 1);
    const qAfter = await queryArchivedLogs(db, store, { page: 1, limit: 10, clientId: "c-alpha" });
    assert.equal(qAfter.entries[0].userId, "deleted");
    assert.equal(qAfter.entries[0].userEmail, null);
  });

  await test("7. deployment connection budget accounts for monitoring sockets and worker processes", async () => {
    const budget = calculateMongoConnectionBudget({
      concurrency: 100,
      maxPoolSize: 2,
      minPoolSize: 0,
      monitoringSocketsPerProcess: 2,
      workerProcesses: 2,
      workerMaxPoolSize: 2,
      budgetLimit: 500,
    });
    // 100 * (2 + 2) + 2 * (2 + 2) = 408 <= 500
    assert.equal(budget.maxTotalConnections, 408);
    assert.equal(budget.withinBudget, true);
  });

  await test("8. atomic WAL rotation never truncates concurrent appends, and Lambda /tmp is never treated as durable", async () => {
    resetAuditOutboxForTest();
    appendAuditWal({ eventId: "wal-race-1", targetCollection: "admin_audit", doc: { action: "r1" }, createdAt: new Date().toISOString() });
    let appendedDuringDrain = false;
    const drainRes = await drainAuditWalAtomically(async (rec) => {
      if (!appendedDuringDrain) {
        appendedDuringDrain = true;
        // Concurrent append while drain is in progress
        appendAuditWal({ eventId: "wal-race-2", targetCollection: "admin_audit", doc: { action: "r2" }, createdAt: new Date().toISOString() });
      }
      assert.equal(rec.eventId, "wal-race-1");
    });
    assert.equal(drainRes.delivered, 1);
    const remaining = readAuditWal();
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0].eventId, "wal-race-2");

    // Lambda /tmp must NOT be treated as durable when AUDIT_FALLBACK_WAL_PATH is unset -> fail closed
    const prevWal = process.env.AUDIT_FALLBACK_WAL_PATH;
    const prevLambda = process.env.AWS_LAMBDA_FUNCTION_NAME;
    delete process.env.AUDIT_FALLBACK_WAL_PATH;
    process.env.AWS_LAMBDA_FUNCTION_NAME = "swyra-lambda-test";
    await assert.rejects(
      () =>
        writeCriticalAuditEvent(
          "admin_audit",
          { action: "lambda_outage_test", timestamp: new Date() },
          { simulateFailure: true }
        ),
      CriticalAuditOutageError
    );
    assert.ok(getAuditOutboxStats().unrecoverableCriticalDrops >= 1);
    if (prevWal !== undefined) process.env.AUDIT_FALLBACK_WAL_PATH = prevWal;
    if (prevLambda === undefined) delete process.env.AWS_LAMBDA_FUNCTION_NAME;
    else process.env.AWS_LAMBDA_FUNCTION_NAME = prevLambda;
  });

  await test("9. telemetry batch is preserved on DB failure and redacted on queued deletion", async () => {
    resetAuditOutboxForTest();
    enqueueTelemetryEvent({ eventId: "tel-fail-1", userId: "u-tel-del", eventType: "sign_in", outcome: "success", timestamp: new Date() });
    enqueueTelemetryEvent({ eventId: "tel-fail-2", userId: "u-tel-keep", eventType: "sign_in", outcome: "success", timestamp: new Date() });

    const failingDb = {
      collection: (name: string) =>
        name === "deletion_ledger"
          ? { findOne: async () => null }
          : { bulkWrite: async () => { throw new Error("Simulated DB outage"); } },
    };
    await assert.rejects(() => flushTelemetryBatch(failingDb, 10));
    assert.equal(getAuditOutboxStats().telemetryBufferLength, 2);

    // Concurrent account deletion scrubs pending telemetry before recovery flush
    const scrubbed = redactQueuedAuditForUser("u-tel-del");
    assert.equal(scrubbed, 1);
    const flushed = await flushTelemetryBatch(db, 10);
    assert.equal(flushed, 2);
    const doc1 = await db.collection("auth_events").findOne({ eventId: "tel-fail-1" });
    assert.equal(doc1.userId, null);
    assert.equal(doc1.redactedReason, "account_deleted");
  });

  await test("10. hot/cold deduplication, stable page-2 pagination, archive sha256 integrity, retention, and off-by-default flags", async () => {
    const parsedDefaults = envSchema.parse({
      NODE_ENV: "test",
      MONGO_URI: "mongodb://127.0.0.1:27017/test",
      BETTER_AUTH_SECRET: "a".repeat(32),
      BETTER_AUTH_URL: "http://127.0.0.1:3000",
      FRONTEND_URL: "http://127.0.0.1:5173",
      AUTH_ISSUER: "http://127.0.0.1:3000",
    });
    assert.equal(parsedDefaults.AUDIT_ASYNC_MODE, "false");
    assert.equal(parsedDefaults.AUDIT_ARCHIVE_ENABLED, "false");

    await db.collection("auth_events").deleteMany({});
    await db.collection("admin_audit").deleteMany({});
    await db.collection("session").deleteMany({});
    await db.collection("audit_archive_manifests").deleteMany({});
    const store = new LocalFsArchiveStore(path.join(tmpDir, "archive-dedup"));
    const policy = validateAuditRetentionPolicy({ hotRetentionDays: 1, coldRetentionDays: 30 });

    const baseMs = Date.now() - 5 * 24 * 3600 * 1000;
    await db.collection("auth_events").insertMany(
      Array.from({ length: 4 }, (_, i) => ({
        eventId: `dedup-evt-${i}`,
        userId: `u-dedup-${i}`,
        eventType: "sign_in",
        outcome: "success",
        timestamp: new Date(baseMs + i * 1000),
      }))
    );

    const archived = await archiveHotAuditBatch(db, store, policy, { olderThanDate: new Date() });
    assert.ok(archived);
    // All 4 docs exist in BOTH hot auth_events and cold archive; merged query must deduplicate to 4 total and paginate stably
    const p1 = await getAggregatedLogs(db, { page: 1, limit: 2, includeArchive: true }, { archiveStore: store });
    const p2 = await getAggregatedLogs(db, { page: 2, limit: 2, includeArchive: true }, { archiveStore: store });
    assert.equal(p1.totalCount, 4);
    assert.equal(p1.entries.length, 2);
    assert.equal(p2.entries.length, 2);
    assert.notEqual(p1.entries[0].eventId, p2.entries[0].eventId);

    // Retention enforcement purges only archived hot records
    const ret = await enforceAuditRetention(db, store, policy);
    assert.equal(ret.purgedHotCount, 4);

    // Tampered archive object triggers ArchiveIntegrityError
    await store.overwriteRedactedObject(archived.objectKey, Buffer.from("corrupted-gzip-data"));
    await assert.rejects(() => queryArchivedLogs(db, store, { page: 1, limit: 10 }), ArchiveIntegrityError);
  });

  console.log(`\nP11b Async Audit & Archive Tests Passed: ${passed}/10`);
} finally {
  await closeDb();
  await suite.cleanup();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
