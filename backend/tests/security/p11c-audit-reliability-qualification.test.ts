import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-p11c-"));
process.env.AUDIT_FALLBACK_WAL_PATH = path.join(tmpDir, "audit-wal.jsonl");

const suite = await setupSuiteDatabase("p11c_reliability_qual");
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
const {
  writeCriticalAuditEvent,
  CriticalAuditOutageError,
  consumeAuditSqsBatch,
  resetAuditOutboxForTest,
} = await import("../../src/modules/admin/logs/audit-outbox.ts");
const {
  LocalFsArchiveStore,
  validateAuditRetentionPolicy,
  archiveHotAuditBatch,
  queryArchivedLogs,
  enforceAuditRetention,
} = await import("../../src/modules/admin/logs/audit-archive.ts");
const { getAggregatedLogs } = await import("../../src/modules/admin/logs/logs-service.ts");

const db = await getDb();
await ensureTtlIndexes();

// Minimal local HTTP SQS server for real SendMessage / ReceiveMessage / DeleteMessage / visibility timeout testing
interface SqsRow {
  messageId: string;
  body: string;
  receiptHandle: string;
  receiveCount: number;
  visibleAt: number;
}
const sqsQueue: SqsRow[] = [];
const sqsServer = http.createServer((req, res) => {
  const chunks: Buffer[] = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const params = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
    const action = params.get("Action");
    res.writeHead(200, { "Content-Type": "text/xml" });
    if (action === "SendMessage") {
      const id = `msg-${sqsQueue.length + 1}`;
      sqsQueue.push({
        messageId: id,
        body: params.get("MessageBody") || "",
        receiptHandle: `rh-${id}`,
        receiveCount: 0,
        visibleAt: 0,
      });
      res.end(`<SendMessageResponse><SendMessageResult><MessageId>${id}</MessageId></SendMessageResult></SendMessageResponse>`);
      return;
    }
    if (action === "ReceiveMessage") {
      const max = Number(params.get("MaxNumberOfMessages") || "10");
      const visSec = Number(params.get("VisibilityTimeout") || "30");
      const now = Date.now();
      const picked = sqsQueue.filter((m) => m.visibleAt <= now).slice(0, max);
      for (const m of picked) {
        m.receiveCount += 1;
        m.visibleAt = now + visSec * 1000;
        m.receiptHandle = `rh-${m.messageId}-${m.receiveCount}`;
      }
      const xmlMsgs = picked
        .map(
          (m) =>
            `<Message><MessageId>${m.messageId}</MessageId><ReceiptHandle>${m.receiptHandle}</ReceiptHandle>` +
            `<Body>${m.body.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")}</Body>` +
            `<Attribute><Name>ApproximateReceiveCount</Name><Value>${m.receiveCount}</Value></Attribute></Message>`
        )
        .join("");
      res.end(`<ReceiveMessageResponse><ReceiveMessageResult>${xmlMsgs}</ReceiveMessageResult></ReceiveMessageResponse>`);
      return;
    }
    if (action === "DeleteMessage") {
      const rh = params.get("ReceiptHandle");
      const idx = sqsQueue.findIndex((m) => m.receiptHandle === rh);
      if (idx >= 0) sqsQueue.splice(idx, 1);
      res.end(`<DeleteMessageResponse/>`);
      return;
    }
    res.end(`<ErrorResponse/>`);
  });
});

await new Promise<void>((resolve) => sqsServer.listen(0, "127.0.0.1", () => resolve()));
const sqsAddr = sqsServer.address() as any;
const sqsUrl = `http://127.0.0.1:${sqsAddr.port}/000000000000/audit-queue`;

let passed = 0;
async function test(name: string, fn: () => Promise<void>) {
  await fn();
  console.log(`[PASS] ${name}`);
  passed += 1;
}

try {
  await test("1. total MongoDB/SQS/WAL outage fails closed with CriticalAuditOutageError", async () => {
    resetAuditOutboxForTest();
    const prevWal = process.env.AUDIT_FALLBACK_WAL_PATH;
    const prevLambda = process.env.AWS_LAMBDA_FUNCTION_NAME;
    const prevQueue = process.env.AUDIT_QUEUE_URL;
    delete process.env.AUDIT_FALLBACK_WAL_PATH;
    delete process.env.AUDIT_QUEUE_URL;
    process.env.AWS_LAMBDA_FUNCTION_NAME = "swyra-p11c-lambda";

    await assert.rejects(
      () =>
        writeCriticalAuditEvent(
          "admin_audit",
          { action: "critical_policy_change", timestamp: new Date() },
          { simulateFailure: true }
        ),
      CriticalAuditOutageError
    );

    if (prevWal !== undefined) process.env.AUDIT_FALLBACK_WAL_PATH = prevWal;
    if (prevLambda !== undefined) process.env.AWS_LAMBDA_FUNCTION_NAME = prevLambda;
    else delete process.env.AWS_LAMBDA_FUNCTION_NAME;
    if (prevQueue !== undefined) process.env.AUDIT_QUEUE_URL = prevQueue;
  });

  await test("2. real SQS delivery, consumer crash/retry, idempotent duplicate handling, and DLQ redrive", async () => {
    resetAuditOutboxForTest();
    sqsQueue.length = 0;
    process.env.AUDIT_QUEUE_URL = sqsUrl;
    const prevLambda = process.env.AWS_LAMBDA_FUNCTION_NAME;
    process.env.AWS_LAMBDA_FUNCTION_NAME = "swyra-p11c-lambda";

    // Primary DB simulated outage -> falls back to SQS SendMessage
    const pub = await writeCriticalAuditEvent(
      "admin_audit",
      { actorUserId: "admin-sqs", action: "sqs_e2e_event", timestamp: new Date() },
      { simulateFailure: true }
    );
    assert.equal(pub.durableQueue, true);
    assert.equal(sqsQueue.length, 1);

    // Simulate consumer crash mid-flight on first receive (failing DB write, 1s visibility)
    const crashingDb = {
      collection: () => ({
        findOne: async () => null,
        updateOne: async () => {
          throw new Error("Simulated worker crash / DB timeout");
        },
      }),
    };
    const pass1 = await consumeAuditSqsBatch(crashingDb, sqsUrl, { maxReceiveCount: 3, visibilityTimeoutSec: 0 });
    assert.equal(pass1.failed, 1);
    assert.equal(sqsQueue.length, 1); // Message retained for redelivery

    // Duplicate delivery check: push duplicate eventId to SQS, then recover with real DB
    sqsQueue.push({
      messageId: "dup-1",
      body: sqsQueue[0].body,
      receiptHandle: "rh-dup-1",
      receiveCount: 0,
      visibleAt: 0,
    });
    const pass2 = await consumeAuditSqsBatch(db, sqsUrl, { maxReceiveCount: 3, visibilityTimeoutSec: 1 });
    assert.equal(pass2.processed, 2);
    assert.equal(sqsQueue.length, 0);
    assert.equal(await db.collection("admin_audit").countDocuments({ eventId: pub.eventId }), 1);

    // MaxReceiveCount -> dead_letter in audit_outbox
    sqsQueue.push({
      messageId: "poison-1",
      body: JSON.stringify({ eventId: "poison-evt-1", targetCollection: "admin_audit", doc: { action: "poison" } }),
      receiptHandle: "rh-poison",
      receiveCount: 2,
      visibleAt: 0,
    });
    const pass3 = await consumeAuditSqsBatch(crashingDb, sqsUrl, { maxReceiveCount: 3, visibilityTimeoutSec: 0 });
    assert.equal(pass3.failed, 1);

    // On real DB, simulate a message reaching maxReceiveCount on a failing collection write
    const failWriteRealOutboxDb = {
      collection: (name: string) =>
        name === "audit_outbox"
          ? db.collection("audit_outbox")
          : {
              findOne: async () => null,
              updateOne: async () => {
                throw new Error("Persistent payload error");
              },
            },
    };
    sqsQueue[0].receiveCount = 2; // next receive is #3 === maxReceiveCount
    const pass4 = await consumeAuditSqsBatch(failWriteRealOutboxDb, sqsUrl, { maxReceiveCount: 3, visibilityTimeoutSec: 1 });
    assert.equal(pass4.deadLettered, 1);
    assert.equal(sqsQueue.length, 0);
    const dlqDoc = await db.collection("audit_outbox").findOne({ eventId: "poison-evt-1" });
    assert.equal(dlqDoc?.status, "dead_letter");

    delete process.env.AUDIT_QUEUE_URL;
    if (prevLambda !== undefined) process.env.AWS_LAMBDA_FUNCTION_NAME = prevLambda;
    else delete process.env.AWS_LAMBDA_FUNCTION_NAME;
  });

  await test("3. cold archive retention deletes actual .jsonl.gz objects and preserves manifests if object delete fails", async () => {
    await db.collection("auth_events").deleteMany({});
    await db.collection("audit_archive_manifests").deleteMany({});
    const archDir = path.join(tmpDir, "ret-arch");
    const store = new LocalFsArchiveStore(archDir);
    const policy = validateAuditRetentionPolicy({ hotRetentionDays: 1, coldRetentionDays: 1 });

    const oldTs = new Date(Date.now() - 10 * 24 * 3600 * 1000);
    await db.collection("auth_events").insertOne({
      eventId: "ret-evt-1",
      userId: "u-ret",
      eventType: "sign_in",
      outcome: "success",
      timestamp: oldTs,
    });
    const batch = await archiveHotAuditBatch(db, store, policy, { olderThanDate: new Date() });
    assert.ok(batch);
    const filePath = path.join(archDir, batch.objectKey);
    assert.equal(fs.existsSync(filePath), true);

    // If store.deleteObject fails, manifest must NOT be deleted
    const failingStore = {
      ...store,
      putObject: store.putObject.bind(store),
      getObject: store.getObject.bind(store),
      deleteObject: async () => {
        throw new Error("Simulated S3 delete failure");
      },
    };
    const failRet = await enforceAuditRetention(db, failingStore, policy);
    assert.equal(failRet.failedColdDeletions, 1);
    assert.equal(await db.collection("audit_archive_manifests").countDocuments({ batchId: batch.batchId }), 1);

    // With working store, both file and manifest are deleted
    const okRet = await enforceAuditRetention(db, store, policy);
    assert.equal(okRet.purgedColdObjects, 1);
    assert.equal(okRet.purgedExpiredManifests, 1);
    assert.equal(fs.existsSync(filePath), false);
  });

  await test("4. historical dashboard pagination and totals across 25 manifests (>20) with bounded reads", async () => {
    await db.collection("auth_events").deleteMany({});
    await db.collection("admin_audit").deleteMany({});
    await db.collection("session").deleteMany({});
    await db.collection("audit_archive_manifests").deleteMany({});
    const store = new LocalFsArchiveStore(path.join(tmpDir, "many-manifests"));
    const policy = validateAuditRetentionPolicy({ hotRetentionDays: 1, coldRetentionDays: 365 });

    // Create 25 archive manifests (2 events each = 50 total)
    const baseMs = Date.now() - 30 * 24 * 3600 * 1000;
    for (let m = 0; m < 25; m++) {
      await db.collection("auth_events").insertMany([
        { eventId: `m${m}-0`, userId: "u-many", eventType: "sign_in", outcome: "success", timestamp: new Date(baseMs + m * 10_000) },
        { eventId: `m${m}-1`, userId: "u-many", eventType: "sign_in", outcome: "success", timestamp: new Date(baseMs + m * 10_000 + 1000) },
      ]);
      await archiveHotAuditBatch(db, store, policy, { olderThanDate: new Date() });
    }
    await enforceAuditRetention(db, store, policy); // purge hot so all 50 live only in cold

    const q1 = await queryArchivedLogs(db, store, { page: 1, limit: 5 });
    assert.equal(q1.totalArchiveCount, 50);
    assert.ok(q1.scannedBatches <= 4, `Expected bounded archive read <=4 batches for page 1, got ${q1.scannedBatches}`);

    // Page 6 (items 26..30) spans beyond the old 20-manifest cap
    const page6 = await getAggregatedLogs(db, { page: 6, limit: 5, includeArchive: true }, { archiveStore: store });
    assert.equal(page6.totalCount, 50);
    assert.equal(page6.totalPages, 10);
    assert.equal(page6.entries.length, 5);
  });

  console.log(`\nP11c Audit Reliability Qualification Tests Passed: ${passed}/4`);
} finally {
  sqsServer.close();
  await closeDb();
  await suite.cleanup();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
