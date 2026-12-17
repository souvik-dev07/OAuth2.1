import assert from "node:assert/strict";
import { ObjectId } from "mongodb";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p11a_audit_scalability");
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = "a".repeat(32);
process.env.GATEWAY_SECRET = "g".repeat(32);
process.env.AUTH_ISSUER = "http://127.0.0.1:3000";
process.env.BETTER_AUTH_URL = "http://127.0.0.1:3000";
process.env.FRONTEND_URL = "http://127.0.0.1:5173";
process.env.NODE_ENV = "test";
process.env.PASSWORD_SCREENING_MODE = "disabled";

const { default: app } = await import("../../src/app.ts");
const { getDb, closeDb, calculateMongoConnectionBudget, resolveMongoPoolOptions } = await import(
  "../../src/infrastructure/database/mongo.ts"
);
const { ensureTtlIndexes, dropRedundantAuthEventIndexes } = await import(
  "../../src/infrastructure/database/indexes.ts"
);
const { prepareOwnerExport } = await import("../../src/modules/identity/privacy/owner-export.ts");
const { evaluatePreIssuanceLoginRisk } = await import("../../src/security/device/trusted-devices.ts");
const { processNextDeletionCleanupJob } = await import("../../src/modules/identity/privacy/deletion-cleanup.ts");
const {
  writeCriticalAuditEvent,
  flushAuditOutbox,
  getAuditOutboxStats,
  resetAuditOutboxForTest,
} = await import("../../src/modules/admin/logs/audit-outbox.ts");
const { recordAuthEvent, recordAdminAudit, __simulateAuthEventStoreFailure } = await import(
  "../../src/modules/admin/logs/audit-events.ts"
);

const db = await getDb();
await ensureTtlIndexes();

let passed = 0;
async function test(name: string, fn: () => Promise<void>) {
  await fn();
  console.log(`[PASS] ${name}`);
  passed += 1;
}

try {
  await test("1. owner-export uses canonical timestamp ordering with legacy createdAt fallback", async () => {
    const oid = new ObjectId();
    const uid = oid.toString();
    await db.collection("user").insertOne({ _id: oid, id: uid, email: "exp@example.com", name: "Exp User", emailVerified: true });
    const tOld = new Date("2026-01-01T00:00:00Z");
    const tMidLegacy = new Date("2026-06-01T00:00:00Z");
    const tNew = new Date("2026-12-01T00:00:00Z");
    await db.collection("auth_events").insertMany([
      { userId: uid, eventType: "sign_in", outcome: "success", timestamp: tOld },
      { userId: uid, eventType: "sign_in", outcome: "failure", createdAt: tMidLegacy },
      { userId: uid, eventType: "oauth_authorize", outcome: "success", timestamp: tNew },
    ]);
    const payload = await prepareOwnerExport(db, uid);
    assert.ok(payload);
    assert.equal(payload.securityHistory.length, 3);
    assert.equal(payload.securityHistory[0].createdAt, tNew.toISOString());
    assert.equal(payload.securityHistory[1].createdAt, tMidLegacy.toISOString());
    assert.equal(payload.securityHistory[2].createdAt, tOld.toISOString());
  });

  await test("2. suspicious-login failure query uses compound IXSCAN and detects concurrent failures", async () => {
    const uid = "p11a-risk-user";
    await db.collection("user").insertOne({ id: uid, email: "risk@example.com", role: "user" });
    const now = new Date();
    // Concurrent failure writes
    await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        recordAuthEvent({
          userId: uid,
          eventType: "sign_in",
          outcome: "failure",
          timestamp: new Date(now.getTime() - i * 1000),
          ipAddress: "198.51.100.10",
        })
      )
    );
    const fifteenMinAgo = new Date(now.getTime() - 15 * 60 * 1000);
    const explain = await db
      .collection("auth_events")
      .find({ userId: uid, outcome: "failure", timestamp: { $gte: fifteenMinAgo } })
      .explain("executionStats");
    assert.equal(explain.queryPlanner?.winningPlan?.inputStage?.stage, "IXSCAN");
    assert.equal(explain.queryPlanner?.winningPlan?.inputStage?.indexName, "userId_1_outcome_1_timestamp_-1");
    assert.equal(explain.executionStats?.nReturned, 6);
    assert.equal(explain.executionStats?.totalDocsExamined, 6);

    const risk = await evaluatePreIssuanceLoginRisk(db, {
      user: { id: uid, role: "user" },
      signals: { ipAddress: "198.51.100.10" },
    });
    assert.ok(risk.reasons.includes("repeated_auth_failures"));
  });

  await test("3. account deletion redacts directly and indirectly identifying fields in auth_events and admin_audit", async () => {
    const uid = "p11a-delete-user";
    await db.collection("user").insertOne({ id: uid, email: "del@example.com", name: "Del User", status: "deleting" });
    await db.collection("auth_events").insertOne({
      userId: uid,
      eventType: "sign_in",
      outcome: "success",
      targetIdentifier: "del@example.com",
      ipAddress: "203.0.113.5",
      userAgent: "Mozilla/5.0",
      sessionId: "sess-del-1",
      details: { email: "del@example.com" },
      timestamp: new Date(),
    });
    await db.collection("admin_audit").insertOne({
      actorUserId: uid,
      actorEmail: "del@example.com",
      action: "user_self_action",
      ipAddress: "203.0.113.5",
      timestamp: new Date(),
    });
    await db.collection("deletion_jobs").insertOne({
      operationId: "op-del-1",
      userId: uid,
      state: "deleting",
      fence: 0,
      updatedAt: new Date(),
    });
    await db.collection("deletion_ledger").insertOne({ userId: uid, status: "deleting" });

    const processed = await processNextDeletionCleanupJob(db);
    assert.equal(processed, true);

    const redactedAuth = await db.collection("auth_events").findOne({ redactedReason: "account_deleted" });
    assert.ok(redactedAuth);
    assert.equal(redactedAuth.userId, null);
    assert.equal(redactedAuth.targetIdentifier, null);
    assert.equal(redactedAuth.ipAddress, null);
    assert.equal(redactedAuth.userAgent, null);
    assert.equal(redactedAuth.sessionId, null);
    assert.equal(redactedAuth.details, undefined);

    const redactedAdmin = await db.collection("admin_audit").findOne({ action: "user_self_action" });
    assert.ok(redactedAdmin);
    assert.equal(redactedAdmin.actorUserId, "deleted");
    assert.equal(redactedAdmin.actorEmail, null);
    assert.equal(redactedAdmin.ipAddress, null);
  });

  await test("4. critical audit outbox survives simulated outage and recovers idempotently", async () => {
    resetAuditOutboxForTest();
    __simulateAuthEventStoreFailure(true);
    await recordAdminAudit({
      actorUserId: "admin-1",
      action: "client_policy_update",
      targetClientId: "client-1",
      timestamp: new Date(),
    });
    await recordAuthEvent({
      userId: "user-lockdown",
      eventType: "credential_compromise_lockdown",
      outcome: "denied",
      timestamp: new Date(),
    });
    __simulateAuthEventStoreFailure(false);

    const statsDuringOutage = getAuditOutboxStats();
    assert.equal(statsDuringOutage.queuedToWal + statsDuringOutage.memoryQueueLength, 2);

    const flushed = await flushAuditOutbox(db);
    assert.equal(flushed, 2);
    assert.equal(getAuditOutboxStats().memoryQueueLength, 0);

    // Verify idempotency via eventId
    const res1 = await writeCriticalAuditEvent(
      "admin_audit",
      { eventId: "idemp-evt-1", action: "test_idemp", timestamp: new Date() },
      { database: db }
    );
    const res2 = await writeCriticalAuditEvent(
      "admin_audit",
      { eventId: "idemp-evt-1", action: "test_idemp", timestamp: new Date() },
      { database: db }
    );
    assert.equal(res1.delivered, true);
    assert.equal(res2.delivered, true);
    const count = await db.collection("admin_audit").countDocuments({ eventId: "idemp-evt-1" });
    assert.equal(count, 1);
  });

  await test("5. MongoDB pool config defaults for Lambda and budget validation", async () => {
    const budgetOk = calculateMongoConnectionBudget({ concurrency: 500, maxPoolSize: 2, minPoolSize: 0, monitoringSocketsPerProcess: 2, budgetLimit: 2500 });
    assert.equal(budgetOk.maxTotalConnections, 2000);
    assert.equal(budgetOk.withinBudget, true);

    const budgetOver = calculateMongoConnectionBudget({ concurrency: 500, maxPoolSize: 10, minPoolSize: 1, budgetLimit: 1500 });
    assert.equal(budgetOver.maxTotalConnections, 6000);
    assert.equal(budgetOver.withinBudget, false);

    assert.throws(() => calculateMongoConnectionBudget({ concurrency: 10, maxPoolSize: 2, minPoolSize: 5 }));

    const prevLambda = process.env.AWS_LAMBDA_FUNCTION_NAME;
    process.env.AWS_LAMBDA_FUNCTION_NAME = "swyra-auth-prod";
    const opts = resolveMongoPoolOptions();
    assert.equal(opts.maxPoolSize, 2);
    assert.equal(opts.minPoolSize, 0);
    if (prevLambda === undefined) delete process.env.AWS_LAMBDA_FUNCTION_NAME;
    else process.env.AWS_LAMBDA_FUNCTION_NAME = prevLambda;
  });

  await test("6. redundant timestamp_-1 index is safely dropped only when timestamp_1 exists", async () => {
    await db.collection("auth_events").createIndex({ timestamp: -1 });
    const dropped = await dropRedundantAuthEventIndexes(db);
    assert.deepEqual(dropped, ["timestamp_-1"]);
    const indexes = await db.collection("auth_events").indexes();
    assert.ok(indexes.some((i: any) => i.name === "timestamp_1"));
    assert.ok(!indexes.some((i: any) => i.name === "timestamp_-1"));
  });

  await test("7. unauthorized audit-log access is rejected fail-closed", async () => {
    const res = await app.fetch(new Request("http://127.0.0.1:3000/api/admin/logs"));
    assert.ok(res.status === 401 || res.status === 403, `Expected 401/403, got ${res.status}`);
  });

  console.log(`\nP11a Audit & Scalability Tests Passed: ${passed}/7`);
} finally {
  await closeDb();
  await suite.cleanup();
}
