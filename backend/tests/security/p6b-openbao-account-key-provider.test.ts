import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { after, describe, it } from "node:test";
import { ObjectId } from "mongodb";
import { startOpenBaoTestServer, startOpenBaoTlsScopedServer } from "../fixtures/openbao-test-server";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p6b_openbao_kms");
const bao = await startOpenBaoTestServer();
const baoTls = await startOpenBaoTlsScopedServer();

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = "openbao-secret-at-least-32-characters-ok";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = "test-google-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-secret";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32";
process.env.INTERNAL_GATEWAY_SECRET = "g".repeat(32);
process.env.IDENTITY_REGISTRATION_MODE = "verified";
process.env.IDENTITY_MAIL_TRANSPORT = "test_sink";
process.env.IDENTITY_OTP_VERIFIER_KEY_REF = "otp-openbao-secret-at-least-32-chars-ok";
process.env.IDENTITY_LOOKUP_KEY_REF = "lookup-openbao-secret-at-least-32-chars";
process.env.IDENTITY_MAIL_PAYLOAD_KEY_REF = "mail-openbao-secret-at-least-32-chars-ok";
process.env.ACCOUNT_KEY_PROVIDER = "openbao";
process.env.OPENBAO_ADDR = bao.address;
process.env.OPENBAO_TOKEN = bao.token;
delete process.env.AWS_ACCESS_KEY_ID;
delete process.env.AWS_SECRET_ACCESS_KEY;

const { envSchema } = await import("../../src/config/schema");
const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { default: app } = await import("../../src/app");
const { getTestMailSinkMessages, clearTestMailSink } = await import("../../src/infrastructure/mail/mail-service");
const { AccountKeyAccessError } = await import("../../src/modules/identity/accounts/account-key-provider");
const { AwsKmsAccountKeyProvider, createMongoAwsKmsKeyStore } = await import("../../src/modules/identity/accounts/aws-kms-account-key-provider");
const { OpenBaoAccountKeyProvider } = await import("../../src/modules/identity/accounts/openbao-account-key-provider");
const { createConfiguredAccountKeyProvider } = await import("../../src/modules/identity/accounts/key-provider-factory");
const { sealProtectedField, openProtectedField } = await import("../../src/modules/identity/profile/protected-envelope");
const { processNextDeletionCleanupJob, restoreSnapshotInQuarantine } = await import("../../src/modules/identity/privacy/deletion-cleanup");
const { startDeletionReconcileWorker } = await import("../../src/workers/deletion");
const { getBrowserSessionCookieName } = await import("../../src/modules/identity/sessions/browser-session-registry");

function hdrs(extra: Record<string, string> = {}) {
  return { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": "10.66.0.1", ...extra };
}

function cookiePair(res: Response, name: string): string {
  const raw = (res.headers as any).getSetCookie?.() || [];
  for (const item of raw) {
    const kv = String(item).split(";")[0].trim();
    if (kv.startsWith(`${name}=`)) return kv;
  }
  return "";
}

describe("P6b Self-Hosted OpenBao Transit Account-Key Management", () => {
  after(async () => {
    await closeDb();
    bao.cleanup();
    baoTls.cleanup();
    await suite.cleanup();
  });

  it("validates OpenBao and AWS KMS config-driven selection and blocks shared/ambiguous key destruction", async () => {
    const db = await getDb();
    const baseProd = {
      NODE_ENV: "production",
      MONGO_URI: "mongodb://127.0.0.1:27017/swyra",
      BETTER_AUTH_SECRET: "a".repeat(32),
      BETTER_AUTH_URL: "https://auth.example.com",
      FRONTEND_URL: "https://app.example.com",
      GOOGLE_CLIENT_ID: "gid",
      GOOGLE_CLIENT_SECRET: "gsec",
      INTERNAL_GATEWAY_SECRET: "g".repeat(32),
    };
    assert.equal(envSchema.safeParse({ ...baseProd, ACCOUNT_KEY_PROVIDER: "openbao", OPENBAO_ADDR: "https://bao.example.com", OPENBAO_TOKEN: "tok" }).success, true);
    assert.equal(envSchema.safeParse({ ...baseProd, ACCOUNT_KEY_PROVIDER: "aws_kms" }).success, true);
    assert.equal(envSchema.safeParse({ ...baseProd, ACCOUNT_KEY_PROVIDER: "in_memory" }).success, false);
    assert.ok(createConfiguredAccountKeyProvider() instanceof OpenBaoAccountKeyProvider);

    // Unsafe shared AWS_KMS_KEY_ID without durable per-account ownership store MUST fail closed
    process.env.ACCOUNT_KEY_PROVIDER = "aws_kms";
    process.env.AWS_KMS_KEY_ID = "arn:aws:kms:ap-south-1:123:key/shared-cmk";
    assert.throws(
      () => createConfiguredAccountKeyProvider(),
      (e: any) => e instanceof AccountKeyAccessError && e.code === "provider_outage",
    );

    // With durable Mongo account_key_bindings store, unique key ownership is enforced
    const mockKmsCalls: string[] = [];
    const mockKmsClient = {
      async encrypt(input: any) { return { CiphertextBlob: Buffer.from(input.Plaintext) }; },
      async decrypt(input: any) { return { Plaintext: Buffer.from(input.CiphertextBlob), KeyId: input.KeyId }; },
      async disableKey(input: any) { mockKmsCalls.push(`disable:${input.KeyId}`); },
      async scheduleKeyDeletion(input: any) { mockKmsCalls.push(`destroy:${input.KeyId}`); return { KeyState: "PendingDeletion" }; },
      async describeKey(input: any) { return { KeyMetadata: { KeyId: input.KeyId, KeyState: "Enabled", Enabled: true } }; },
    };
    const awsProvider = createConfiguredAccountKeyProvider({ database: db, awsKmsClient: mockKmsClient }) as AwsKmsAccountKeyProvider;
    assert.ok(awsProvider instanceof AwsKmsAccountKeyProvider);

    const store = createMongoAwsKmsKeyStore(db);
    await store.bindAccountKey("aws-acct-1", "arn:aws:kms:ap-south-1:123:key/acct-1");
    await store.bindAccountKey("aws-acct-2", "arn:aws:kms:ap-south-1:123:key/acct-2");
    await assert.rejects(() => store.bindAccountKey("aws-acct-3", "arn:aws:kms:ap-south-1:123:key/acct-1"));

    // Shared or ambiguously owned keys MUST be blocked from denyAccess and scheduleDestruction
    const sharedProvider = new AwsKmsAccountKeyProvider({
      client: mockKmsClient,
      resolveAccountKeyRef: () => "arn:aws:kms:ap-south-1:123:key/shared-cmk",
    });
    await assert.rejects(
      () => sharedProvider.denyAccess("aws-acct-1", "arn:aws:kms:ap-south-1:123:key/shared-cmk", "test"),
      (e: any) => e instanceof AccountKeyAccessError && e.code === "cross_account_denied",
    );
    await assert.rejects(
      () => sharedProvider.scheduleDestruction("aws-acct-1", "arn:aws:kms:ap-south-1:123:key/shared-cmk"),
      (e: any) => e instanceof AccountKeyAccessError && e.code === "cross_account_denied",
    );
    assert.equal(mockKmsCalls.length, 0);

    // Deleting aws-acct-1 only destroys acct-1 key and leaves aws-acct-2 untouched
    await awsProvider.scheduleDestruction("aws-acct-1", "arn:aws:kms:ap-south-1:123:key/acct-1");
    assert.deepEqual(mockKmsCalls, ["destroy:arn:aws:kms:ap-south-1:123:key/acct-1"]);

    process.env.ACCOUNT_KEY_PROVIDER = "openbao";
    delete process.env.AWS_KMS_KEY_ID;
  });

  it("enforces monotonic destruction fence, complete inventory discovery, interrupted cleanup, and backup-restore rejection", async () => {
    const db = await getDb();
    const provider = createConfiguredAccountKeyProvider() as OpenBaoAccountKeyProvider;
    const acctA = new ObjectId().toHexString();
    const acctB = new ObjectId().toHexString();

    const envA1 = await sealProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "r0", fieldPurpose: "profile.name", plaintext: "Alice" });
    const envB = await sealProtectedField({ provider, accountId: acctB, collection: "identity_profiles", recordId: "rb", fieldPurpose: "profile.name", plaintext: "Bob" });

    // Pre-decrypt denial & malformed state rejection
    await provider.denyAccess(acctA, envA1.keyRef, "hold");
    await assert.rejects(() => provider.unwrapDataKey(acctA, envA1.keyRef, "vault:v1:tampered"), (e: any) => e instanceof AccountKeyAccessError && e.code === "key_denied");

    // Concurrent wrap/deny vs scheduleDestruction: destruction wins monotonically and cannot be overwritten
    await Promise.allSettled([
      provider.wrapDataKey(acctA, crypto.randomBytes(32)),
      provider.denyAccess(acctA, envA1.keyRef, "race"),
      provider.scheduleDestruction(acctA, envA1.keyRef),
    ]);
    assert.equal((await provider.getKeyState(acctA, envA1.keyRef)).state, "destroyed");
    await assert.rejects(() => provider.wrapDataKey(acctA, crypto.randomBytes(32)), (e: any) => e instanceof AccountKeyAccessError && e.code === "key_destroyed");

    // Missing inventory on protected record must NEVER mark purged
    const acctMiss = new ObjectId().toHexString();
    await db.collection("user").insertOne({ _id: new ObjectId(acctMiss), email: `miss-${acctMiss}@deleted.invalid`, status: "deleting" });
    await db.collection("identity_profiles").insertOne({ userId: acctMiss, nameEnvelope: { alg: "AES-256-GCM", ciphertext: "abc" } });
    await db.collection("deletion_jobs").insertOne({ operationId: `del-${crypto.randomBytes(4).toString("hex")}`, userId: acctMiss, state: "deleting", fence: 0, updatedAt: new Date() });
    await processNextDeletionCleanupJob(db);
    assert.equal((await db.collection("user").findOne({ _id: new ObjectId(acctMiss) }))?.status, "deleting");

    // Complete inventory discovery (JSON-stringified envelope + export artifact) + interrupted scheduled_destruction + periodic worker
    const acctDel = new ObjectId().toHexString();
    const envDel = await sealProtectedField({ provider, accountId: acctDel, collection: "identity_profiles", recordId: "rd", fieldPurpose: "profile.name", plaintext: "DeleteMe" });
    const artDel = await sealProtectedField({ provider, accountId: acctDel, collection: "export_jobs", recordId: "exp1", fieldPurpose: "export.artifact", plaintext: "{}" });
    const delKeyName = envDel.keyRef.replace("openbao:v1:", "");
    await db.collection("user").insertOne({ _id: new ObjectId(acctDel), email: `del-${acctDel}@deleted.invalid`, status: "deleting" });
    await db.collection("identity_profiles").insertOne({ userId: acctDel, nameEnvelope: JSON.stringify(envDel), emailEnvelope: JSON.stringify(envDel) });
    await db.collection("export_jobs").insertOne({ ownerUserId: acctDel, jobId: "exp1", encryptedArtifact: { mode: "account_key", envelope: artDel } });
    await db.collection("deletion_ledger").insertOne({ userId: acctDel, operationId: `op-${acctDel}`, denialVersion: 1, status: "deleting", committedAt: new Date() });
    // Simulate interrupted KV scheduled_destruction before cleanup worker runs
    await fetch(`${bao.address}/v1/secret/data/swyra-key-state/${delKeyName}`, {
      method: "POST", headers: { "X-Vault-Token": bao.token, "Content-Type": "application/json" }, body: JSON.stringify({ data: { state: "scheduled_destruction" } }),
    });
    await processNextDeletionCleanupJob(db); // Missing provider check? No, OpenBao active -> Phase 1 completes

    // Drive Phase 2 via periodic startDeletionReconcileWorker
    const worker = startDeletionReconcileWorker({ intervalMs: 60_000, getDbFn: async () => db });
    await worker.triggerNow();
    worker.stop();

    assert.equal((await db.collection("user").findOne({ _id: new ObjectId(acctDel) }))?.status, "purged");
    assert.equal((await provider.getKeyState(acctDel, envDel.keyRef)).state, "destroyed");
    await assert.rejects(() => openProtectedField({ provider, accountId: acctDel, collection: "identity_profiles", recordId: "rd", fieldPurpose: "profile.name", envelope: envDel }), (e: any) => e instanceof AccountKeyAccessError && e.code === "key_destroyed");
    assert.equal(await openProtectedField({ provider, accountId: acctB, collection: "identity_profiles", recordId: "rb", fieldPurpose: "profile.name", envelope: envB }), "Bob");

    // Three independent accounts + backup restore quarantine: delete acct1, prove acct2 & acct3 stay operational
    const acct2 = new ObjectId().toHexString();
    const acct3 = new ObjectId().toHexString();
    const env2 = await sealProtectedField({ provider, accountId: acct2, collection: "identity_profiles", recordId: "r2", fieldPurpose: "profile.name", plaintext: "Carol" });
    const env3 = await sealProtectedField({ provider, accountId: acct3, collection: "identity_profiles", recordId: "r3", fieldPurpose: "profile.name", plaintext: "Dave" });
    const snapDel = { _id: new ObjectId(acctDel), email: "del@example.com", status: "active", keyRef: envDel.keyRef, tokenVersion: 1 };
    const snap2 = { _id: new ObjectId(acct2), email: "carol@example.com", status: "active", keyRef: env2.keyRef, tokenVersion: 1 };
    const snap3 = { _id: new ObjectId(acct3), email: "dave@example.com", status: "active", keyRef: env3.keyRef, tokenVersion: 1 };
    await db.collection("user").insertMany([{ _id: new ObjectId(acct2), email: "carol@example.com", status: "active", keyRef: env2.keyRef }, { _id: new ObjectId(acct3), email: "dave@example.com", status: "active", keyRef: env3.keyRef }]);

    const qRes = await restoreSnapshotInQuarantine(db, [snapDel, snap2, snap3]);
    assert.equal(qRes.quarantinedDeletedCount, 1);
    assert.equal(qRes.restoredActiveCount, 2);
    const restoredDel = await db.collection("user").findOne({ _id: new ObjectId(acctDel) });
    assert.equal(restoredDel?.disabled, true);
    assert.equal(restoredDel?.keyRef, undefined);
    await assert.rejects(() => openProtectedField({ provider, accountId: acctDel, collection: "identity_profiles", recordId: "rd", fieldPurpose: "profile.name", envelope: envDel }), (e: any) => e instanceof AccountKeyAccessError && e.code === "key_destroyed");
    assert.equal(await openProtectedField({ provider, accountId: acct2, collection: "identity_profiles", recordId: "r2", fieldPurpose: "profile.name", envelope: env2 }), "Carol");
    assert.equal(await openProtectedField({ provider, accountId: acct3, collection: "identity_profiles", recordId: "r3", fieldPurpose: "profile.name", envelope: env3 }), "Dave");
    assert.equal((await provider.getKeyState(acct2, env2.keyRef)).state, "active");
    assert.equal((await provider.getKeyState(acct3, env3.keyRef)).state, "active");

    // Concurrent OpenBao provisioning race on fresh account
    const acctRace = new ObjectId().toHexString();
    const raceResults = await Promise.allSettled([
      provider.wrapDataKey(acctRace, crypto.randomBytes(32)),
      provider.wrapDataKey(acctRace, crypto.randomBytes(32)),
      provider.wrapDataKey(acctRace, crypto.randomBytes(32)),
    ]);
    assert.equal(raceResults.filter((r) => r.status === "fulfilled").length, 3);
  });

  it("verifies documented Docker TLS + persistent storage + scoped swyra-policy token and live HTTP fail-closed behavior", async () => {
    // 1. Test real TLS + persistent storage + scoped non-root token (403 on sys/mounts)
    const script = `
      import assert from "node:assert/strict";
      import crypto from "node:crypto";
      import { OpenBaoAccountKeyProvider } from "./src/modules/identity/accounts/openbao-account-key-provider.ts";
      const p = new OpenBaoAccountKeyProvider({ address: process.env.BAO_TLS_ADDR, token: process.env.BAO_SCOPED_TOKEN });
      const dek = crypto.randomBytes(32);
      const w = await p.wrapDataKey("acct-tls-1", dek);
      assert.deepEqual(await p.unwrapDataKey("acct-tls-1", w.keyRef, w.wrappedKey), dek);
      await p.rotateKey("acct-tls-1", w.keyRef);
      await p.denyAccess("acct-tls-1", w.keyRef, "tls-test");
      await p.scheduleDestruction("acct-tls-1", w.keyRef);
      assert.equal((await p.getKeyState("acct-tls-1", w.keyRef)).state, "destroyed");
      const sysRes = await fetch(process.env.BAO_TLS_ADDR + "/v1/sys/mounts", { headers: { "X-Vault-Token": process.env.BAO_SCOPED_TOKEN } });
      assert.equal(sysRes.status, 403);
    `;
    await new Promise<void>((resolve, reject) => {
      const child = spawn(path.resolve(process.cwd(), "node_modules/.bin/tsx"), ["--input-type=module", "-e", script], {
        env: { ...process.env, BAO_TLS_ADDR: baoTls.address, BAO_SCOPED_TOKEN: baoTls.scopedToken, NODE_EXTRA_CA_CERTS: baoTls.caCertPath },
      });
      let errOut = "";
      child.stderr.on("data", (d) => (errOut += d.toString()));
      child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`TLS scoped child failed (${code}): ${errOut}`))));
    });

    // 2. Live HTTP registration -> /api/identity/me -> fail-closed when provider disabled
    const db = await getDb();
    clearTestMailSink();
    const email = `openbao.http.${crypto.randomBytes(4).toString("hex")}@example.com`;
    const startRes = await app.request("/api/identity/registration/start", { method: "POST", headers: hdrs(), body: JSON.stringify({ email, acceptedTermsVersion: "v1" }) });
    assert.equal(startRes.status, 202);
    const regCookie = (startRes.headers as any).getSetCookie?.().map((c: string) => c.split(";")[0]).join("; ") || "";
    const { intentId } = (await startRes.json()) as any;
    const code = getTestMailSinkMessages().find((m) => m.to === email)?.text.match(/\b(\d{6})\b/)?.[1];
    assert.ok(code);

    const verRes = await app.request("/api/identity/registration/verify", { method: "POST", headers: hdrs({ Cookie: regCookie }), body: JSON.stringify({ intentId, code }) });
    const { proof } = (await verRes.json()) as any;
    const verCookies = (verRes.headers as any).getSetCookie?.().map((c: string) => c.split(";")[0]).join("; ") || "";
    const compRes = await app.request("/api/identity/registration/complete", {
      method: "POST", headers: hdrs({ Cookie: [regCookie, verCookies].filter(Boolean).join("; "), "Idempotency-Key": `c-${intentId}` }),
      body: JSON.stringify({ proof, username: `Bao_${crypto.randomBytes(3).toString("hex")}`, password: "OpenBao!Strong#Pass987", acceptedTermsVersion: "v1" }),
    });
    assert.equal(compRes.status, 201);
    const userId = String(((await compRes.json()) as any).user.id);
    const sessCookie = cookiePair(compRes, getBrowserSessionCookieName());
    const regSet = await db.collection("browser_session_sets").findOne({ "entries.userId": userId });
    const ctxRes = await app.request("/api/identity/contexts", {
      method: "POST", headers: hdrs({ Cookie: sessCookie }), body: JSON.stringify({ entryId: regSet.entries[0].entryId, purpose: "owner_dashboard" }),
    });
    const ctxHandle = ((await ctxRes.json()) as any).contextHandle;

    assert.equal((await app.request("/api/identity/me", { method: "GET", headers: hdrs({ Cookie: sessCookie, "X-Identity-Context": ctxHandle }) })).status, 200);

    // Disabling provider MUST fail closed (503) for protected records, never fall back to plaintext
    process.env.ACCOUNT_KEY_PROVIDER = "disabled";
    assert.equal((await app.request("/api/identity/me", { method: "GET", headers: hdrs({ Cookie: sessCookie, "X-Identity-Context": ctxHandle }) })).status, 503);
    assert.equal((await app.request("/api/identity/me", { method: "PATCH", headers: hdrs({ Cookie: sessCookie, "X-Identity-Context": ctxHandle }), body: JSON.stringify({ name: "ShouldFail" }) })).status, 503);
    process.env.ACCOUNT_KEY_PROVIDER = "openbao";
    assert.equal((await app.request("/api/identity/me", { method: "GET", headers: hdrs({ Cookie: sessCookie, "X-Identity-Context": ctxHandle }) })).status, 200);
  });
});
