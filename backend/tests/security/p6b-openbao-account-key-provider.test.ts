import assert from "node:assert/strict";
import crypto from "node:crypto";
import { after, describe, it } from "node:test";
import { ObjectId } from "mongodb";
import { startOpenBaoTestServer } from "../fixtures/openbao-test-server";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p6b_openbao_kms");
const bao = await startOpenBaoTestServer();

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = "openbao-secret-at-least-32-characters-ok";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = "test-google-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-secret";
process.env.ACCOUNT_KEY_PROVIDER = "openbao";
process.env.OPENBAO_ADDR = bao.address;
process.env.OPENBAO_TOKEN = bao.token;
delete process.env.AWS_ACCESS_KEY_ID;
delete process.env.AWS_SECRET_ACCESS_KEY;

const { envSchema } = await import("../../src/config/schema");
const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { AccountKeyAccessError } = await import("../../src/modules/identity/accounts/account-key-provider");
const { OpenBaoAccountKeyProvider } = await import("../../src/modules/identity/accounts/openbao-account-key-provider");
const { createConfiguredAccountKeyProvider } = await import("../../src/modules/identity/accounts/key-provider-factory");
const { sealProtectedField, openProtectedField } = await import("../../src/modules/identity/profile/protected-envelope");
const { processNextDeletionCleanupJob } = await import("../../src/modules/identity/privacy/deletion-cleanup");

describe("P6b Self-Hosted OpenBao Transit Account-Key Management", () => {
  after(async () => {
    await closeDb();
    bao.cleanup();
    await suite.cleanup();
  });

  it("validates configuration-based provider selection without AWS credentials", () => {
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
    assert.equal(envSchema.safeParse({ ...baseProd, ACCOUNT_KEY_PROVIDER: "openbao" }).success, false);
    assert.equal(envSchema.safeParse({ ...baseProd, ACCOUNT_KEY_PROVIDER: "openbao", OPENBAO_ADDR: "http://bao.example.com", OPENBAO_TOKEN: "tok" }).success, false);
    assert.equal(envSchema.safeParse({ ...baseProd, ACCOUNT_KEY_PROVIDER: "in_memory" }).success, false);

    const provider = createConfiguredAccountKeyProvider();
    assert.ok(provider instanceof OpenBaoAccountKeyProvider);
  });

  it("enforces per-account binding, rotation, denial, concurrent operations, outage fail-closed, and prevents backup resurrection", async () => {
    const db = await getDb();
    const provider = createConfiguredAccountKeyProvider() as OpenBaoAccountKeyProvider;

    const acctA = new ObjectId().toHexString();
    const acctB = new ObjectId().toHexString();

    // 1. Concurrent per-account sealing & opening
    const sealedBatch = await Promise.all(
      Array.from({ length: 8 }, (_, idx) =>
        sealProtectedField({
          provider,
          accountId: acctA,
          collection: "identity_profiles",
          recordId: `rec-${idx}`,
          fieldPurpose: "profile.name",
          plaintext: `Alice-${idx}`,
        })
      )
    );
    const openedBatch = await Promise.all(
      sealedBatch.map((env, idx) =>
        openProtectedField({
          provider,
          accountId: acctA,
          collection: "identity_profiles",
          recordId: `rec-${idx}`,
          fieldPurpose: "profile.name",
          envelope: env,
        })
      )
    );
    assert.deepEqual(openedBatch, Array.from({ length: 8 }, (_, idx) => `Alice-${idx}`));

    const envA1 = sealedBatch[0];
    const envB = await sealProtectedField({
      provider,
      accountId: acctB,
      collection: "identity_profiles",
      recordId: "rec-b",
      fieldPurpose: "profile.name",
      plaintext: "Bob",
    });

    // 2. Cross-account unwrap denial
    await assert.rejects(
      () => openProtectedField({ provider, accountId: acctB, collection: "identity_profiles", recordId: "rec-0", fieldPurpose: "profile.name", envelope: envA1 }),
      (err: any) => err instanceof AccountKeyAccessError && err.code === "cross_account_denied"
    );

    // 3. Key rotation preserves decryption of v1 ciphertexts and wraps new ciphertexts under v2
    const rot = await provider.rotateKey(acctA, envA1.keyRef);
    assert.equal(rot.latestVersion, 2);
    const envA2 = await sealProtectedField({
      provider,
      accountId: acctA,
      collection: "identity_profiles",
      recordId: "rec-rotated",
      fieldPurpose: "profile.name",
      plaintext: "Alice-v2",
    });
    assert.ok(envA2.wrappedKey.startsWith("vault:v2:"));
    assert.equal(await openProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "rec-0", fieldPurpose: "profile.name", envelope: envA1 }), "Alice-0");
    assert.equal(await openProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "rec-rotated", fieldPurpose: "profile.name", envelope: envA2 }), "Alice-v2");

    // 4. Outage fails closed
    const brokenBao = new OpenBaoAccountKeyProvider({ address: "http://127.0.0.1:1", token: "bad", timeoutMs: 300 });
    await assert.rejects(
      () => openProtectedField({ provider: brokenBao, accountId: acctA, collection: "identity_profiles", recordId: "rec-0", fieldPurpose: "profile.name", envelope: envA1 }),
      (err: any) => err instanceof AccountKeyAccessError && err.code === "provider_outage"
    );

    // 5. Temporary denial blocks unwrap for acctA while acctB continues working
    const denyRes = await provider.denyAccess(acctA, envA1.keyRef, "security_hold");
    assert.equal(denyRes.state, "denied");
    await assert.rejects(
      () => openProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "rec-0", fieldPurpose: "profile.name", envelope: envA1 }),
      (err: any) => err instanceof AccountKeyAccessError && err.code === "key_denied"
    );
    assert.equal(await openProtectedField({ provider, accountId: acctB, collection: "identity_profiles", recordId: "rec-b", fieldPurpose: "profile.name", envelope: envB }), "Bob");

    // 6. Irreversible deletion via deletion-cleanup & backup-restore resurrection proof
    await db.collection("user").insertOne({ _id: new ObjectId(acctA), status: "deleting", keyRef: envA1.keyRef });
    const backupProfileSnapshot = { userId: acctA, nameEnvelope: envA1, updatedAt: new Date() };
    await db.collection("identity_profiles").insertOne({ ...backupProfileSnapshot });
    await db.collection("deletion_ledger").insertOne({ userId: acctA, status: "deleting", createdAt: new Date() });
    await db.collection("deletion_jobs").insertOne({
      operationId: `del-${crypto.randomBytes(4).toString("hex")}`,
      userId: acctA,
      state: "deleting",
      fence: 0,
      updatedAt: new Date(),
    });

    assert.equal(await processNextDeletionCleanupJob(db, { accountKeyProvider: provider }), true);
    assert.equal(await processNextDeletionCleanupJob(db, { accountKeyProvider: provider }), true);

    const purgedUser = await db.collection("user").findOne({ _id: new ObjectId(acctA) });
    assert.equal(purgedUser?.status, "purged");
    assert.equal((await provider.getKeyState(acctA, envA1.keyRef)).state, "destroyed");

    // Simulate restoring old MongoDB profile snapshot against live OpenBao -> MUST fail closed with key_destroyed!
    await db.collection("identity_profiles").insertOne({ ...backupProfileSnapshot });
    const restored = await db.collection("identity_profiles").findOne({ userId: acctA });
    assert.ok(restored?.nameEnvelope);
    await assert.rejects(
      () => openProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "rec-0", fieldPurpose: "profile.name", envelope: restored.nameEnvelope }),
      (err: any) => err instanceof AccountKeyAccessError && err.code === "key_destroyed"
    );
  });
});
