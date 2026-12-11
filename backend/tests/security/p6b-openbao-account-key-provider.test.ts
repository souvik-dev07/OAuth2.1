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
const { OpenBaoAccountKeyProvider } = await import("../../src/modules/identity/accounts/openbao-account-key-provider");
const { createConfiguredAccountKeyProvider } = await import("../../src/modules/identity/accounts/key-provider-factory");
const { sealProtectedField, openProtectedField } = await import("../../src/modules/identity/profile/protected-envelope");
const { processNextDeletionCleanupJob } = await import("../../src/modules/identity/privacy/deletion-cleanup");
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
    assert.ok(createConfiguredAccountKeyProvider() instanceof OpenBaoAccountKeyProvider);
  });

  it("enforces atomic CAS transitions, pre-decrypt denial, malformed state rejection, non-recreation, and fail-closed deletion", async () => {
    const db = await getDb();
    const provider = createConfiguredAccountKeyProvider() as OpenBaoAccountKeyProvider;
    const acctA = new ObjectId().toHexString();
    const acctB = new ObjectId().toHexString();

    const envA1 = await sealProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "r0", fieldPurpose: "profile.name", plaintext: "Alice" });
    const envB = await sealProtectedField({ provider, accountId: acctB, collection: "identity_profiles", recordId: "rb", fieldPurpose: "profile.name", plaintext: "Bob" });

    // 1. Cross-account denial & rotation
    await assert.rejects(() => openProtectedField({ provider, accountId: acctB, collection: "identity_profiles", recordId: "r0", fieldPurpose: "profile.name", envelope: envA1 }), (e: any) => e instanceof AccountKeyAccessError && e.code === "cross_account_denied");
    const rot = await provider.rotateKey(acctA, envA1.keyRef);
    assert.equal(rot.latestVersion, 2);
    const envA2 = await sealProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "r1", fieldPurpose: "profile.name", plaintext: "Alice-v2" });
    assert.ok(envA2.wrappedKey.startsWith("vault:v2:"));
    assert.equal(await openProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "r0", fieldPurpose: "profile.name", envelope: envA1 }), "Alice");
    assert.equal(await openProtectedField({ provider, accountId: acctA, collection: "identity_profiles", recordId: "r1", fieldPurpose: "profile.name", envelope: envA2 }), "Alice-v2");

    // 2. Pre-decryption denial: even tampered wrappedKey fails with key_denied (checked before decrypt)
    await provider.denyAccess(acctA, envA1.keyRef, "hold");
    await assert.rejects(
      () => provider.unwrapDataKey(acctA, envA1.keyRef, "vault:v1:tampered"),
      (e: any) => e instanceof AccountKeyAccessError && e.code === "key_denied"
    );

    // 3. Reject malformed KV key-state record (fail closed)
    const acctCorrupt = new ObjectId().toHexString();
    const envCorrupt = await sealProtectedField({ provider, accountId: acctCorrupt, collection: "identity_profiles", recordId: "rc", fieldPurpose: "profile.name", plaintext: "Corrupt" });
    const corruptKeyName = envCorrupt.keyRef.replace("openbao:v1:", "");
    await fetch(`${bao.address}/v1/secret/data/swyra-key-state/${corruptKeyName}`, {
      method: "POST",
      headers: { "X-Vault-Token": bao.token, "Content-Type": "application/json" },
      body: JSON.stringify({ data: { state: "corrupt_unknown_state" } }),
    });
    await assert.rejects(() => provider.getKeyState(acctCorrupt, envCorrupt.keyRef), (e: any) => e instanceof AccountKeyAccessError && e.code === "provider_outage");
    await assert.rejects(() => openProtectedField({ provider, accountId: acctCorrupt, collection: "identity_profiles", recordId: "rc", fieldPurpose: "profile.name", envelope: envCorrupt }), (e: any) => e instanceof AccountKeyAccessError && e.code === "provider_outage");

    // 4. Concurrent deny vs destroy: destruction wins monotonically and destroyed keys cannot be recreated
    await Promise.allSettled([provider.denyAccess(acctA, envA1.keyRef, "race"), provider.scheduleDestruction(acctA, envA1.keyRef)]);
    assert.equal((await provider.getKeyState(acctA, envA1.keyRef)).state, "destroyed");
    await assert.rejects(() => provider.denyAccess(acctA, envA1.keyRef, "after"), (e: any) => e instanceof AccountKeyAccessError && e.code === "key_destroyed");
    await assert.rejects(() => provider.wrapDataKey(acctA, crypto.randomBytes(32)), (e: any) => e instanceof AccountKeyAccessError && e.code === "key_destroyed");
    assert.equal((await provider.getKeyState(acctA, envA1.keyRef)).state, "destroyed");

    // 5. Deletion worker MUST NOT purge account if key provider is missing/disabled
    const acctDel = new ObjectId().toHexString();
    const envDel = await sealProtectedField({ provider, accountId: acctDel, collection: "identity_profiles", recordId: "rd", fieldPurpose: "profile.name", plaintext: "DeleteMe" });
    const backupSnapshot = { userId: acctDel, nameEnvelope: envDel, updatedAt: new Date() };
    await db.collection("user").insertOne({ _id: new ObjectId(acctDel), status: "deleting", keyRef: envDel.keyRef });
    await db.collection("identity_profiles").insertOne({ ...backupSnapshot });
    await db.collection("deletion_ledger").insertOne({ userId: acctDel, status: "deleting", createdAt: new Date() });
    await db.collection("deletion_jobs").insertOne({ operationId: `del-${crypto.randomBytes(4).toString("hex")}`, userId: acctDel, state: "deleting", fence: 0, updatedAt: new Date() });

    process.env.ACCOUNT_KEY_PROVIDER = "disabled";
    await processNextDeletionCleanupJob(db); // No deps injected!
    assert.equal((await db.collection("user").findOne({ _id: new ObjectId(acctDel) }))?.status, "deleting", "Missing provider must block erasure");

    process.env.ACCOUNT_KEY_PROVIDER = "openbao";
    await processNextDeletionCleanupJob(db); // Phase 1 -> key_destruction_pending (uses configured OpenBao)
    await processNextDeletionCleanupJob(db); // Phase 2 -> purged
    assert.equal((await db.collection("user").findOne({ _id: new ObjectId(acctDel) }))?.status, "purged");
    assert.equal((await provider.getKeyState(acctDel, envDel.keyRef)).state, "destroyed");

    // Backup restore against live OpenBao fails closed with key_destroyed; acctB remains active
    await db.collection("identity_profiles").insertOne({ ...backupSnapshot });
    await assert.rejects(() => openProtectedField({ provider, accountId: acctDel, collection: "identity_profiles", recordId: "rd", fieldPurpose: "profile.name", envelope: envDel }), (e: any) => e instanceof AccountKeyAccessError && e.code === "key_destroyed");
    assert.equal(await openProtectedField({ provider, accountId: acctB, collection: "identity_profiles", recordId: "rb", fieldPurpose: "profile.name", envelope: envB }), "Bob");
  });

  it("wires configured OpenBao provider into live HTTP registration, protected profile read/write, and outage handling", async () => {
    const db = await getDb();
    clearTestMailSink();
    const email = `openbao.http.${crypto.randomBytes(4).toString("hex")}@example.com`;
    const startRes = await app.request("/api/identity/registration/start", {
      method: "POST", headers: hdrs(), body: JSON.stringify({ email, acceptedTermsVersion: "v1" }),
    });
    assert.equal(startRes.status, 202);
    const regCookie = (startRes.headers as any).getSetCookie?.().map((c: string) => c.split(";")[0]).join("; ") || "";
    const { intentId } = (await startRes.json()) as any;
    const otpMsg = getTestMailSinkMessages().find((m) => m.to === email);
    const code = otpMsg?.text.match(/\b(\d{6})\b/)?.[1];
    assert.ok(code);

    const verRes = await app.request("/api/identity/registration/verify", {
      method: "POST", headers: hdrs({ Cookie: regCookie }), body: JSON.stringify({ intentId, code }),
    });
    assert.equal(verRes.status, 200);
    const { proof } = (await verRes.json()) as any;
    const verCookies = (verRes.headers as any).getSetCookie?.().map((c: string) => c.split(";")[0]).join("; ") || "";
    const completeCookie = [regCookie, verCookies].filter(Boolean).join("; ");

    const compRes = await app.request("/api/identity/registration/complete", {
      method: "POST", headers: hdrs({ Cookie: completeCookie, "Idempotency-Key": `comp-${intentId}` }),
      body: JSON.stringify({ proof, username: `Bao_${crypto.randomBytes(3).toString("hex")}`, password: "OpenBao!Strong#Pass987", acceptedTermsVersion: "v1" }),
    });
    assert.equal(compRes.status, 201);
    const compBody = (await compRes.json()) as any;
    const userId = String(compBody.user.id);

    // Registration sealed identity_profiles using configured OpenBao provider (no injected deps)
    const profDoc = await db.collection("identity_profiles").findOne({ userId });
    assert.ok(profDoc?.keyRef?.startsWith("openbao:v1:"), `Expected openbao:v1 keyRef, got ${profDoc?.keyRef}`);

    const sessionCookie = cookiePair(compRes, getBrowserSessionCookieName());
    const regSet = await db.collection("browser_session_sets").findOne({ "entries.userId": userId });
    const entry = regSet.entries.find((e: any) => e.userId === userId);
    const ctxRes = await app.request("/api/identity/contexts", {
      method: "POST", headers: hdrs({ Cookie: sessionCookie }), body: JSON.stringify({ entryId: entry.entryId, purpose: "owner_dashboard" }),
    });
    assert.equal(ctxRes.status, 201);
    const ctxHandle = ((await ctxRes.json()) as any).contextHandle;

    // GET & PATCH /api/identity/me through configured OpenBao
    const getRes = await app.request("/api/identity/me", { method: "GET", headers: hdrs({ Cookie: sessionCookie, "X-Identity-Context": ctxHandle }) });
    assert.equal(getRes.status, 200);
    assert.equal(((await getRes.json()) as any).email, email);

    const patchRes = await app.request("/api/identity/me", {
      method: "PATCH", headers: hdrs({ Cookie: sessionCookie, "X-Identity-Context": ctxHandle }), body: JSON.stringify({ name: "Bao Updated Name" }),
    });
    assert.equal(patchRes.status, 200);
    assert.equal(((await patchRes.json()) as any).name, "Bao Updated Name");

    // Outage on HTTP /api/identity/me fails closed (503) and recovers
    process.env.OPENBAO_ADDR = "http://127.0.0.1:1";
    const outRes = await app.request("/api/identity/me", { method: "GET", headers: hdrs({ Cookie: sessionCookie, "X-Identity-Context": ctxHandle }) });
    assert.equal(outRes.status, 503);
    process.env.OPENBAO_ADDR = bao.address;
    const recRes = await app.request("/api/identity/me", { method: "GET", headers: hdrs({ Cookie: sessionCookie, "X-Identity-Context": ctxHandle }) });
    assert.equal(recRes.status, 200);
    assert.equal(((await recRes.json()) as any).name, "Bao Updated Name");
  });
});
