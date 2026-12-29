import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";
import { isolateTestEnvironment } from "../fixtures/test-env-isolation";
function generateTotpCode(base32Secret: string): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of base32Secret.toUpperCase().replace(/=+$/, "")) {
    const val = alphabet.indexOf(c);
    if (val >= 0) bits += val.toString(2).padStart(5, "0");
  }
  const bytes = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const hmac = crypto.createHmac("sha1", bytes).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

describe("P4 Admin TOTP Enrollment, Setup-Only Authority & Step-Up", () => {
  let suite: any;
  let db: any;
  let closeDb: any;
  let setTestDbOverride: any;
  let app: any;
  let authProvider: any;
  const gatewaySecret = "g".repeat(32);
  const password = "P4!Admin#Password99";

  function hdrs(extra: Record<string, string> = {}) {
    return { "X-Gateway-Secret": gatewaySecret, "x-csrf-token": "test-csrf", Origin: "http://localhost:5174", ...extra };
  }

  function extractCookie(res: Response, name: string): string {
    for (const part of (res.headers.get("set-cookie") || "").split(/,(?=[^;]+=)/)) {
      const kv = part.trim().split(";")[0];
      if (kv.startsWith(`${name}=`)) return kv;
    }
    return "";
  }

  async function seedAdmin(email: string, role: "admin" | "app-admin", scopedClientId: string | null = null) {
    const res = await authProvider.api.signUpEmail({ body: { email, password, name: role } });
    assert.ok(res.user?.id);
    await db.collection("user").updateOne(
      { email },
      { $set: { role, scopedClientId, emailVerified: true, twoFactorEnabled: false } }
    );
    return res.user.id as string;
  }

  async function signIn(email: string) {
    const res = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json" }),
      body: JSON.stringify({ email, password }),
    });
    assert.equal(res.status, 200);
    return extractCookie(res, "better-auth.session_token");
  }

  async function enrollAndVerifyTotp(cookie: string) {
    const enr = await app.request("/api/auth/two-factor/enable", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: cookie }),
      body: JSON.stringify({ password }),
    });
    assert.equal(enr.status, 200);
    const { totpURI } = await enr.json();
    const secret = new URL(totpURI).searchParams.get("secret")!;
    const code = generateTotpCode(secret);
    const ver = await app.request("/api/auth/two-factor/verify-totp", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: cookie }),
      body: JSON.stringify({ code }),
    });
    assert.equal(ver.status, 200);
    return extractCookie(ver, "better-auth.session_token") || cookie;
  }

  before(async () => {
    isolateTestEnvironment();
    suite = await setupSuiteDatabase("p4_admin_mfa");
    Object.assign(process.env, {
      NODE_ENV: "test", MONGO_URI: suite.uri, DB_NAME: suite.dbName, BETTER_AUTH_SECRET: "a".repeat(32),
      BETTER_AUTH_URL: "http://localhost:3000", FRONTEND_URL: "http://localhost:5174", GOOGLE_CLIENT_ID: "test-google-id",
      GOOGLE_CLIENT_SECRET: "test-google-secret", INTERNAL_GATEWAY_SECRET: gatewaySecret,
      TRUSTED_PROXY_CIDRS: "10.0.0.0/8,172.16.0.0/12,127.0.0.1/32",
    });
    const mongoMod = await import("../../src/infrastructure/database/mongo");
    closeDb = mongoMod.closeDb;
    setTestDbOverride = mongoMod.setTestDbOverride;
    authProvider = (await import("../../src/infrastructure/better-auth/auth")).authProvider;
    app = (await import("../../src/app")).default;
    db = suite.client.db(suite.dbName);
    setTestDbOverride(db);
  });

  after(async () => {
    if (closeDb) await closeDb().catch(() => {});
    if (suite?.cleanup) await suite.cleanup().catch(() => {});
  });

  it("enforces setup-only authority, TOTP enrollment, and recent MFA step-up for platform admin", async () => {
    const email = `p4_super_${crypto.randomBytes(4).toString("hex")}@example.com`;
    const userId = await seedAdmin(email, "admin");
    const setupCookie = await signIn(email);

    // Unenrolled admin has setup-only authority: /api/admin/me allowed, /api/admin/stats denied
    const meRes = await app.request("/api/admin/me", { headers: hdrs({ Cookie: setupCookie }) });
    assert.equal(meRes.status, 200);
    const statsBefore = await app.request("/api/admin/stats", { headers: hdrs({ Cookie: setupCookie }) });
    assert.equal(statsBefore.status, 403);
    assert.equal((await statsBefore.json()).code, "ERR_MFA_ENROLLMENT_REQUIRED");

    // Enroll and verify TOTP
    const mfaCookie = await enrollAndVerifyTotp(setupCookie);
    const statsAfter = await app.request("/api/admin/stats", { headers: hdrs({ Cookie: mfaCookie }) });
    assert.equal(statsAfter.status, 200);

    // Just inside 5-minute window (4m30s ago) succeeds on sensitive route
    const inside5m = new Date(Date.now() - (4 * 60 + 30) * 1000);
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: inside5m, createdAt: inside5m } });
    const okDelete = await app.request("/api/admin/clients/nonexistent-id", {
      method: "DELETE",
      headers: hdrs({ Cookie: mfaCookie }),
    });
    assert.equal(okDelete.status, 404);

    // Just outside 5-minute window (5m10s ago) fails step-up on sensitive admin routes
    const outside5m = new Date(Date.now() - (5 * 60 + 10) * 1000);
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: outside5m, createdAt: outside5m } });
    const staleDelete = await app.request("/api/admin/clients/nonexistent-id", {
      method: "DELETE",
      headers: hdrs({ Cookie: mfaCookie }),
    });
    assert.equal(staleDelete.status, 403);
    const staleBody = await staleDelete.json();
    assert.equal(staleBody.code, "ERR_MFA_STEP_UP_REQUIRED");
    assert.match(staleBody.message, /< 5 minutes/);

    // Phase 4: POST /api/admin/clients requires recent MFA and leaves no DB change on rejection
    const staleClientName = `stale-client-${crypto.randomBytes(4).toString("hex")}`;
    const staleCreate = await app.request("/api/admin/clients", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({
        name: staleClientName,
        redirectUris: ["https://stale.example.com/callback"],
        isPublic: true,
        isDev: false,
      }),
    });
    assert.equal(staleCreate.status, 403);
    assert.equal((await staleCreate.json()).code, "ERR_MFA_STEP_UP_REQUIRED");
    assert.equal(await db.collection("oauthClient").findOne({ name: staleClientName }), null);

    // Seed a client to verify PATCH mutations fail closed with stale MFA
    const targetClientId = `p4_target_${crypto.randomBytes(4).toString("hex")}`;
    await db.collection("oauthClient").insertOne({
      id: targetClientId,
      clientId: targetClientId,
      name: "Original Name",
      redirectUris: ["https://orig.example.com/callback"],
      allowedOrigins: ["https://orig.example.com"],
      skipConsent: false,
      clientType: "public",
      accessPolicy: "open",
      isPublic: true,
      isDev: false,
    });
    const stalePatch = await app.request(`/api/admin/clients/${targetClientId}`, {
      method: "PATCH",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({
        redirectUris: ["https://evil.example.com/callback"],
        allowedOrigins: ["https://evil.example.com"],
        skipConsent: true,
      }),
    });
    assert.equal(stalePatch.status, 403);
    assert.equal((await stalePatch.json()).code, "ERR_MFA_STEP_UP_REQUIRED");
    const afterStalePatch = await db.collection("oauthClient").findOne({ clientId: targetClientId });
    assert.deepEqual(afterStalePatch?.redirectUris, ["https://orig.example.com/callback"]);
    assert.deepEqual(afterStalePatch?.allowedOrigins, ["https://orig.example.com"]);
    assert.equal(afterStalePatch?.skipConsent, false);

    // Fresh MFA succeeds for POST /api/admin/clients and PATCH /api/admin/clients/:id
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: inside5m, createdAt: inside5m } });
    const okCreate = await app.request("/api/admin/clients", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({
        name: staleClientName,
        redirectUris: ["https://fresh.example.com/callback"],
        clientType: "public",
        accessPolicy: "open",
        isPublic: true,
        isDev: false,
      }),
    });
    assert.equal(okCreate.status, 201, `Expected 201 creating client with fresh MFA, got ${okCreate.status}`);

    // Revoked session is rejected immediately on sensitive mutation
    await db.collection("user").updateOne({ _id: (await db.collection("user").findOne({ email }))._id }, { $set: { tokensRevokedBefore: new Date(Date.now() + 60_000) } });
    const revokedPatch = await app.request(`/api/admin/clients/${targetClientId}`, {
      method: "PATCH",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ name: "Should Not Apply" }),
    });
    assert.equal(revokedPatch.status, 401);
    assert.equal((await db.collection("oauthClient").findOne({ clientId: targetClientId }))?.name, "Original Name");
  });

  it("enforces setup-only authority, TOTP enrollment, and preserves app-admin assignment checks", async () => {
    const email = `p4_app_${crypto.randomBytes(4).toString("hex")}@example.com`;
    const appAdminId = await seedAdmin(email, "app-admin", "app-a");
    await db.collection("app_admins").insertOne({
      userId: appAdminId,
      clientId: "app-a",
      isActive: true,
      status: "active",
      createdAt: new Date(),
    });
    await db.collection("oauthClient").insertMany([
      { id: "app-a", clientId: "app-a", name: "App A", redirectUris: ["https://a.example.com/cb"], clientType: "public", accessPolicy: "open", isPublic: true },
      { id: "app-b", clientId: "app-b", name: "App B", redirectUris: ["https://b.example.com/cb"], clientType: "public", accessPolicy: "open", isPublic: true },
    ]);

    const setupCookie = await signIn(email);
    const deniedBefore = await app.request("/api/admin/clients/app-a/users", { headers: hdrs({ Cookie: setupCookie }) });
    assert.equal(deniedBefore.status, 403);
    assert.equal((await deniedBefore.json()).code, "ERR_MFA_ENROLLMENT_REQUIRED");

    const mfaCookie = await enrollAndVerifyTotp(setupCookie);
    const allowedA = await app.request("/api/admin/clients/app-a/users", { headers: hdrs({ Cookie: mfaCookie }) });
    assert.equal(allowedA.status, 200);

    // App-admin assignment boundary preserved for unassigned app-b
    const deniedB = await app.request("/api/admin/clients/app-b/users", { headers: hdrs({ Cookie: mfaCookie }) });
    assert.equal(deniedB.status, 403);

    // Just inside 5-minute window (4m30s ago) succeeds on sensitive app-admin mutation
    const inside5m = new Date(Date.now() - (4 * 60 + 30) * 1000);
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: inside5m, createdAt: inside5m } });
    const okAppDelete = await app.request("/api/admin/clients/app-a/users/nonexistent-user", {
      method: "DELETE",
      headers: hdrs({ Cookie: mfaCookie }),
    });
    assert.equal(okAppDelete.status, 404);

    // Just outside 5-minute window (5m10s ago) fails step-up for app-admin
    const outside5m = new Date(Date.now() - (5 * 60 + 10) * 1000);
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: outside5m, createdAt: outside5m } });
    const staleAppDelete = await app.request("/api/admin/clients/app-a/users/nonexistent-user", {
      method: "DELETE",
      headers: hdrs({ Cookie: mfaCookie }),
    });
    assert.equal(staleAppDelete.status, 403);
    const staleAppBody = await staleAppDelete.json();
    assert.equal(staleAppBody.code, "ERR_MFA_STEP_UP_REQUIRED");
    assert.match(staleAppBody.message, /< 5 minutes/);

    // Phase 4: PATCH /api/admin/app/:clientId/config requires recent MFA and preserves original config
    const staleAppConfig = await app.request("/api/admin/app/app-a/config", {
      method: "PATCH",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ redirectUris: ["https://hijack.example.com/cb"] }),
    });
    assert.equal(staleAppConfig.status, 403);
    assert.equal((await staleAppConfig.json()).code, "ERR_MFA_STEP_UP_REQUIRED");
    assert.deepEqual((await db.collection("oauthClient").findOne({ clientId: "app-a" }))?.redirectUris, ["https://a.example.com/cb"]);

    // Scoped admin boundary preserved on PATCH /api/admin/app/app-b/config even with fresh MFA
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: inside5m, createdAt: inside5m } });
    const crossTenantConfig = await app.request("/api/admin/app/app-b/config", {
      method: "PATCH",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ redirectUris: ["https://cross.example.com/cb"] }),
    });
    assert.equal(crossTenantConfig.status, 403);
    assert.deepEqual((await db.collection("oauthClient").findOne({ clientId: "app-b" }))?.redirectUris, ["https://b.example.com/cb"]);

    // Private app membership grant (POST /api/admin/clients/:clientId/users) requires recent MFA
    const candidateEmail = `member_${crypto.randomBytes(4).toString("hex")}@example.com`;
    const memberRes = await authProvider.api.signUpEmail({ body: { email: candidateEmail, password, name: "Member" } });
    const memberUserId = memberRes.user.id;
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: outside5m, createdAt: outside5m } });
    const staleGrant = await app.request("/api/admin/clients/app-a/users", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ email: candidateEmail }),
    });
    assert.equal(staleGrant.status, 403);
    assert.equal((await staleGrant.json()).code, "ERR_MFA_STEP_UP_REQUIRED");
    assert.equal(await db.collection("user_app_registrations").findOne({ clientId: "app-a", userId: memberUserId }), null);

    // Invalid and future MFA timestamps must fail closed with 403 ERR_MFA_STEP_UP_REQUIRED
    for (const badMfa of ["not-a-date", 0, -1000, new Date(Date.now() + 60_000), new Date("2099-01-01T00:00:00.000Z")]) {
      await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: badMfa } });
      const badTsRes = await app.request("/api/admin/clients/app-a/users", {
        method: "POST",
        headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
        body: JSON.stringify({ email: candidateEmail }),
      });
      assert.equal(badTsRes.status, 403, `Expected 403 for mfaVerifiedAt=${String(badMfa)}`);
      assert.equal((await badTsRes.json()).code, "ERR_MFA_STEP_UP_REQUIRED");
    }

    // Fresh MFA succeeds for private app membership grant
    await db.collection("session").updateMany({}, { $set: { mfaVerifiedAt: inside5m } });
    const okGrant = await app.request("/api/admin/clients/app-a/users", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ email: candidateEmail }),
    });
    assert.equal(okGrant.status, 201);
    assert.ok(await db.collection("user_app_registrations").findOne({ clientId: "app-a", userId: memberUserId }));

    // Expired session fails closed with 401
    await db.collection("session").updateMany({}, { $set: { expiresAt: new Date(Date.now() - 60_000) } });
    const expiredRes = await app.request("/api/admin/clients/app-a/users", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ email: candidateEmail }),
    });
    assert.equal(expiredRes.status, 401);

    // Revoked session fails closed with 401
    await db.collection("session").updateMany({}, { $set: { expiresAt: new Date(Date.now() + 3600_000), revokedAt: new Date() } });
    const revokedRes = await app.request("/api/admin/clients/app-a/users", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ email: candidateEmail }),
    });
    assert.equal(revokedRes.status, 401);
  });

  it("supports replay-protected POST /api/admin/mfa/step-up and rejects invalid/replayed codes", async () => {
    const email = `p4_stepup_${crypto.randomBytes(4).toString("hex")}@example.com`;
    const userId = await seedAdmin(email, "admin");
    const setupCookie = await signIn(email);

    const enr = await app.request("/api/auth/two-factor/enable", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: setupCookie }),
      body: JSON.stringify({ password }),
    });
    assert.equal(enr.status, 200);
    const { totpURI } = await enr.json();
    const secret = new URL(totpURI).searchParams.get("secret")!;
    const code = generateTotpCode(secret);
    const ver = await app.request("/api/auth/two-factor/verify-totp", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: setupCookie }),
      body: JSON.stringify({ code }),
    });
    assert.equal(ver.status, 200);
    const mfaCookie = extractCookie(ver, "better-auth.session_token") || setupCookie;

    // Make session MFA stale (match both string and ObjectId userId stored by Better Auth)
    const { ObjectId } = await import("mongodb");
    const sessFilter = ObjectId.isValid(userId) ? { $or: [{ userId }, { userId: new ObjectId(userId) }] } : { userId };
    const stale = new Date(Date.now() - 10 * 60 * 1000);
    await db.collection("session").updateMany(sessFilter, { $set: { mfaVerifiedAt: stale } });

    // Clear replay marker so this test can verify fresh step-up + replay rejection deterministically
    await db.collection("totp_used_steps").deleteMany({ userId });

    // Wrong code fails 401 and leaves mfaVerifiedAt stale
    const wrong = await app.request("/api/admin/mfa/step-up", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ code: code === "000000" ? "111111" : "000000" }),
    });
    assert.equal(wrong.status, 401);
    const stillStale = await db.collection("session").findOne(sessFilter);
    assert.equal(new Date(stillStale.mfaVerifiedAt).getTime(), stale.getTime());

    // Missing mfaVerifiedAt with fresh createdAt must NEVER be inferred as recent MFA
    await db.collection("session").updateMany(sessFilter, {
      $set: { createdAt: new Date() },
      $unset: { mfaVerifiedAt: "" },
    });
    const inferredCheck = await app.request("/api/admin/clients", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({
        name: "Should Never Be Created",
        redirectUris: ["https://never.example.com/cb"],
        clientType: "public",
        accessPolicy: "open",
        isPublic: true,
        isDev: false,
      }),
    });
    assert.equal(inferredCheck.status, 403);
    assert.equal((await inferredCheck.json()).code, "ERR_MFA_STEP_UP_REQUIRED");
    assert.equal(await db.collection("oauthClient").findOne({ name: "Should Never Be Created" }), null);

    // Mismatched expected actor or session on step-up fails 403 without consuming TOTP step
    const badActorStepUp = await app.request("/api/admin/mfa/step-up", {
      method: "POST",
      headers: hdrs({
        "Content-Type": "application/json",
        Cookie: mfaCookie,
        "x-expected-admin-user-id": "wrong-actor-id",
      }),
      body: JSON.stringify({ code }),
    });
    assert.equal(badActorStepUp.status, 403);
    assert.equal((await badActorStepUp.json()).code, "ERR_SESSION_ACTOR_MISMATCH");

    const badSessionStepUp = await app.request("/api/admin/mfa/step-up", {
      method: "POST",
      headers: hdrs({
        "Content-Type": "application/json",
        Cookie: mfaCookie,
        "x-expected-admin-session-id": "wrong-session-id",
      }),
      body: JSON.stringify({ code }),
    });
    assert.equal(badSessionStepUp.status, 403);
    assert.equal((await badSessionStepUp.json()).code, "ERR_SESSION_ACTOR_MISMATCH");

    // Valid code refreshes mfaVerifiedAt and returns matching userId and sessionId
    const ok = await app.request("/api/admin/mfa/step-up", {
      method: "POST",
      headers: hdrs({
        "Content-Type": "application/json",
        Cookie: mfaCookie,
        "x-expected-admin-user-id": userId,
      }),
      body: JSON.stringify({ code }),
    });
    assert.equal(ok.status, 200);
    const okBody = await ok.json();
    assert.equal(okBody.verified, true);
    assert.equal(okBody.userId, userId);
    assert.ok(typeof okBody.sessionId === "string" && okBody.sessionId.length > 0);

    // Mismatched expected actor/session on retried mutation fails 403 with zero DB change
    const boundMismatch = await app.request("/api/admin/clients", {
      method: "POST",
      headers: hdrs({
        "Content-Type": "application/json",
        Cookie: mfaCookie,
        "x-expected-admin-user-id": userId,
        "x-expected-admin-session-id": "other-session-id",
      }),
      body: JSON.stringify({
        name: "Mismatch Bound Client",
        redirectUris: ["https://mismatch.example.com/cb"],
        clientType: "public",
        accessPolicy: "open",
        isPublic: true,
        isDev: false,
      }),
    });
    assert.equal(boundMismatch.status, 403);
    assert.equal((await boundMismatch.json()).code, "ERR_SESSION_ACTOR_MISMATCH");
    assert.equal(await db.collection("oauthClient").findOne({ name: "Mismatch Bound Client" }), null);

    // Matching expected actor/session succeeds on retried mutation
    const boundMatch = await app.request("/api/admin/clients", {
      method: "POST",
      headers: hdrs({
        "Content-Type": "application/json",
        Cookie: mfaCookie,
        "x-expected-admin-user-id": userId,
        "x-expected-admin-session-id": okBody.sessionId,
      }),
      body: JSON.stringify({
        name: "Match Bound Client",
        redirectUris: ["https://match.example.com/cb"],
        clientType: "public",
        accessPolicy: "open",
        isPublic: true,
        isDev: false,
      }),
    });
    assert.equal(boundMatch.status, 201);

    // Authoritative DB session lacking expiresAt must be rejected with 401
    await db.collection("session").updateMany(sessFilter, { $unset: { expiresAt: "" } });
    const missingExpRes = await app.request("/api/admin/stats", {
      headers: hdrs({ Cookie: mfaCookie }),
    });
    assert.equal(missingExpRes.status, 401);

    // Replaying the same TOTP step is rejected with 409 ERR_TOTP_REPLAY (restore expiresAt first)
    await db.collection("session").updateMany(sessFilter, { $set: { expiresAt: new Date(Date.now() + 3600_000) } });
    const replay = await app.request("/api/admin/mfa/step-up", {
      method: "POST",
      headers: hdrs({ "Content-Type": "application/json", Cookie: mfaCookie }),
      body: JSON.stringify({ code }),
    });
    assert.equal(replay.status, 409);
    assert.equal((await replay.json()).code, "ERR_TOTP_REPLAY");
  });
});
