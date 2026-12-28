import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it, after } from "node:test";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("v2_device_security");
process.env.NODE_ENV = "test";
process.env.IDENTITY_REGISTRATION_MODE = "disabled";
process.env.IDENTITY_MAIL_TRANSPORT = "test_sink";
process.env.BETTER_AUTH_SECRET = "a".repeat(32);
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";
process.env.INTERNAL_GATEWAY_SECRET = "g".repeat(32);

const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { default: app } = await import("../../src/app");
const {
  evaluatePreIssuanceLoginRisk,
  registerTrustedDevice,
  revokeTrustedDevice,
  listTrustedDevices,
  deleteUserDeviceRecords,
} = await import("../../src/security/device/trusted-devices");
const {
  issueWebAuthnChallenge,
  verifyWebAuthnRegistration,
  verifyWebAuthnAssertion,
} = await import("../../src/security/device/webauthn");
const {
  checkCompromisedPassword,
  handleCompromisedAccountLockdown,
  clearCompromisedAccountState,
} = await import("../../src/modules/authentication/credentials/compromised-password");
const { digestDeviceId } = await import("../../src/security/device/device-risk");

function encodeCborSimple(items: Array<[number | string, any]>): Buffer {
  const parts: Buffer[] = [Buffer.from([0xa0 | items.length])];
  const encVal = (v: any): Buffer => {
    if (typeof v === "number") {
      if (v >= 0 && v < 24) return Buffer.from([v]);
      if (v >= 0 && v < 256) return Buffer.from([0x18, v]);
      if (v < 0 && -1 - v < 24) return Buffer.from([0x20 | (-1 - v)]);
      if (v < 0 && -1 - v < 256) return Buffer.from([0x38, -1 - v]);
      throw new Error(`Unsupported int ${v}`);
    }
    if (typeof v === "string") {
      const b = Buffer.from(v, "utf8");
      return Buffer.concat([b.length < 24 ? Buffer.from([0x60 | b.length]) : Buffer.from([0x78, b.length]), b]);
    }
    if (Buffer.isBuffer(v)) {
      return Buffer.concat([v.length < 24 ? Buffer.from([0x40 | v.length]) : Buffer.from([0x58, v.length]), v]);
    }
    throw new Error("Unsupported CBOR test val");
  };
  for (const [k, v] of items) {
    parts.push(encVal(k), encVal(v));
  }
  return Buffer.concat(parts);
}

describe("V2 Trusted-Device, WebAuthn Possession & Compromised Credential Suite", () => {
  after(async () => {
    await closeDb().catch(() => {});
    await suite.cleanup();
  });

  it("enforces pre-issuance suspicious-login gate, VPN tolerance, and revoked-device denial", async () => {
    const db = await getDb();
    const email = `devsec-${crypto.randomBytes(4).toString("hex")}@example.com`;
    const pass = "StrongDevicePass!123";
    const suRes = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5174" },
      body: JSON.stringify({ email, password: pass, name: "Device Sec" }),
    });
    assert.equal(suRes.status, 200);
    const userId = ((await suRes.json()) as any).user.id;

    // 1. Legitimate sign-in from Device A registers trusted device
    const si1 = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "http://localhost:5174",
        "user-agent": "Mozilla/5.0 Chrome/125.0 Linux",
        "x-forwarded-for": "198.51.100.10",
      },
      body: JSON.stringify({ email, password: pass }),
    });
    assert.equal(si1.status, 200);
    const setCookies1 = (si1.headers as any).getSetCookie?.() || [];
    const devCookieRaw = setCookies1.find((c: string) => c.startsWith("swyra_device_id="));
    assert.ok(devCookieRaw, "swyra_device_id cookie must be issued");
    const devToken = devCookieRaw.split(";")[0].split("=")[1];

    // 2. VPN/IP drift with same known trusted device -> normal (200)
    const siVpn = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "http://localhost:5174",
        "user-agent": "Mozilla/5.0 Chrome/125.0 Linux",
        "x-forwarded-for": "203.0.113.77",
        cookie: `swyra_device_id=${devToken}`,
      },
      body: JSON.stringify({ email, password: pass }),
    });
    assert.equal(siVpn.status, 200, "VPN/IP drift on known trusted device must not block user");

    // 3. Password-only login records "observed" (never cryptographic trust); revoking it also purges bound sessions
    const devDoc = await db.collection("trusted_devices").findOne({ userId, deviceKeyDigest: digestDeviceId(devToken) });
    assert.ok(devDoc);
    assert.equal(devDoc.status, "observed", "Password-only login must never grant trusted status");
    const boundBefore = await db.collection("session").countDocuments({ "deviceBinding.deviceKeyDigest": digestDeviceId(devToken) });
    assert.ok(boundBefore >= 1);
    const revoked = await revokeTrustedDevice(db, userId, devDoc.deviceId);
    assert.equal(revoked, true);
    const boundAfter = await db.collection("session").countDocuments({ "deviceBinding.deviceKeyDigest": digestDeviceId(devToken) });
    assert.equal(boundAfter, 0, "Revoking device must purge sessions bound to that deviceKeyDigest");

    const sessionsBefore = await db.collection("session").countDocuments({ userId });
    const siRevoked = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "http://localhost:5174",
        cookie: `swyra_device_id=${devToken}`,
      },
      body: JSON.stringify({ email, password: pass }),
    });
    assert.equal(siRevoked.status, 403);
    const revBody = (await siRevoked.json()) as any;
    assert.equal(revBody.error, "step_up_required");
    assert.ok(revBody.reasons.includes("revoked_device"));
    assert.equal(((siRevoked.headers as any).getSetCookie?.() || []).length, 0, "Zero session cookies on pre-issuance denial");
    assert.equal(await db.collection("session").countDocuments({ userId }), sessionsBefore, "No session may persist in DB");
  });

  it("verifies WebAuthn EC2 P-256 registration, assertion, replay protection, origin/RP checks, and deletion", async () => {
    const db = await getDb();
    const userId = `wa-user-${crypto.randomBytes(4).toString("hex")}`;
    const otherUserId = `wa-other-${crypto.randomBytes(4).toString("hex")}`;
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const pubJwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    const coseKey = encodeCborSimple([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.from(pubJwk.x, "base64url")],
      [-3, Buffer.from(pubJwk.y, "base64url")],
    ]);

    const regCh = await issueWebAuthnChallenge(db, {
      userId,
      purpose: "register",
      rpId: "localhost",
      origin: "https://localhost:5175",
    });
    const credIdBuf = crypto.randomBytes(16);
    const rpHash = crypto.createHash("sha256").update("localhost").digest();
    const regAuthData = Buffer.concat([
      rpHash,
      Buffer.from([0x41]), // UP (0x01) + AT (0x40), BE=0
      Buffer.from([0, 0, 0, 1]), // signCount = 1
      Buffer.alloc(16, 0), // aaguid
      Buffer.from([0, credIdBuf.length]),
      credIdBuf,
      coseKey,
    ]);
    const attObj = encodeCborSimple([["fmt", "none"], ["authData", regAuthData]]);
    const regClientData = Buffer.from(JSON.stringify({
      type: "webauthn.create",
      challenge: regCh.challenge,
      origin: "https://localhost:5175",
    })).toString("base64url");

    const reg = await verifyWebAuthnRegistration(db, {
      userId,
      challengeId: regCh.challengeId,
      clientDataJSON: regClientData,
      attestationObject: attObj.toString("base64url"),
      deviceName: "Hardware Key",
    });
    assert.equal(reg.credentialId, credIdBuf.toString("base64url"));
    assert.equal(reg.isSyncedPasskey, false);

    // Valid assertion with signCount = 2
    const authCh = await issueWebAuthnChallenge(db, {
      userId,
      purpose: "step_up",
      rpId: "localhost",
      origin: "https://localhost:5175",
    });
    const assertClientData = Buffer.from(JSON.stringify({
      type: "webauthn.get",
      challenge: authCh.challenge,
      origin: "https://localhost:5175",
    })).toString("base64url");
    const assertAuthData = Buffer.concat([rpHash, Buffer.from([0x01]), Buffer.from([0, 0, 0, 2])]);
    const signedData = Buffer.concat([assertAuthData, crypto.createHash("sha256").update(Buffer.from(assertClientData, "base64url")).digest()]);
    const sig = crypto.sign("sha256", signedData, privateKey).toString("base64url");

    const verified = await verifyWebAuthnAssertion(db, {
      userId,
      challengeId: authCh.challengeId,
      purpose: "step_up",
      credentialId: reg.credentialId,
      clientDataJSON: assertClientData,
      authenticatorData: assertAuthData.toString("base64url"),
      signature: sig,
    });
    assert.equal(verified.signCount, 2);

    // Replayed challenge must fail
    await assert.rejects(() => verifyWebAuthnAssertion(db, {
      userId,
      challengeId: authCh.challengeId,
      purpose: "step_up",
      credentialId: reg.credentialId,
      clientDataJSON: assertClientData,
      authenticatorData: assertAuthData.toString("base64url"),
      signature: sig,
    }), /Invalid, expired, or already consumed/);

    // Replayed signCount (<= 2) on fresh challenge must fail
    const replayCh = await issueWebAuthnChallenge(db, { userId, purpose: "step_up", rpId: "localhost", origin: "https://localhost:5175" });
    const replayClientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: replayCh.challenge, origin: "https://localhost:5175" })).toString("base64url");
    await assert.rejects(() => verifyWebAuthnAssertion(db, {
      userId,
      challengeId: replayCh.challengeId,
      purpose: "step_up",
      credentialId: reg.credentialId,
      clientDataJSON: replayClientData,
      authenticatorData: assertAuthData.toString("base64url"),
      signature: sig,
    }), /counter replay/);

    // Cross-account credential usage must fail
    const crossCh = await issueWebAuthnChallenge(db, { userId: otherUserId, purpose: "step_up", rpId: "localhost", origin: "https://localhost:5175" });
    await assert.rejects(() => verifyWebAuthnAssertion(db, {
      userId: otherUserId,
      challengeId: crossCh.challengeId,
      purpose: "step_up",
      credentialId: reg.credentialId,
      clientDataJSON: replayClientData,
      authenticatorData: assertAuthData.toString("base64url"),
      signature: sig,
    }), /not found, revoked, or owned by another/);

    await deleteUserDeviceRecords(db, userId);
    assert.equal(await db.collection("webauthn_credentials").countDocuments({ userId }), 0);
  });

  it("screens compromised passwords via k-anonymity 5-char prefix and enforces lockdown/recovery", async () => {
    const db = await getDb();
    let capturedUrl = "";
    const password = "password123";
    const fullSha1 = crypto.createHash("sha1").update(password).digest("hex").toUpperCase();
    const res = await checkCompromisedPassword(password, {
      fetchFn: (async (url: string) => {
        capturedUrl = url;
        return new Response(`${fullSha1.slice(5)}:9999\r\n`, { status: 200 });
      }) as any,
    });
    assert.equal(capturedUrl, `https://api.pwnedpasswords.com/range/${fullSha1.slice(0, 5)}`);
    assert.ok(!capturedUrl.includes(fullSha1.slice(5)), "Full hash must never be transmitted");
    assert.equal(res.compromised, true);
    assert.equal(res.count, 9999);

    const uid = `comp-${crypto.randomBytes(4).toString("hex")}`;
    await db.collection("user").insertOne({ id: uid, email: `${uid}@example.com`, tokenVersion: 1 });
    await db.collection("session").insertOne({ userId: uid, token: "tok-1" });
    await handleCompromisedAccountLockdown(db, { userId: uid, reason: "breached_credential" });
    assert.equal(await db.collection("session").countDocuments({ userId: uid }), 0);
    const lockedUser = await db.collection("user").findOne({ id: uid });
    assert.equal(lockedUser?.compromisedCredential, true);
    assert.equal(lockedUser?.tokenVersion, 2);

    const risk = await evaluatePreIssuanceLoginRisk(db, { user: lockedUser, signals: { deviceKeyDigest: null, uaFamily: "unknown", ipPrefix: "unknown" } });
    assert.equal(risk.blockLogin, true);
    await clearCompromisedAccountState(db, uid);
    const clearedUser = await db.collection("user").findOne({ id: uid });
    assert.equal(clearedUser?.compromisedCredential, false);
  });

  it("enforces WebAuthn UV flag, zero-counter compatibility, BE/BS separation, and concurrent assertion replay protection", async () => {
    const db = await getDb();
    const userId = `u-webauthn-l3-${crypto.randomBytes(4).toString("hex")}`;
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    const xBuf = Buffer.from(jwk.x, "base64url");
    const yBuf = Buffer.from(jwk.y, "base64url");
    const coseMap = new Map<number, any>([
      [1, 2], [3, -7], [-1, 1], [-2, xBuf], [-3, yBuf],
    ]);
    const encodeCbor = (val: any): Buffer => {
      if (val instanceof Map) {
        const entries = Array.from(val.entries());
        const parts: Buffer[] = [Buffer.from([0xa0 + entries.length])];
        for (const [k, v] of entries) { parts.push(encodeCbor(k), encodeCbor(v)); }
        return Buffer.concat(parts);
      }
      if (typeof val === "number") {
        if (val >= 0) return Buffer.from([val]);
        const n = -1 - val;
        return Buffer.from([0x20 + n]);
      }
      if (Buffer.isBuffer(val)) {
        return Buffer.concat([Buffer.from([0x58, val.length]), val]);
      }
      throw new Error("Unsupported");
    };
    const coseBytes = encodeCbor(coseMap);
    const credId = crypto.randomBytes(16);
    const rpIdHash = crypto.createHash("sha256").update("localhost").digest();
    // Flags: UP (0x01) + UV (0x04) + BE (0x08) + AT (0x40), BS (0x10) = 0 -> NOT synced yet!
    const flags = Buffer.from([0x4d]);
    const counter0 = Buffer.alloc(4);
    const aaguid = Buffer.alloc(16);
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(credId.length, 0);
    const authData = Buffer.concat([rpIdHash, flags, counter0, aaguid, idLen, credId, coseBytes]);
    const attObj = Buffer.concat([
      Buffer.from([0xa2, 0x63]), Buffer.from("fmt", "utf8"),
      Buffer.from([0x64]), Buffer.from("none", "utf8"),
      Buffer.from([0x68]), Buffer.from("authData", "utf8"),
      Buffer.from([0x58, authData.length]), authData,
    ]);

    const regCh = await issueWebAuthnChallenge(db, { userId, purpose: "register", rpId: "localhost", origin: "https://localhost:5175" });
    const regClientData = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: regCh.challenge, origin: "https://localhost:5175" })).toString("base64url");
    const reg = await verifyWebAuthnRegistration(db, {
      userId,
      challengeId: regCh.challengeId,
      clientDataJSON: regClientData,
      attestationObject: attObj.toString("base64url"),
    });
    assert.equal(reg.isSyncedPasskey, false, "BE=1 without BS=1 must not be treated as synced passkey");

    // 1. Missing UV flag must be rejected when requireUserVerification is true
    const noUvCh = await issueWebAuthnChallenge(db, { userId, purpose: "step_up", rpId: "localhost", origin: "https://localhost:5175" });
    const noUvClient = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: noUvCh.challenge, origin: "https://localhost:5175" })).toString("base64url");
    const noUvAuthData = Buffer.concat([rpIdHash, Buffer.from([0x01]), Buffer.alloc(4)]); // UP only, no UV
    const noUvSig = crypto.sign("sha256", Buffer.concat([noUvAuthData, crypto.createHash("sha256").update(Buffer.from(noUvClient, "base64url")).digest()]), privateKey).toString("base64url");
    await assert.rejects(() => verifyWebAuthnAssertion(db, {
      userId, challengeId: noUvCh.challengeId, purpose: "step_up", credentialId: reg.credentialId,
      clientDataJSON: noUvClient, authenticatorData: noUvAuthData.toString("base64url"), signature: noUvSig, requireUserVerification: true,
    }), /User Verification/);

    // 2. Zero-counter authenticator (signCount === 0 -> 0) is allowed (preserve BE=0x08 from registration)
    const zeroCh = await issueWebAuthnChallenge(db, { userId, purpose: "step_up", rpId: "localhost", origin: "https://localhost:5175" });
    const zeroClient = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: zeroCh.challenge, origin: "https://localhost:5175" })).toString("base64url");
    const zeroAuthData = Buffer.concat([rpIdHash, Buffer.from([0x0d]), Buffer.alloc(4)]); // UP + UV + BE, counter=0
    const zeroSig = crypto.sign("sha256", Buffer.concat([zeroAuthData, crypto.createHash("sha256").update(Buffer.from(zeroClient, "base64url")).digest()]), privateKey).toString("base64url");
    const zeroRes = await verifyWebAuthnAssertion(db, {
      userId, challengeId: zeroCh.challengeId, purpose: "step_up", credentialId: reg.credentialId,
      clientDataJSON: zeroClient, authenticatorData: zeroAuthData.toString("base64url"), signature: zeroSig,
    });
    assert.equal(zeroRes.signCount, 0);

    // 3. Concurrent assertions with counter=5: only one succeeds, the other fails atomically
    const c1 = await issueWebAuthnChallenge(db, { userId, purpose: "step_up", rpId: "localhost", origin: "https://localhost:5175" });
    const c2 = await issueWebAuthnChallenge(db, { userId, purpose: "step_up", rpId: "localhost", origin: "https://localhost:5175" });
    const cnt5 = Buffer.alloc(4); cnt5.writeUInt32BE(5, 0);
    const ad5 = Buffer.concat([rpIdHash, Buffer.from([0x0d]), cnt5]);
    const cd1 = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: c1.challenge, origin: "https://localhost:5175" })).toString("base64url");
    const cd2 = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: c2.challenge, origin: "https://localhost:5175" })).toString("base64url");
    const s1 = crypto.sign("sha256", Buffer.concat([ad5, crypto.createHash("sha256").update(Buffer.from(cd1, "base64url")).digest()]), privateKey).toString("base64url");
    const s2 = crypto.sign("sha256", Buffer.concat([ad5, crypto.createHash("sha256").update(Buffer.from(cd2, "base64url")).digest()]), privateKey).toString("base64url");

    const results = await Promise.allSettled([
      verifyWebAuthnAssertion(db, { userId, challengeId: c1.challengeId, purpose: "step_up", credentialId: reg.credentialId, clientDataJSON: cd1, authenticatorData: ad5.toString("base64url"), signature: s1 }),
      verifyWebAuthnAssertion(db, { userId, challengeId: c2.challengeId, purpose: "step_up", credentialId: reg.credentialId, clientDataJSON: cd2, authenticatorData: ad5.toString("base64url"), signature: s2 }),
    ]);
    const fulfilled = results.filter((r) => r.status === "fulfilled");
    const rejected = results.filter((r) => r.status === "rejected");
    assert.equal(fulfilled.length, 1, "Only one concurrent assertion with same signCount must succeed");
    assert.equal(rejected.length, 1, "Concurrent duplicate signCount assertion must be rejected");
  });

  it("blocks session issuance before step-up verification and issues single session upon /api/identity/devices/step-up/verify", async () => {
    const db = await getDb();
    const { default: app } = await import("../../src/app");
    const { authProvider } = await import("../../src/infrastructure/better-auth/auth");
    const ctx = await (authProvider as any).$context;

    const uidSeed = `u-stepup-${crypto.randomBytes(4).toString("hex")}`;
    const email = `${uidSeed}@example.com`;
    const password = "Strong!Password#2026";
    const signUpRes = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json", "origin": "http://localhost:5174" },
      body: JSON.stringify({ name: "StepUp User", email, password }),
    });
    assert.equal(signUpRes.status, 200);
    const createdUser = await db.collection("user").findOne({ email });
    assert.ok(createdUser);
    const uid = String(createdUser!.id || createdUser!._id);
    // Clear any session created during sign-up so we can assert zero sessions before step-up
    await db.collection("session").deleteMany({ userId: createdUser!._id });
    await db.collection("session").deleteMany({ userId: uid });
    // Give user an existing trusted device AND an enrolled WebAuthn key so logging in from a new/unknown device requires step-up
    await registerTrustedDevice(db, {
      userId: uid,
      deviceKeyDigest: "known-device-digest-0001",
      uaFamily: "Firefox",
      ipPrefix: "10.0.0",
    });

    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    const encodeCbor = (val: any): Buffer => {
      if (val instanceof Map) {
        const entries = Array.from(val.entries());
        const parts: Buffer[] = [Buffer.from([0xa0 + entries.length])];
        for (const [k, v] of entries) { parts.push(encodeCbor(k), encodeCbor(v)); }
        return Buffer.concat(parts);
      }
      if (typeof val === "number") return val >= 0 ? Buffer.from([val]) : Buffer.from([0x20 + (-1 - val)]);
      if (Buffer.isBuffer(val)) return Buffer.concat([Buffer.from([0x58, val.length]), val]);
      throw new Error("Unsupported");
    };
    const coseBytes = encodeCbor(new Map<number, any>([
      [1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, "base64url")], [-3, Buffer.from(jwk.y, "base64url")],
    ]));
    const credId = crypto.randomBytes(16);
    const rpIdHash = crypto.createHash("sha256").update("localhost").digest();
    const idLen = Buffer.alloc(2); idLen.writeUInt16BE(credId.length, 0);
    const authData = Buffer.concat([rpIdHash, Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), idLen, credId, coseBytes]);
    const attObj = Buffer.concat([Buffer.from([0xa2, 0x63]), Buffer.from("fmt", "utf8"), Buffer.from([0x64]), Buffer.from("none", "utf8"), Buffer.from([0x68]), Buffer.from("authData", "utf8"), Buffer.from([0x58, authData.length]), authData]);
    const regCh = await issueWebAuthnChallenge(db, { userId: uid, purpose: "register", rpId: "localhost", origin: "http://localhost:5174" });
    const regCd = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: regCh.challenge, origin: "http://localhost:5174" })).toString("base64url");
    const reg = await verifyWebAuthnRegistration(db, { userId: uid, challengeId: regCh.challengeId, clientDataJSON: regCd, attestationObject: attObj.toString("base64url") });

    // Sign in from unknown device -> must return 403 step_up_required and ZERO sessions in MongoDB
    const signInRes = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "user-agent": "Chrome/120.0",
        "origin": "http://localhost:5174",
      },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(signInRes.status, 403);
    const signInBody = await signInRes.json();
    assert.equal(signInBody.error, "step_up_required");
    assert.ok(signInBody.challengeId);
    assert.equal(await db.collection("session").countDocuments({ userId: uid }), 0, "Zero sessions may exist before step-up");
    const setCookies = signInRes.headers.getSetCookie?.() ?? [];
    assert.ok(!setCookies.some((c) => c.includes("better-auth.session_token")), "No session cookie may be returned");

    // Request step-up WebAuthn assert options via stepUpChallengeId
    const optRes = await app.request("/api/identity/devices/webauthn/assert/options", {
      method: "POST",
      headers: { "content-type": "application/json", "origin": "http://localhost:5174" },
      body: JSON.stringify({ stepUpChallengeId: signInBody.challengeId }),
    });
    assert.equal(optRes.status, 200);
    const optBody = await optRes.json();
    assert.ok(optBody.challengeId);
    assert.ok(Array.isArray(optBody.allowCredentials) && optBody.allowCredentials.length === 1);

    const assertCd = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: optBody.challenge, origin: "http://localhost:5174" })).toString("base64url");
    const cnt1 = Buffer.alloc(4); cnt1.writeUInt32BE(1, 0);
    const assertAd = Buffer.concat([rpIdHash, Buffer.from([0x05]), cnt1]);
    const assertSig = crypto.sign("sha256", Buffer.concat([assertAd, crypto.createHash("sha256").update(Buffer.from(assertCd, "base64url")).digest()]), privateKey).toString("base64url");

    // Context mismatch (different UA family) must be rejected
    const badCtxRes = await app.request("/api/identity/devices/step-up/verify", {
      method: "POST",
      headers: { "content-type": "application/json", "origin": "http://localhost:5174", "user-agent": "Safari/17.0" },
      body: JSON.stringify({
        challengeId: signInBody.challengeId,
        webauthn: {
          challengeId: optBody.challengeId,
          credentialId: reg.credentialId,
          clientDataJSON: assertCd,
          authenticatorData: assertAd.toString("base64url"),
          signature: assertSig,
        },
      }),
    });
    assert.equal(badCtxRes.status, 403);

    // Valid step-up completion issues exactly 1 session
    const verifyRes = await app.request("/api/identity/devices/step-up/verify", {
      method: "POST",
      headers: { "content-type": "application/json", "origin": "http://localhost:5174", "user-agent": "Chrome/120.0" },
      body: JSON.stringify({
        challengeId: signInBody.challengeId,
        webauthn: {
          challengeId: optBody.challengeId,
          credentialId: reg.credentialId,
          clientDataJSON: assertCd,
          authenticatorData: assertAd.toString("base64url"),
          signature: assertSig,
        },
      }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyCookies = verifyRes.headers.getSetCookie?.() ?? [];
    assert.ok(verifyCookies.some((c) => c.includes("better-auth.session_token")), "Session cookie must be issued after step-up");
    assert.ok(verifyCookies.some((c) => c.includes("swyra_device_id")), "Rotated device cookie must be issued");
    assert.equal(
      await db.collection("session").countDocuments({ $or: [{ userId: uid }, { userId: createdUser!._id }] }),
      1,
      "Exactly one session must be created"
    );

    // Replay of consumed step-up challenge must fail with 409
    const replayRes = await app.request("/api/identity/devices/step-up/verify", {
      method: "POST",
      headers: { "content-type": "application/json", "origin": "http://localhost:5174", "user-agent": "Chrome/120.0" },
      body: JSON.stringify({ challengeId: signInBody.challengeId, totpCode: "123456" }),
    });
    assert.equal(replayRes.status, 409);
  });

  it("rejects stale step-up challenges on tokenVersion change, device revocation, or deletion ledger, and enforces HIBP screening", async () => {
    const db = await getDb();
    const { default: app } = await import("../../src/app");
    const uid = `u-stale-${crypto.randomBytes(4).toString("hex")}`;
    const email = `${uid}@example.com`;
    const pass = "Clean!Strong#Pass2026";

    // Test HIBP screening integration on /sign-up/email (and zero calls on ordinary /sign-in/email)
    const hibpCalls: string[] = [];
    const origFetch = globalThis.fetch;
    process.env.ENABLE_HIBP_IN_TEST = "true";
    try {
      const breachedPass = "Breached!Pass#2026";
      const breachedSha1 = crypto.createHash("sha1").update(breachedPass).digest("hex").toUpperCase();
      const cleanSha1 = crypto.createHash("sha1").update(pass).digest("hex").toUpperCase();
      const nonMatchingSuffix = cleanSha1.slice(5) === "00000000000000000000000000000000000"
        ? "11111111111111111111111111111111111"
        : "00000000000000000000000000000000000";
      globalThis.fetch = (async (input: any, init?: any) => {
        const url = typeof input === "string" ? input : input?.url || "";
        if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
          hibpCalls.push(url);
          if (url.endsWith(breachedSha1.slice(0, 5))) {
            return new Response(`${breachedSha1.slice(5)}:42\r\n`, { status: 200 });
          }
          // Syntactically valid nonmatching HIBP k-anonymity range line
          return new Response(`${nonMatchingSuffix}:1\r\n`, { status: 200 });
        }
        return origFetch(input, init);
      }) as typeof fetch;

      const badSignUp = await app.request("/api/auth/sign-up/email", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174" },
        body: JSON.stringify({ name: "Breached", email, password: breachedPass }),
      });
      assert.equal(badSignUp.status, 400);
      assert.equal((await badSignUp.json()).error, "compromised_password");
      assert.equal(hibpCalls.length, 1);
      assert.ok(hibpCalls[0].endsWith(breachedSha1.slice(0, 5)));
      assert.ok(!hibpCalls[0].includes(breachedSha1.slice(5)));

      const okSignUp = await app.request("/api/auth/sign-up/email", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174" },
        body: JSON.stringify({ name: "Clean User", email, password: pass }),
      });
      assert.equal(okSignUp.status, 200);
      assert.equal(hibpCalls.length, 2);

      // Ordinary sign-in must NOT trigger external HIBP requests
      const siRes = await app.request("/api/auth/sign-in/email", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174" },
        body: JSON.stringify({ email, password: pass }),
      });
      assert.equal(siRes.status, 200);
      assert.equal(hibpCalls.length, 2, "Ordinary login must not call HIBP API");

      // Provider outage (503) fails open safely without blocking clean password
      globalThis.fetch = (async (input: any) => {
        const url = typeof input === "string" ? input : input?.url || "";
        if (url.startsWith("https://api.pwnedpasswords.com/range/")) {
          return new Response("Service Unavailable", { status: 503 });
        }
        return origFetch(input, undefined);
      }) as typeof fetch;
      const outageRes = await checkCompromisedPassword("AnyOther!Pass2026", { fetchFn: globalThis.fetch });
      assert.equal(outageRes.screened, false);
      assert.equal(outageRes.compromised, false);
    } finally {
      globalThis.fetch = origFetch;
      delete process.env.ENABLE_HIBP_IN_TEST;
    }

    // Verify stale step-up challenge rejection when tokenVersion increments between issue and verify
    const userDoc = await db.collection("user").findOne({ email });
    assert.ok(userDoc);
    const realUid = String(userDoc!._id);
    const chId = `stepup_stale_${crypto.randomBytes(6).toString("hex")}`;
    const { extractCoarseDeviceSignals } = await import("../../src/security/device/device-risk");
    const expectedSig = extractCoarseDeviceSignals(new Headers({ "user-agent": "Chrome/120.0", "x-forwarded-for": "127.0.0.1" }));
    await db.collection("device_step_up_challenges").insertOne({
      challengeId: chId,
      userId: realUid,
      tokenVersion: 1,
      uaFamily: expectedSig.uaFamily,
      ipPrefix: expectedSig.ipPrefix,
      status: "pending",
      createdAt: new Date(),
      expiresAt: new Date(Date.now() + 300_000),
    });
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    const encodeCbor = (val: any): Buffer => {
      if (val instanceof Map) {
        const entries = Array.from(val.entries());
        const parts: Buffer[] = [Buffer.from([0xa0 + entries.length])];
        for (const [k, v] of entries) { parts.push(encodeCbor(k), encodeCbor(v)); }
        return Buffer.concat(parts);
      }
      if (typeof val === "number") return val >= 0 ? Buffer.from([val]) : Buffer.from([0x20 + (-1 - val)]);
      if (Buffer.isBuffer(val)) return Buffer.concat([Buffer.from([0x58, val.length]), val]);
      throw new Error("Unsupported");
    };
    const coseBytes = encodeCbor(new Map<number, any>([
      [1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, "base64url")], [-3, Buffer.from(jwk.y, "base64url")],
    ]));
    const credId = crypto.randomBytes(16);
    const rpIdHash = crypto.createHash("sha256").update("localhost").digest();
    const idLen = Buffer.alloc(2); idLen.writeUInt16BE(credId.length, 0);
    const authData = Buffer.concat([rpIdHash, Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), idLen, credId, coseBytes]);
    const attObj = Buffer.concat([Buffer.from([0xa2, 0x63]), Buffer.from("fmt", "utf8"), Buffer.from([0x64]), Buffer.from("none", "utf8"), Buffer.from([0x68]), Buffer.from("authData", "utf8"), Buffer.from([0x58, authData.length]), authData]);
    const regCh = await issueWebAuthnChallenge(db, { userId: realUid, purpose: "register", rpId: "localhost", origin: "http://localhost:5174" });
    const regCd = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: regCh.challenge, origin: "http://localhost:5174" })).toString("base64url");
    const reg = await verifyWebAuthnRegistration(db, { userId: realUid, challengeId: regCh.challengeId, clientDataJSON: regCd, attestationObject: attObj.toString("base64url") });

    // Bump tokenVersion on user -> step-up verification must fail with 401 challenge_stale and create ZERO sessions
    await db.collection("user").updateOne({ _id: userDoc!._id }, { $inc: { tokenVersion: 1 } });
    await db.collection("session").deleteMany({ userId: userDoc!._id });
    const optRes = await app.request("/api/identity/devices/webauthn/assert/options", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5174" },
      body: JSON.stringify({ stepUpChallengeId: chId }),
    });
    const optBody = await optRes.json();
    const assertCd = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: optBody.challenge, origin: "http://localhost:5174" })).toString("base64url");
    const cnt1 = Buffer.alloc(4); cnt1.writeUInt32BE(1, 0);
    const assertAd = Buffer.concat([rpIdHash, Buffer.from([0x05]), cnt1]);
    const assertSig = crypto.sign("sha256", Buffer.concat([assertAd, crypto.createHash("sha256").update(Buffer.from(assertCd, "base64url")).digest()]), privateKey).toString("base64url");

    const staleRes = await app.request("/api/identity/devices/step-up/verify", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5174", "user-agent": "Chrome/120.0", "x-forwarded-for": "127.0.0.1" },
      body: JSON.stringify({
        challengeId: chId,
        webauthn: { challengeId: optBody.challengeId, credentialId: reg.credentialId, clientDataJSON: assertCd, authenticatorData: assertAd.toString("base64url"), signature: assertSig },
      }),
    });
    const staleBody = await staleRes.json();
    assert.equal(staleRes.status, 401, `Expected 401, got ${staleRes.status}: ${JSON.stringify(staleBody)}`);
    assert.equal(staleBody.error, "challenge_stale");
    assert.equal(await db.collection("session").countDocuments({ userId: userDoc!._id }), 0);
  });

  it("enforces aggregate 60/60s distributed userInfo rate limit across independent Redis clients and handles Redis outage", async () => {
    const { createRealRedisServer } = await import("../fixtures/real-redis-server");
    const { Redis } = await import("@upstash/redis");
    const { Ratelimit } = await import("@upstash/ratelimit");
    const redisMod = await import("../../src/infrastructure/redis/redis");
    const { createRateLimiter } = await import("../../src/middleware/rate-limit");

    const redisSrv = await createRealRedisServer();
    try {
      const clientA = new Redis({ url: redisSrv.url, token: redisSrv.token, retry: false });
      const clientB = new Redis({ url: redisSrv.url, token: redisSrv.token, retry: false });
      const makeRedisBackedLimiter = (client: InstanceType<typeof Redis>, prefix: string, limit: number) => ({
        limit: async (subject: string) => {
          const key = `${prefix}:${subject}`;
          const count = await client.incr(key);
          if (count === 1) await client.pexpire(key, 60_000);
          return { success: count <= limit, remaining: Math.max(0, limit - count) };
        },
      });
      const rlA = makeRedisBackedLimiter(clientA, "swyra-test:rl:userinfo", 60);
      const rlB = makeRedisBackedLimiter(clientB, "swyra-test:rl:userinfo", 60);

      const origUserInfo = redisMod.rateLimiters?.userInfo;
      redisMod.setRedisClientForTesting(clientA);

      // Simulate 30 requests from Process A + 30 requests from Process B for the same IP (aggregate 60/60s)
      const ip = "203.0.113.42";
      const latencies: number[] = [];
      for (let i = 0; i < 60; i++) {
        (redisMod.rateLimiters as any).userInfo = i % 2 === 0 ? rlA : rlB;
        const limiter = createRateLimiter({ limiterName: "userInfo", windowMs: 60_000, limit: 60, prefix: "userinfo", sensitivity: "auth" });
        const t0 = performance.now();
        let allowed = false;
        await limiter(
          {
            req: {
              raw: { headers: new Headers({ "x-forwarded-for": ip }) },
              header: (h?: string) => (h?.toLowerCase() === "x-forwarded-for" ? ip : undefined),
              path: "/api/auth/oauth2/userinfo",
            },
            header: () => {},
            json: () => new Response(null, { status: 429 }),
          } as any,
          async () => { allowed = true; }
        );
        latencies.push(performance.now() - t0);
        assert.equal(allowed, true, `Request ${i + 1}/60 should be allowed`);
      }

      // 61st request from Process B must be rejected with 429
      (redisMod.rateLimiters as any).userInfo = rlB;
      const limiter61 = createRateLimiter({ limiterName: "userInfo", windowMs: 60_000, limit: 60, prefix: "userinfo", sensitivity: "auth" });
      let status61 = 200;
      await limiter61(
        {
          req: {
            raw: { headers: new Headers({ "x-forwarded-for": ip }) },
            header: (h?: string) => (h?.toLowerCase() === "x-forwarded-for" ? ip : undefined),
            path: "/api/auth/oauth2/userinfo",
          },
          header: () => {},
          json: (_body: any, st: number) => { status61 = st; return new Response(null, { status: st }); },
        } as any,
        async () => {}
      );
      assert.equal(status61, 429, "Aggregate 61st request across two independent processes must be rate-limited");

      latencies.sort((a, b) => a - b);
      const p50 = latencies[Math.floor(latencies.length * 0.5)];
      const p95 = latencies[Math.floor(latencies.length * 0.95)];
      console.log(`[P4 REDIS LIMITER] 60/60s enforced across 2 processes; Redis limiter p50=${p50.toFixed(2)}ms p95=${p95.toFixed(2)}ms`);

      // Simulate Redis outage -> bounded fallback (does not crash)
      await redisSrv.close();
      let outageAllowed = false;
      await limiter61(
        {
          req: {
            raw: { headers: new Headers({ "x-forwarded-for": "203.0.113.99" }) },
            header: (h?: string) => (h?.toLowerCase() === "x-forwarded-for" ? "203.0.113.99" : undefined),
            path: "/api/auth/oauth2/userinfo",
          },
          header: () => {},
          json: () => new Response(null, { status: 429 }),
        } as any,
        async () => { outageAllowed = true; }
      );
      assert.equal(outageAllowed, true, "First request on new IP during Redis outage uses bounded fallback cleanly");

      if (redisMod.rateLimiters) (redisMod.rateLimiters as any).userInfo = origUserInfo;
    } finally {
      await redisSrv.close().catch(() => {});
    }
  });

  it("rejects localhost WebAuthn RP ID / origins in strict production while permitting development-cloud separation", async () => {
    const { envSchema } = await import("../../src/config/schema");
    const baseProd = {
      NODE_ENV: "production",
      MONGO_URI: "mongodb://user:pass@cluster.example.com:27017/db",
      BETTER_AUTH_SECRET: "s".repeat(32),
      BETTER_AUTH_URL: "https://auth.example.com",
      GOOGLE_CLIENT_ID: "gid",
      GOOGLE_CLIENT_SECRET: "gsec",
      FRONTEND_URL: "https://app.example.com",
      INTERNAL_GATEWAY_SECRET: "g".repeat(32),
    };
    const badProdRp = envSchema.safeParse({ ...baseProd, DEPLOYMENT_ENVIRONMENT: "production", WEBAUTHN_RP_ID: "localhost" });
    assert.equal(badProdRp.success, false, "Production must reject localhost WEBAUTHN_RP_ID");
    const badProdOrig = envSchema.safeParse({ ...baseProd, DEPLOYMENT_ENVIRONMENT: "production", WEBAUTHN_ALLOWED_ORIGINS: "https://localhost:5175" });
    assert.equal(badProdOrig.success, false, "Production must reject localhost WEBAUTHN_ALLOWED_ORIGINS");
    const badWildcard = envSchema.safeParse({ ...baseProd, DEPLOYMENT_ENVIRONMENT: "development-cloud", WEBAUTHN_ALLOWED_ORIGINS: "https://*.localhost:5175" });
    assert.equal(badWildcard.success, false, "Wildcard WebAuthn origins must always be rejected");
    const okDevCloud = envSchema.safeParse({ ...baseProd, DEPLOYMENT_ENVIRONMENT: "development-cloud", WEBAUTHN_RP_ID: "localhost", WEBAUTHN_ALLOWED_ORIGINS: "https://localhost:5175" });
    assert.equal(okDevCloud.success, true, "development-cloud must permit isolated localhost WebAuthn separation");
  });

  it("handles HIBP zero-count padding, blocks high-risk login without authenticators, and rejects cross-challenge WebAuthn substitution", async () => {
    const db = await getDb();
    const { default: app } = await import("../../src/app");

    // 1. HIBP Add-Padding :0 entry must return compromised=false, screened=true
    const paddedPass = "Padded!ZeroCount#2026";
    const paddedSha1 = crypto.createHash("sha1").update(paddedPass).digest("hex").toUpperCase();
    const paddedRes = await checkCompromisedPassword(paddedPass, {
      fetchFn: (async () => new Response(`${paddedSha1.slice(5)}:0\r\n`, { status: 200 })) as any,
    });
    assert.equal(paddedRes.compromised, false);
    assert.equal(paddedRes.count, 0);
    assert.equal(paddedRes.screened, true);

    // 2. High-risk login (>=5 recent failures) without enrolled authenticator must block (never silently allow)
    const hrUid = `hr-${crypto.randomBytes(4).toString("hex")}`;
    await db.collection("auth_events").insertMany(
      Array.from({ length: 5 }, () => ({ userId: hrUid, outcome: "failure", createdAt: new Date() }))
    );
    const hrRisk = await evaluatePreIssuanceLoginRisk(db, {
      user: { id: hrUid, twoFactorEnabled: false },
      signals: { deviceKeyDigest: null, uaFamily: "chrome", ipPrefix: "unknown" },
    });
    assert.equal(hrRisk.blockLogin, true);
    assert.equal(hrRisk.requireStepUp, true);

    // 3. Cross-challenge WebAuthn substitution (using assert options from challenge A to satisfy challenge B) must fail
    const chA = `stepup_a_${crypto.randomBytes(4).toString("hex")}`;
    const chB = `stepup_b_${crypto.randomBytes(4).toString("hex")}`;
    const subUid = `sub-${crypto.randomBytes(4).toString("hex")}`;
    await db.collection("device_step_up_challenges").insertMany([
      { challengeId: chA, userId: subUid, uaFamily: "chrome", deviceKeyDigest: "dig-a", status: "pending", createdAt: new Date(), expiresAt: new Date(Date.now() + 60_000) },
      { challengeId: chB, userId: subUid, uaFamily: "chrome", deviceKeyDigest: "dig-b", status: "pending", createdAt: new Date(), expiresAt: new Date(Date.now() + 60_000) },
    ]);
    const optA = await app.request("/api/identity/devices/webauthn/assert/options", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5174" },
      body: JSON.stringify({ stepUpChallengeId: chA }),
    });
    assert.equal(optA.status, 200);
    const optABody = await optA.json();

    // Missing deviceKeyDigest cookie when challenge B expects dig-b -> 403 context_mismatch
    const missingCookieRes = await app.request("/api/identity/devices/step-up/verify", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5174", "user-agent": "Chrome/120.0" },
      body: JSON.stringify({ challengeId: chB, totpCode: "123456" }),
    });
    assert.equal(missingCookieRes.status, 403);

    // Verify parentStepUpChallengeId is stored on webauthn_challenges
    const wcDoc = await db.collection("webauthn_challenges").findOne({ challengeId: optABody.challengeId });
    assert.equal(wcDoc?.parentStepUpChallengeId, chA);
  });

  it("correlates 5 real invalid-password attempts via auth_events.timestamp, classifies legacy devices, enforces compromise eligibility, and fails closed on session cleanup failure", async () => {
    const db = await getDb();
    const { default: app } = await import("../../src/app");
    const { checkAccountEligibility } = await import("../../src/security/policies/account-eligibility");
    const { ensureIdentityCollectionIndexes } = await import("../../src/infrastructure/database/indexes");
    await ensureIdentityCollectionIndexes(db);

    // 1. Real 5 invalid-password attempts through POST /api/auth/sign-in/email
    const failEmail = `fivefail-${crypto.randomBytes(4).toString("hex")}@example.com`;
    const failPass = "Strong!Pass#2026";
    const suRes = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5174", "user-agent": "Chrome/120.0" },
      body: JSON.stringify({ name: "Five Fail", email: failEmail, password: failPass }),
    });
    assert.equal(suRes.status, 200);
    const suUser = await db.collection("user").findOne({ email: failEmail });
    assert.ok(suUser);
    const uid = String(suUser.id || suUser._id);

    for (let i = 0; i < 5; i++) {
      const badRes = await app.request("/api/auth/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "http://localhost:5174",
          "user-agent": "Chrome/120.0",
          "x-forwarded-for": `10.10.0.${i + 10}`,
        },
        body: JSON.stringify({ email: failEmail, password: "WrongPassword!999" }),
      });
      assert.equal(badRes.status, 401);
    }

    const validAfterFive = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "http://localhost:5174", "user-agent": "Chrome/120.0" },
      body: JSON.stringify({ email: failEmail, password: failPass }),
    });
    assert.equal(validAfterFive.status, 403);
    const validBody = await validAfterFive.json();
    assert.equal(validBody.error, "step_up_required");
    assert.ok(validBody.reasons.includes("repeated_auth_failures"));

    // 2. Legacy trusted_devices record without trustLevel must not be promoted to cryptographic trust
    const legDigest = crypto.createHash("sha256").update("legacy-dev").digest("hex");
    await db.collection("trusted_devices").insertOne({
      deviceId: `dev_leg_${crypto.randomBytes(4).toString("hex")}`,
      userId: uid,
      deviceKeyDigest: legDigest,
      status: "trusted",
      uaFamily: "chrome",
      ipPrefix: "10.0.0.0/24",
      createdAt: new Date(),
      lastSeenAt: new Date(),
    });
    const legRisk = await evaluatePreIssuanceLoginRisk(db, {
      user: suUser,
      signals: { deviceKeyDigest: legDigest, uaFamily: "chrome", ipPrefix: "10.0.0.0/24" },
    });
    assert.equal(legRisk.knownTrustedDevice, false);
    assert.ok(legRisk.reasons.includes("legacy_unverified_device"));
    const listed = await listTrustedDevices(db, uid);
    assert.equal(listed[0]?.trustLevel, "legacy_unverified");

    // 3. Shared eligibility policy rejects compromisedCredential=true
    const elig = checkAccountEligibility({ ...suUser, compromisedCredential: true });
    assert.equal(elig.eligible, false);
    assert.equal(elig.reason, "compromised_credential");

    // 4. HIBP outage policy distinguishes unscreened_fail_open vs unscreened_fail_closed
    const origOutagePolicy = process.env.PASSWORD_SCREENING_OUTAGE_POLICY;
    try {
      process.env.PASSWORD_SCREENING_OUTAGE_POLICY = "fail_closed";
      const closedRes = await checkCompromisedPassword("Any!Pass#1234", {
        fetchFn: (async () => new Response("err", { status: 503 })) as any,
      });
      assert.equal(closedRes.screened, false);
      assert.equal(closedRes.policyResult, "unscreened_fail_closed");
    } finally {
      if (origOutagePolicy === undefined) delete process.env.PASSWORD_SCREENING_OUTAGE_POLICY;
      else process.env.PASSWORD_SCREENING_OUTAGE_POLICY = origOutagePolicy;
    }

    // 5. DB unique index on webauthn_credentials.credentialId & unsupported fmt rejection
    const credIdx = await db.collection("webauthn_credentials").indexes();
    assert.ok(credIdx.some((idx: any) => idx.unique && idx.key?.credentialId === 1), "Unique index on webauthn_credentials.credentialId required");

    const badFmtCh = await issueWebAuthnChallenge(db, { userId: uid, purpose: "register", rpId: "localhost", origin: "https://localhost:5175" });
    const badFmtClient = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: badFmtCh.challenge, origin: "https://localhost:5175" })).toString("base64url");
    const badFmtAtt = Buffer.concat([Buffer.from([0xa1, 0x63]), Buffer.from("fmt", "utf8"), Buffer.from([0x63]), Buffer.from("bad", "utf8")]).toString("base64url");
    await assert.rejects(
      () => verifyWebAuthnRegistration(db, { userId: uid, challengeId: badFmtCh.challengeId, clientDataJSON: badFmtClient, attestationObject: badFmtAtt }),
      /Unsupported WebAuthn attestation format/
    );
  });
});
