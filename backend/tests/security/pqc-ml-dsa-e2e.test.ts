import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { SignJWT, jwtVerify, importJWK } from "jose";
import { ObjectId } from "mongodb";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

function generateTotp(base32Secret: string): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of base32Secret.replace(/=+$/, "").toUpperCase()) {
    const idx = alphabet.indexOf(ch);
    if (idx !== -1) bits += idx.toString(2).padStart(5, "0");
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const key = Buffer.from(bytes);
  const counter = BigInt(Math.floor(Date.now() / 1000 / 30));
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(counter);
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

const suite = await setupSuiteDatabase("pqc_ml_dsa_e2e");
process.env.NODE_ENV = "test";
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET || "pqc-e2e-secret-at-least-32-chars-ok";
process.env.BETTER_AUTH_URL = process.env.BETTER_AUTH_URL || "http://localhost:3000";
process.env.FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "test-google-id";
process.env.GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || "test-google-secret";
process.env.INTERNAL_GATEWAY_SECRET = process.env.INTERNAL_GATEWAY_SECRET || "g".repeat(32);
process.env.TRUSTED_PROXY_CIDRS = process.env.TRUSTED_PROXY_CIDRS || "10.0.0.0/8,127.0.0.1/32";

let ipOctet = 10;
function nextIpHeaders(extra: Record<string, string> = {}) {
  const ip = `198.51.100.${(ipOctet++ % 240) + 1}, 10.0.0.1`;
  return { "x-forwarded-for": ip, ...extra };
}

const { default: app } = await import("../../src/app");
const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const {
  getIdpSigningKey,
  rotateIdpSigningKey,
  clearSigningKeyCacheForTesting,
  setSigningKeyOverrideForTesting,
} = await import("../../src/modules/oauth/discovery/keys");
const { ensureActiveKeyIndex, clearVerifiedActiveIndexesForTesting } = await import("../../src/modules/oauth/discovery/key-storage");
const { buildClientIssuanceFence, commitClientIssuanceLinearization } = await import("../../src/modules/oauth/clients/client-fence");
const { mintJwtAccessToken } = await import("../../src/modules/oauth/discovery/jwt");
const { getIdpPublicKeyWithAlg, clearPublicKeyCacheForTesting } = await import("../../src/middleware/admin-keys");
const { config } = await import("../../src/config");

function generatePkce() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

function extractCookies(res: Response): string {
  const setCookies = (res.headers as any).getSetCookie?.() || [];
  return setCookies.map((c: string) => c.split(";")[0]).join("; ");
}

async function runCodeFlowForAlg(
  alg: "RS256" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87",
  clientId: string,
  clientSecret: string,
  cookie: string
) {
  const redirectUri = "https://app.example.com/callback";
  const { verifier, challenge } = generatePkce();
  const state = crypto.randomUUID();
  const nonce = crypto.randomUUID();

  const authRes = await app.request(
    `/api/auth/oauth2/authorize?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=${encodeURIComponent("openid profile email offline_access")}&state=${state}&nonce=${nonce}&code_challenge=${challenge}&code_challenge_method=S256`,
    { headers: nextIpHeaders({ Cookie: cookie }) }
  );
  assert.equal(authRes.status, 302, `${alg} authorize must redirect`);
  const loc = authRes.headers.get("location") || "";
  const code = new URL(loc).searchParams.get("code");
  assert.ok(code, `${alg} authorize must issue code`);

  const tokenRes = await app.request("/api/auth/oauth2/token", {
    method: "POST",
    headers: nextIpHeaders({ "Content-Type": "application/x-www-form-urlencoded" }),
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: code!,
      redirect_uri: redirectUri,
      client_id: clientId,
      client_secret: clientSecret,
      code_verifier: verifier,
    }).toString(),
  });
  assert.equal(tokenRes.status, 200, `${alg} code exchange must return 200`);
  const tokenJson = (await tokenRes.json()) as any;
  assert.ok(tokenJson.access_token, `${alg} must return access_token`);
  assert.ok(tokenJson.id_token, `${alg} must return id_token`);
  assert.ok(tokenJson.refresh_token, `${alg} must return refresh_token`);

  const atHeader = JSON.parse(Buffer.from(tokenJson.access_token.split(".")[0], "base64url").toString("utf8"));
  const idHeader = JSON.parse(Buffer.from(tokenJson.id_token.split(".")[0], "base64url").toString("utf8"));
  assert.equal(atHeader.alg, alg, `access_token alg must be ${alg}`);
  assert.equal(idHeader.alg, alg, `id_token alg must be ${alg} (no RS256 downgrade)`);

  const idPayload = JSON.parse(Buffer.from(tokenJson.id_token.split(".")[1], "base64url").toString("utf8"));
  const expectedAtHash = crypto.createHash("sha256").update(tokenJson.access_token).digest().subarray(0, 16).toString("base64url");
  assert.equal(idPayload.at_hash, expectedAtHash, `${alg} id_token at_hash must match access_token`);

  return { tokenJson, atHeader, idHeader };
}

describe("V2 Post-Quantum Cryptography (ML-DSA) End-to-End HTTP Security Suite", () => {
  after(async () => {
    clearSigningKeyCacheForTesting();
    clearPublicKeyCacheForTesting();
    await closeDb().catch(() => {});
    await suite.cleanup();
  });

  it("verifies full OAuth flow, JWKS, UserInfo, Introspect, Refresh, and Revoke for RS256, ML-DSA-44, ML-DSA-65, and ML-DSA-87", async () => {
    const db = await getDb();
    await db.collection("jwks").deleteMany({});
    await db.collection("jwks_pqc").deleteMany({});
    clearSigningKeyCacheForTesting();
    clearPublicKeyCacheForTesting();

    const signUpRes = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: config.frontendUrl },
      body: JSON.stringify({
        email: "pqc-user@example.com",
        password: "StrongPassword123!",
        name: "PQC Tester",
      }),
    });
    assert.equal(signUpRes.status, 200);
    const cookie = extractCookies(signUpRes);
    const signUpData = (await signUpRes.json()) as any;
    const userId = signUpData.user.id;

    const algs: Array<"RS256" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87"> = [
      "RS256",
      "ML-DSA-44",
      "ML-DSA-65",
      "ML-DSA-87",
    ];

    const tokensByAlg: Record<string, any> = {};

    for (const alg of algs) {
      const clientId = `client-${alg.toLowerCase()}`;
      const clientSecret = `secret-${alg.toLowerCase()}-123456`;
      const clientSecretHash = crypto.createHash("sha256").update(clientSecret).digest("base64url");
      await db.collection("oauthClient").insertOne({
        clientId,
        clientSecret: clientSecretHash,
        name: `App ${alg}`,
        redirectUris: ["https://app.example.com/callback"],
        clientType: "confidential",
        type: "web",
        tokenEndpointAuthMethod: "client_secret_post",
        token_endpoint_auth_method: "client_secret_post",
        accessPolicy: "open",
        isPublic: true,
        isDev: false,
        signingAlg: alg,
        skipConsent: true,
        createdAt: new Date(),
      });

      const { tokenJson, atHeader } = await runCodeFlowForAlg(alg, clientId, clientSecret, cookie);
      tokensByAlg[alg] = { tokenJson, clientId, clientSecret, atHeader };

      // 1. UserInfo with Bearer token
      const uiRes = await app.request("/api/auth/oauth2/userinfo", {
        headers: nextIpHeaders({ Authorization: `Bearer ${tokenJson.access_token}` }),
      });
      assert.equal(uiRes.status, 200, `${alg} userinfo must return 200`);
      const uiJson = (await uiRes.json()) as any;
      assert.equal(uiJson.sub, userId);

      // 2. Introspect by owning client -> active: true
      const introRes = await app.request("/api/auth/oauth2/introspect", {
        method: "POST",
        headers: nextIpHeaders({ "Content-Type": "application/x-www-form-urlencoded" }),
        body: new URLSearchParams({
          token: tokenJson.access_token,
          client_id: clientId,
          client_secret: clientSecret,
        }).toString(),
      });
      assert.equal(introRes.status, 200);
      const introJson = (await introRes.json()) as any;
      assert.equal(introJson.active, true, `${alg} introspect must be active for owning client`);
      assert.equal(introJson.sub, userId);

      // 3. Refresh token exchange -> preserves alg and at_hash
      const refRes = await app.request("/api/auth/oauth2/token", {
        method: "POST",
        headers: nextIpHeaders({ "Content-Type": "application/x-www-form-urlencoded" }),
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tokenJson.refresh_token,
          client_id: clientId,
          client_secret: clientSecret,
        }).toString(),
      });
      assert.equal(refRes.status, 200, `${alg} refresh must return 200`);
      const refJson = (await refRes.json()) as any;
      const refAtHeader = JSON.parse(Buffer.from(refJson.access_token.split(".")[0], "base64url").toString("utf8"));
      assert.equal(refAtHeader.alg, alg, `${alg} refreshed access_token must preserve ${alg}`);
      if (refJson.id_token) {
        const refIdHeader = JSON.parse(Buffer.from(refJson.id_token.split(".")[0], "base64url").toString("utf8"));
        assert.equal(refIdHeader.alg, alg, `${alg} refreshed id_token must preserve ${alg}`);
      }
    }

    // 4. Discovery & JWKS verification (no private material exposed)
    const discoRes = await app.request("/.well-known/openid-configuration");
    assert.equal(discoRes.status, 200);
    const disco = (await discoRes.json()) as any;
    for (const alg of algs) {
      assert.ok(disco.id_token_signing_alg_values_supported.includes(alg), `Discovery must advertise ${alg}`);
    }

    const jwksRes = await app.request("/.well-known/jwks.json");
    assert.equal(jwksRes.status, 200);
    const jwks = (await jwksRes.json()) as { keys: any[] };
    for (const k of jwks.keys) {
      assert.equal(k.d, undefined, "JWKS must never expose private field d");
      assert.equal(k.priv, undefined, "JWKS must never expose private field priv");
      assert.equal(k.privateKey, undefined, "JWKS must never expose privateKey");
    }
    for (const alg of algs) {
      const found = jwks.keys.find((k) => k.alg === alg);
      assert.ok(found, `JWKS must publish ${alg} public key`);
      const pubKey = await importJWK(found, alg);
      await jwtVerify(tokensByAlg[alg].tokenJson.access_token, pubKey, {
        algorithms: [alg],
        issuer: config.auth.baseURL,
        audience: tokensByAlg[alg].clientId,
      });
    }

    // 5. Cross-client isolation on introspection
    const crossIntro = await app.request("/api/auth/oauth2/introspect", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: tokensByAlg["ML-DSA-44"].tokenJson.access_token,
        client_id: tokensByAlg["ML-DSA-65"].clientId,
        client_secret: tokensByAlg["ML-DSA-65"].clientSecret,
      }).toString(),
    });
    assert.equal(crossIntro.status, 200);
    assert.equal(((await crossIntro.json()) as any).active, false, "Cross-client introspect must return active: false");

    // 6. Algorithm downgrade rejection: RS256 token presented for ML-DSA-44 client
    const downgradedJwt = await mintJwtAccessToken({
      userId,
      clientId: tokensByAlg["ML-DSA-44"].clientId,
      signingAlg: "RS256",
    });
    assert.ok(downgradedJwt);
    const downgradeUi = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${downgradedJwt}` },
    });
    assert.equal(downgradeUi.status, 401, "Downgraded RS256 token for ML-DSA-44 client must be rejected");

    // 7. Unknown kid rejection
    const parts = tokensByAlg["ML-DSA-44"].tokenJson.access_token.split(".");
    const forgedHdr = Buffer.from(JSON.stringify({ alg: "ML-DSA-44", kid: "unknown-kid-999" })).toString("base64url");
    const unknownKidUi = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${forgedHdr}.${parts[1]}.${parts[2]}` },
    });
    assert.equal(unknownKidUi.status, 401, "Unknown kid must be rejected");

    // 8. Revocation
    const revRes = await app.request("/api/auth/oauth2/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: tokensByAlg["ML-DSA-44"].tokenJson.refresh_token,
        client_id: tokensByAlg["ML-DSA-44"].clientId,
        client_secret: tokensByAlg["ML-DSA-44"].clientSecret,
      }).toString(),
    });
    assert.equal(revRes.status, 200);
  });

  it("handles concurrent cold key activation and atomic rotation without losing previous public keys", async () => {
    const db = await getDb();
    await db.collection("jwks_pqc").deleteMany({ alg: "ML-DSA-65" });
    clearSigningKeyCacheForTesting();
    clearPublicKeyCacheForTesting();

    // Concurrent cold activation: 5 parallel calls must converge on 1 active key
    const results = await Promise.all([
      (clearSigningKeyCacheForTesting(), getIdpSigningKey("ML-DSA-65")),
      (clearSigningKeyCacheForTesting(), getIdpSigningKey("ML-DSA-65")),
      (clearSigningKeyCacheForTesting(), getIdpSigningKey("ML-DSA-65")),
      (clearSigningKeyCacheForTesting(), getIdpSigningKey("ML-DSA-65")),
      (clearSigningKeyCacheForTesting(), getIdpSigningKey("ML-DSA-65")),
    ]);
    for (const r of results) assert.ok(r);
    const activeCount = await db.collection("jwks_pqc").countDocuments({ alg: "ML-DSA-65", active: true });
    assert.equal(activeCount, 1, "Concurrent cold activation must produce exactly 1 active key");

    // Atomic rotation preserves previous public key
    const oldKid = results[0]!.kid;
    const rotated = await rotateIdpSigningKey(db, "ML-DSA-65");
    assert.ok(rotated);
    assert.notEqual(rotated.kid, oldKid);

    const oldDoc = await db.collection("jwks_pqc").findOne({ kid: oldKid });
    assert.equal(oldDoc?.active, false, "Old key must be marked active: false");
    assert.ok(oldDoc?.publicKey, "Old public key must be preserved for outstanding tokens");

    const jwksRes = await app.request("/.well-known/jwks.json");
    const jwks = (await jwksRes.json()) as { keys: any[] };
    assert.ok(jwks.keys.some((k) => k.kid === oldKid), "JWKS must still publish previous public key");
    assert.ok(jwks.keys.some((k) => k.kid === rotated.kid), "JWKS must publish new active public key");
  });

  it("authenticates super-admin with ML-DSA-44 bearer token when MFA session is valid", async () => {
    const db = await getDb();
    const adminUp = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: nextIpHeaders({ "Content-Type": "application/json", Origin: config.frontendUrl }),
      body: JSON.stringify({
        email: "pqc-admin@example.com",
        password: "AdminStrongPassword123!",
        name: "PQC Admin",
      }),
    });
    assert.equal(adminUp.status, 200);
    const adminCookie = extractCookies(adminUp);
    const adminUser = ((await adminUp.json()) as any).user;

    await db.collection("user").updateOne(
      { $or: [{ id: adminUser.id }, { _id: new ObjectId(adminUser.id) }] },
      { $set: { role: "super-admin" } }
    );

    const enableRes = await app.request("/api/auth/two-factor/enable", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: config.frontendUrl,
        Cookie: adminCookie,
      },
      body: JSON.stringify({ password: "AdminStrongPassword123!" }),
    });
    assert.equal(enableRes.status, 200, "Admin TOTP enable must succeed");
    const enableJson = (await enableRes.json()) as { totpURI: string };
    const totpSecret = new URL(enableJson.totpURI).searchParams.get("secret")!;
    const totpCode = generateTotp(totpSecret);

    const verifyRes = await app.request("/api/auth/two-factor/verify-totp", {
      method: "POST",
      headers: nextIpHeaders({
        "Content-Type": "application/json",
        Origin: config.frontendUrl,
        Cookie: adminCookie,
      }),
      body: JSON.stringify({ code: totpCode }),
    });
    assert.equal(verifyRes.status, 200, "Admin TOTP verify must succeed");

    // Sign in again and complete TOTP challenge so session has completed MFA
    const reSignInRes = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: nextIpHeaders({ "Content-Type": "application/json", Origin: config.frontendUrl }),
      body: JSON.stringify({
        email: "pqc-admin@example.com",
        password: "AdminStrongPassword123!",
      }),
    });
    assert.equal(reSignInRes.status, 200);
    const pendingCookie = extractCookies(reSignInRes);

    const mfaRes = await app.request("/api/auth/two-factor/verify-totp", {
      method: "POST",
      headers: nextIpHeaders({
        "Content-Type": "application/json",
        Origin: config.frontendUrl,
        Cookie: pendingCookie,
      }),
      body: JSON.stringify({ code: generateTotp(totpSecret) }),
    });
    assert.equal(mfaRes.status, 200);
    const verifiedCookie = extractCookies(mfaRes) || pendingCookie;

    const mfaSigningKey = await getIdpSigningKey("ML-DSA-44");
    assert.ok(mfaSigningKey);
    const adminJwt = await new SignJWT({
      sub: adminUser.id,
      role: "super-admin",
      scoped_client_id: null,
      mfa: true,
      amr: ["mfa"],
      mfa_verified_at: Math.floor(Date.now() / 1000),
      token_version: 1,
    })
      .setProtectedHeader({ alg: "ML-DSA-44", kid: mfaSigningKey.kid })
      .setIssuedAt()
      .setIssuer(config.auth.baseURL)
      .setAudience(config.auth.baseURL)
      .setExpirationTime("15m")
      .setJti(crypto.randomUUID())
      .sign(mfaSigningKey.privateKey);

    const statsRes = await app.request("/api/admin/stats", {
      headers: nextIpHeaders({
        Authorization: `Bearer ${adminJwt}`,
        "x-gateway-secret": process.env.INTERNAL_GATEWAY_SECRET!,
      }),
    });
    assert.equal(statsRes.status, 200, "Admin endpoint must accept ML-DSA-44 bearer token with valid MFA");
  });

  it("rolls back atomic rotation on DB failure, enforces active-key index, and rejects bad kid/alg metadata even with populated cache", async () => {
    const db = await getDb();
    clearSigningKeyCacheForTesting();
    clearPublicKeyCacheForTesting();
    clearVerifiedActiveIndexesForTesting();

    // 1. Atomic rotation rollback on mid-transaction failure
    const beforeKey = await getIdpSigningKey("ML-DSA-44");
    assert.ok(beforeKey);
    await assert.rejects(
      () =>
        rotateIdpSigningKey(db, "ML-DSA-44", {
          barrierBeforeActivate: async () => {
            throw new Error("Simulated DB failure between deactivate and activate");
          },
        }),
      /Simulated DB failure/
    );
    const afterDoc = await db.collection("jwks_pqc").findOne({ kid: beforeKey.kid });
    assert.equal(afterDoc?.active, true, "Previous active key must remain active: true after transaction abort");
    const activeCount = await db.collection("jwks_pqc").countDocuments({ alg: "ML-DSA-44", active: true });
    assert.equal(activeCount, 1, "Exactly 1 active key must remain after aborted rotation");

    // 2. Conflicting active-key index must fail closed (never swallowed)
    clearVerifiedActiveIndexesForTesting();
    const conflictingMockDb = {
      collection: () => ({
        indexes: async () => [{ name: "uniq_active_alg_jwks_pqc", key: { alg: 1 }, unique: false }],
        createIndex: async () => { throw new Error("Should not reach createIndex on conflict"); },
      }),
    };
    await assert.rejects(
      () => ensureActiveKeyIndex(conflictingMockDb, "jwks_pqc"),
      /Conflicting index definition/
    );

    // 3. Populate public-key cache, then test missing/empty/malformed/unknown/latest-collision kid and unsupported alg
    const populated = await getIdpPublicKeyWithAlg(beforeKey.kid);
    assert.ok(populated);
    assert.equal(await getIdpPublicKeyWithAlg(""), null, "Empty kid must be rejected");
    assert.equal(await getIdpPublicKeyWithAlg("   "), null, "Whitespace kid must be rejected");
    assert.equal(await getIdpPublicKeyWithAlg("bad\x00kid"), null, "Control-char kid must be rejected");
    assert.equal(await getIdpPublicKeyWithAlg("unknown-kid-with-populated-cache"), null, "Unknown kid must be rejected even with populated cache");
    assert.equal(await getIdpPublicKeyWithAlg("latest"), null, "Sentinel 'latest' kid must not hit unkeyed cache");

    // 4. Reject explicitly unsupported alg metadata
    await db.collection("jwks_pqc").insertOne({
      kid: "unsupported-alg-kid",
      alg: "HS256",
      publicKey: JSON.stringify({ kty: "oct", alg: "HS256", kid: "unsupported-alg-kid", k: "secret" }),
      createdAt: new Date(),
    });
    assert.equal(await getIdpPublicKeyWithAlg("unsupported-alg-kid"), null, "Unsupported alg metadata must be rejected");

    // 5. ClientIssuanceFence rejects concurrent signingAlg policy change
    const fenceClientId = "client-policy-fence-test";
    await db.collection("oauthClient").deleteMany({ clientId: fenceClientId });
    await db.collection("oauthClient").insertOne({
      clientId: fenceClientId,
      clientType: "confidential",
      credentialVersion: 1,
      signingAlg: "RS256",
    });
    const clientDoc = await db.collection("oauthClient").findOne({ clientId: fenceClientId });
    const fence = buildClientIssuanceFence(fenceClientId, clientDoc)!;
    // Simulate concurrent policy change to ML-DSA-44 before issuance commits
    await db.collection("oauthClient").updateOne({ clientId: fenceClientId }, { $set: { signingAlg: "ML-DSA-44" } });
    const committed = await commitClientIssuanceLinearization(db, fence);
    assert.equal(committed, false, "ClientIssuanceFence must reject stale signingAlg policy after concurrent update");

    // 6. Signing-provider outage during refresh fails closed with 500
    const refreshClientId = "client-refresh-outage";
    const refreshSecret = "secret-refresh-outage-123";
    const refreshSecretHash = crypto.createHash("sha256").update(refreshSecret).digest("base64url");
    await db.collection("oauthClient").insertOne({
      clientId: refreshClientId,
      clientSecret: refreshSecretHash,
      name: "Refresh Outage App",
      redirectUris: ["https://app.example.com/callback"],
      clientType: "confidential",
      type: "web",
      tokenEndpointAuthMethod: "client_secret_post",
      token_endpoint_auth_method: "client_secret_post",
      accessPolicy: "open",
      isPublic: true,
      isDev: false,
      signingAlg: "ML-DSA-44",
      skipConsent: true,
      createdAt: new Date(),
    });
    const signUpOutage = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: nextIpHeaders({ "Content-Type": "application/json", Origin: config.frontendUrl }),
      body: JSON.stringify({ email: "outage-user@example.com", password: "StrongPassword123!", name: "Outage User" }),
    });
    const outageCookie = extractCookies(signUpOutage);
    const { tokenJson: outageTokens } = await runCodeFlowForAlg("ML-DSA-44", refreshClientId, refreshSecret, outageCookie);

    setSigningKeyOverrideForTesting(async () => null);
    try {
      const failRefresh = await app.request("/api/auth/oauth2/token", {
        method: "POST",
        headers: nextIpHeaders({ "Content-Type": "application/x-www-form-urlencoded" }),
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: outageTokens.refresh_token,
          client_id: refreshClientId,
          client_secret: refreshSecret,
        }).toString(),
      });
      assert.equal(failRefresh.status, 500, "Signing-provider outage during refresh must fail closed with 500");
    } finally {
      setSigningKeyOverrideForTesting(null);
    }
  });
});
