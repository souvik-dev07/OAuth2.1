import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair, exportJWK, jwtVerify, importJWK } from "jose";
import { symmetricEncrypt } from "better-auth/crypto";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("signing_pqc");
process.env.NODE_ENV = "test";
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET || "test-secret-with-at-least-32-chars-ok";
process.env.BETTER_AUTH_URL = process.env.BETTER_AUTH_URL || "http://localhost:3000";
process.env.FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "test-google-id";
process.env.GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || "test-google-secret";

const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { config } = await import("../../src/config");
const {
  sealSigningPrivateKeyV2,
  openSigningPrivateKeyV2,
  unwrapSigningPrivateKey,
  isSigningKeyEnvelopeV2,
} = await import("../../src/security/crypto/signing-key-envelope");
const {
  getIdpSigningKey,
  clearSigningKeyCacheForTesting,
} = await import("../../src/modules/oauth/discovery/keys");
const { mintJwtAccessToken } = await import("../../src/modules/oauth/discovery/jwt");
const { getIdpPublicKeyWithAlg, clearPublicKeyCacheForTesting } = await import("../../src/middleware/admin-keys");
const { runSigningKeyMigration } = await import("../../scripts/migrate-signing-keys");

describe("Signing Key V2 AEAD Encryption, Migration, and ML-DSA PQC", () => {
  after(async () => {
    clearSigningKeyCacheForTesting();
    clearPublicKeyCacheForTesting();
    await closeDb().catch(() => {});
    await suite.cleanup();
  });

  it("seals and opens v2 AEAD envelope and fails closed on tampering or wrong AAD", async () => {
    const { privateKey } = await generateKeyPair("RS256", { extractable: true });
    const privJwk = (await exportJWK(privateKey)) as Record<string, unknown>;
    const secret = "test-secret-with-at-least-32-chars-ok";

    const env = sealSigningPrivateKeyV2(privJwk, { kid: "k-1", alg: "RS256", secret });
    assert.equal(isSigningKeyEnvelopeV2(env), true);

    const opened = openSigningPrivateKeyV2(env, { kid: "k-1", alg: "RS256", secret });
    assert.equal(opened.kty, "RSA");

    assert.throws(() => openSigningPrivateKeyV2(env, { kid: "k-2", alg: "RS256", secret }));
    assert.throws(() => openSigningPrivateKeyV2(env, { kid: "k-1", alg: "ML-DSA-44", secret }));
    assert.throws(() => openSigningPrivateKeyV2(env, { kid: "k-1", alg: "RS256", secret: "wrong-secret-00000000" }));
  });

  it("rejects corrupt ciphertext without falling back to raw", async () => {
    await assert.rejects(() =>
      unwrapSigningPrivateKey("not-valid-ciphertext", {
        kid: "k-bad",
        alg: "RS256",
        secret: config.auth.secret,
        allowLegacyRaw: false,
      })
    );
  });

  it("auto-migrates legacy Better Auth symmetricEncrypt key on getIdpSigningKey()", async () => {
    clearSigningKeyCacheForTesting();
    const db = await getDb();
    await db.collection("jwks").deleteMany({});

    const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
    const pubJwk = (await exportJWK(publicKey)) as any;
    const privJwk = (await exportJWK(privateKey)) as any;
    const kid = "legacy-key-1";
    pubJwk.kid = kid;
    pubJwk.alg = "RS256";
    privJwk.kid = kid;
    privJwk.alg = "RS256";

    const legacyEnc = await symmetricEncrypt({
      key: config.auth.secret,
      data: JSON.stringify(privJwk),
    });

    await db.collection("jwks").insertOne({
      _id: kid as any,
      id: kid,
      kid,
      publicKey: JSON.stringify(pubJwk),
      privateKey: JSON.stringify(legacyEnc),
      createdAt: new Date(),
    });

    const loaded = await getIdpSigningKey("RS256");
    assert.ok(loaded);
    assert.equal(loaded.kid, kid);
    assert.equal(loaded.alg, "RS256");

    const updatedDoc = await db.collection("jwks").findOne({ _id: kid as any });
    assert.equal(updatedDoc?.keyFormat, "v2-aead");
    const parsedPriv = JSON.parse(updatedDoc?.privateKeyV2);
    assert.equal(isSigningKeyEnvelopeV2(parsedPriv), true);
  });

  it("supports offline batch migration dry-run and apply", async () => {
    const db = await getDb();
    await db.collection("jwks").deleteMany({});

    const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
    const pubJwk = (await exportJWK(publicKey)) as any;
    const privJwk = (await exportJWK(privateKey)) as any;
    const kid = "batch-legacy-1";
    pubJwk.kid = kid;
    privJwk.kid = kid;

    const legacyEnc = await symmetricEncrypt({
      key: config.auth.secret,
      data: JSON.stringify(privJwk),
    });

    await db.collection("jwks").insertOne({
      _id: kid as any,
      id: kid,
      kid,
      publicKey: JSON.stringify(pubJwk),
      privateKey: JSON.stringify(legacyEnc),
      createdAt: new Date(),
    });

    const dry = await runSigningKeyMigration(db, config.auth.secret, false);
    assert.equal(dry.total, 1);
    assert.equal(dry.needsMigration, 1);
    assert.equal(dry.migrated, 0);

    const applied = await runSigningKeyMigration(db, config.auth.secret, true);
    assert.equal(applied.total, 1);
    assert.equal(applied.migrated, 1);
    assert.equal(applied.failed, 0);

    const second = await runSigningKeyMigration(db, config.auth.secret, true);
    assert.equal(second.alreadyV2, 1);
    assert.equal(second.needsMigration, 0);
  });

  it("mints and verifies ML-DSA-44 and ML-DSA-65 JWTs per client policy", async () => {
    clearSigningKeyCacheForTesting();
    clearPublicKeyCacheForTesting();
    const db = await getDb();
    await db.collection("jwks").deleteMany({});
    await db.collection("user").deleteMany({ id: "pqc-user-1" });
    await db.collection("oauthClient").deleteMany({ clientId: "pqc-client-44" });

    await db.collection("user").insertOne({
      id: "pqc-user-1",
      email: "pqc@example.com",
      emailVerified: true,
      name: "PQC User",
      role: "user",
      tokenVersion: 1,
    });

    await db.collection("oauthClient").insertOne({
      clientId: "pqc-client-44",
      signingAlg: "ML-DSA-44",
      redirectUris: ["https://app.example.com/cb"],
    });

    const token = await mintJwtAccessToken({
      userId: "pqc-user-1",
      clientId: "pqc-client-44",
      scope: "openid profile",
    });
    assert.ok(token, "Expected ML-DSA-44 JWT to be minted");

    const header = JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString("utf8"));
    assert.equal(header.alg, "ML-DSA-44");

    const resolvedPub = await getIdpPublicKeyWithAlg(header.kid);
    assert.ok(resolvedPub);
    assert.equal(resolvedPub.alg, "ML-DSA-44");

    const { payload } = await jwtVerify(token, resolvedPub.key, {
      algorithms: ["ML-DSA-44"],
      issuer: config.auth.baseURL,
      audience: "pqc-client-44",
    });
    assert.equal(payload.sub, "pqc-user-1");

    // Verify stored ML-DSA key in jwks_pqc is v2-aead encrypted
    const jwksDoc = await db.collection("jwks_pqc").findOne({ kid: header.kid });
    assert.equal(jwksDoc?.alg, "ML-DSA-44");
    assert.equal(jwksDoc?.keyFormat, "v2-aead");
    assert.equal(isSigningKeyEnvelopeV2(JSON.parse(jwksDoc?.privateKeyV2)), true);

    // Also verify public JWK can be exported/imported cleanly
    const pubJwk = JSON.parse(jwksDoc?.publicKey);
    assert.equal(pubJwk.kty, "AKP");
    const reimported = await importJWK(pubJwk, "ML-DSA-44");
    const verified2 = await jwtVerify(token, reimported, { algorithms: ["ML-DSA-44"] });
    assert.equal(verified2.payload.sub, "pqc-user-1");
  });

  it("enforces explicit $and algorithm filter on RS256 lookup and rejects unsupported signingAlg fallbacks", async () => {
    const db = await getDb();
    await db.collection("jwks").deleteMany({});
    clearSigningKeyCacheForTesting();

    // Insert a bogus HS256 record in jwks with active:true and newer createdAt.
    // With the old { ...algFilter, $or: [...] } overwrite bug, RS256 lookup would match it!
    await db.collection("jwks").insertOne({
      kid: "bogus-hs256-in-jwks",
      alg: "HS256",
      active: true,
      privateKey: "not-rs256",
      createdAt: new Date(Date.now() + 60_000),
    });

    // RS256 lookup must ignore HS256 and provision/return an RS256 key
    const rsKey = await getIdpSigningKey("RS256");
    assert.ok(rsKey);
    assert.equal(rsKey.alg, "RS256");
    assert.notEqual(rsKey.kid, "bogus-hs256-in-jwks");

    // resignIdTokenWithNewAtHash must throw on unsupported algorithm instead of falling back to RS256
    const { resignIdTokenWithNewAtHash } = await import("../../src/modules/oauth/discovery/jwt");
    const sampleToken = await new (await import("jose")).SignJWT({ sub: "u1", at_hash: "abc" })
      .setProtectedHeader({ alg: "RS256", kid: rsKey.kid })
      .sign(rsKey.privateKey);
    await assert.rejects(
      () => resignIdTokenWithNewAtHash(sampleToken, "new-at", undefined, getIdpSigningKey, "HS256" as any),
      /Unsupported ID token signing algorithm/
    );
  });
});
