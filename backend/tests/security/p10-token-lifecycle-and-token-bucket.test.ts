import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import { SignJWT, decodeProtectedHeader, decodeJwt } from "jose";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET || "p".repeat(32);
process.env.BETTER_AUTH_URL = process.env.BETTER_AUTH_URL || "http://localhost:3000";
process.env.FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:5174";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";

const suite = await setupSuiteDatabase("p10_token_lifecycle");
process.env.MONGO_URI = suite.uri;

const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { default: app } = await import("../../src/app");
const { getIdpSigningKey } = await import("../../src/modules/oauth/discovery/keys");
const { mintJwtAccessToken } = await import("../../src/modules/oauth/discovery/jwt");
const { closeRedis, setRedisClientForTesting } = await import("../../src/infrastructure/redis/redis");
const { RedisTokenBucketLimiter } = await import("../../src/infrastructure/redis/token-bucket");
const { enforceHierarchicalTokenBuckets } = await import("../../src/middleware/rate-limit");

describe("P10 Token Lifecycle Hardening & Hierarchical Token Bucket", () => {
  after(async () => {
    setRedisClientForTesting(null);
    await closeRedis().catch(() => {});
    await closeDb().catch(() => {});
    await suite.cleanup().catch(() => {});
  });

  it("enforces RFC 9068 access token claims and rejects ID tokens, missing exp/iat, and future-dated iat on userinfo", async () => {
    const db = await getDb();
    const userId = "p10-user-1";
    await db.collection("user").insertOne({
      id: userId,
      email: "p10user@example.com",
      emailVerified: true,
      name: "P10 User",
      role: "user",
      tokenVersion: 1,
    });
    await db.collection("oauthClient").insertOne({
      clientId: "p10-client-1",
      name: "P10 Client",
      clientType: "public",
      accessPolicy: "open",
      isPublic: true,
      isDev: true,
      disabled: false,
      signingAlg: "RS256",
      redirectUris: ["http://localhost:5174/callback"],
      allowedOrigins: ["http://localhost:5174"],
    });

    const accessJwt = await mintJwtAccessToken({
      userId,
      clientId: "p10-client-1",
      scope: "openid profile email",
    });
    assert.ok(accessJwt, "mintJwtAccessToken must return a signed JWT");

    await db.collection("oauthAccessToken").insertOne({
      token: accessJwt,
      clientId: "p10-client-1",
      userId,
      scopes: ["openid", "profile", "email"],
      expiresAt: new Date(Date.now() + 900_000),
    });

    const hdr = decodeProtectedHeader(accessJwt!);
    const claims = decodeJwt(accessJwt!);
    assert.equal(hdr.typ, "at+jwt");
    assert.equal(claims.token_use, "access");
    assert.equal(typeof claims.exp, "number");
    assert.equal(typeof claims.iat, "number");

    const signingKey = await getIdpSigningKey("RS256");
    assert.ok(signingKey);

    // 1. Valid access token succeeds on /api/auth/oauth2/userinfo
    const okRes = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${accessJwt}` },
    });
    assert.equal(okRes.status, 200, await okRes.clone().text());

    // 2. ID token (typ: id+jwt, token_use: id) is rejected on userinfo
    const idToken = await new SignJWT({ sub: userId, nonce: "n-1", token_use: "id" })
      .setProtectedHeader({ alg: "RS256", kid: signingKey!.kid, typ: "id+jwt" })
      .setIssuer(process.env.BETTER_AUTH_URL!)
      .setAudience("p10-client-1")
      .setIssuedAt()
      .setExpirationTime("10m")
      .sign(signingKey!.privateKey);
    const idRes = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${idToken}` },
    });
    assert.equal(idRes.status, 401);

    // 3. Token missing exp claim is rejected on userinfo
    const noExpToken = await new SignJWT({ sub: userId, token_use: "access", scope: "openid" })
      .setProtectedHeader({ alg: "RS256", kid: signingKey!.kid, typ: "at+jwt" })
      .setIssuer(process.env.BETTER_AUTH_URL!)
      .setAudience("p10-client-1")
      .setIssuedAt()
      .sign(signingKey!.privateKey);
    const noExpRes = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${noExpToken}` },
    });
    assert.equal(noExpRes.status, 401);

    // 4. Future-dated iat (> now + 30s) is rejected on userinfo
    const futureSec = Math.floor(Date.now() / 1000) + 300;
    const futureIatToken = await new SignJWT({ sub: userId, token_use: "access", scope: "openid" })
      .setProtectedHeader({ alg: "RS256", kid: signingKey!.kid, typ: "at+jwt" })
      .setIssuer(process.env.BETTER_AUTH_URL!)
      .setAudience("p10-client-1")
      .setIssuedAt(futureSec)
      .setExpirationTime(futureSec + 600)
      .sign(signingKey!.privateKey);
    const futureRes = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${futureIatToken}` },
    });
    assert.equal(futureRes.status, 401);
  });

  it("enforces hierarchical Token Bucket quotas with per-user isolation, 429 Retry-After, and benchmarked overhead", async () => {
    const bucketState = new Map<string, { tokens: number; ts: number }>();
    const mockEvalAdapter: any = {
      async eval(_script: string, keys: string[], args: Array<string | number>) {
        const key = keys[0];
        const capacity = Number(args[0]);
        const refill = Number(args[1]);
        const nowSec = Date.now() / 1000;
        const cur = bucketState.get(key);
        let tokens = cur ? Math.min(capacity, cur.tokens + Math.max(0, nowSec - cur.ts) * refill) : capacity;
        if (tokens < 1) {
          const retryAfter = Math.max(1, Math.ceil((1 - tokens) / refill));
          bucketState.set(key, { tokens, ts: nowSec });
          return [0, 0, retryAfter];
        }
        tokens -= 1;
        bucketState.set(key, { tokens, ts: nowSec });
        return [1, Math.floor(tokens), 0];
      },
      async scan() { return ["0", []]; },
      async del() { return 0; },
    };

    process.env.RATE_LIMIT_USER_CAPACITY = "5";
    process.env.RATE_LIMIT_USER_REFILL_PER_SEC = "0.1";
    process.env.RATE_LIMIT_APP_CAPACITY = "50";
    process.env.RATE_LIMIT_APP_REFILL_PER_SEC = "10";
    setRedisClientForTesting(mockEvalAdapter);

    try {
      const headersSent: Record<string, string> = {};
      const makeCtx = () => ({
        header(k: string, v: string) { headersSent[k] = v; },
        json(body: any, status: number) { return new Response(JSON.stringify(body), { status }); },
      });

      // Exhaust user-A's 5-token burst
      for (let i = 0; i < 5; i++) {
        const denied = await enforceHierarchicalTokenBuckets(makeCtx(), { userId: "user-A", clientId: "app-1" });
        assert.equal(denied, null);
      }
      const deniedA = await enforceHierarchicalTokenBuckets(makeCtx(), { userId: "user-A", clientId: "app-1" });
      assert.ok(deniedA, "6th request for user-A must be rate limited");
      assert.equal(deniedA!.status, 429);
      assert.ok(Number(headersSent["Retry-After"]) >= 1);

      // user-B under the same app-1 is completely isolated
      const okB = await enforceHierarchicalTokenBuckets(makeCtx(), { userId: "user-B", clientId: "app-1" });
      assert.equal(okB, null);

      // Benchmark Token Bucket overhead (500 calls)
      const tb = new RedisTokenBucketLimiter(mockEvalAdapter, {
        capacity: 1000,
        refillPerSecond: 100,
        prefix: "bench:tb",
      });
      const times: number[] = [];
      for (let i = 0; i < 500; i++) {
        const t0 = performance.now();
        await tb.limit("bench-user");
        times.push(performance.now() - t0);
      }
      times.sort((a, b) => a - b);
      const p50 = times[Math.floor(times.length * 0.5)];
      const p95 = times[Math.floor(times.length * 0.95)];
      const p99 = times[Math.floor(times.length * 0.99)];
      console.log(`Token Bucket (500 ops): p50=${p50.toFixed(3)}ms, p95=${p95.toFixed(3)}ms, p99=${p99.toFixed(3)}ms`);
    } finally {
      delete process.env.RATE_LIMIT_USER_CAPACITY;
      delete process.env.RATE_LIMIT_USER_REFILL_PER_SEC;
      delete process.env.RATE_LIMIT_APP_CAPACITY;
      delete process.env.RATE_LIMIT_APP_REFILL_PER_SEC;
      setRedisClientForTesting(null);
    }
  });
});
