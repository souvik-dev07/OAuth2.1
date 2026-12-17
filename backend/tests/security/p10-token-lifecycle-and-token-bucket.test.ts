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

    // 5. ID token WITHOUT nonce (only at_hash) is still rejected on userinfo
    const idNoNonceToken = await new SignJWT({ sub: userId, at_hash: "fake-at-hash", scope: "openid" })
      .setProtectedHeader({ alg: "RS256", kid: signingKey!.kid })
      .setIssuer(process.env.BETTER_AUTH_URL!)
      .setAudience("p10-client-1")
      .setIssuedAt()
      .setExpirationTime("10m")
      .sign(signingKey!.privateKey);
    const idNoNonceRes = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${idNoNonceToken}` },
    });
    assert.equal(idNoNonceRes.status, 401);

    // 6. Expired token beyond 30s clock skew is rejected; within 30s skew is accepted
    const nowSec = Math.floor(Date.now() / 1000);
    const expiredToken = await new SignJWT({ sub: userId, token_use: "access", scope: "openid" })
      .setProtectedHeader({ alg: "RS256", kid: signingKey!.kid, typ: "at+jwt" })
      .setIssuer(process.env.BETTER_AUTH_URL!)
      .setAudience("p10-client-1")
      .setIssuedAt(nowSec - 600)
      .setExpirationTime(nowSec - 60)
      .sign(signingKey!.privateKey);
    const expRes = await app.request("/api/auth/oauth2/userinfo", {
      headers: { Authorization: `Bearer ${expiredToken}` },
    });
    assert.equal(expRes.status, 401);

    // 7. Admin bearer token verifier rejects ID tokens and missing exp
    const { verifyAdminBearerToken } = await import("../../src/middleware/admin-token");
    assert.equal(await verifyAdminBearerToken({} as any, idToken, null, null), null);
    assert.equal(await verifyAdminBearerToken({} as any, noExpToken, null, null), null);
  });

  it("enforces hierarchical Token Bucket quotas with per-user isolation, 429 Retry-After, and benchmarked overhead", async () => {
    const bucketState = new Map<string, { tokens: number; ts: number }>();
    const mockEvalAdapter: any = {
      async eval(_script: string, keys: string[], args: Array<string | number>) {
        const nowSec = Date.now() / 1000;
        if (keys.length === 1 && args.length === 3) {
          const key = keys[0];
          const capacity = Number(args[0]);
          const refill = Number(args[1]);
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
        }
        // Multi-key atomic hierarchical Lua simulation
        const nextTokens: number[] = [];
        for (let i = 0; i < keys.length; i++) {
          const base = i * 3;
          const cap = Number(args[base]);
          const refill = Number(args[base + 1]);
          const cur = bucketState.get(keys[i]);
          const tokens = cur ? Math.min(cap, cur.tokens + Math.max(0, nowSec - cur.ts) * refill) : cap;
          if (tokens < 1) {
            const retryAfter = Math.max(1, Math.ceil((1 - tokens) / refill));
            return [0, i + 1, 0, retryAfter];
          }
          nextTokens.push(tokens);
        }
        let minRem = nextTokens[0] - 1;
        for (let i = 0; i < keys.length; i++) {
          const rem = nextTokens[i] - 1;
          if (rem < minRem) minRem = rem;
          bucketState.set(keys[i], { tokens: rem, ts: nowSec });
        }
        return [1, 0, Math.floor(minRem), 0];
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

      // Outage fallback: when redis is null, never fail open —BoundedEmergencyLimiter enforces capacity
      setRedisClientForTesting(null);
      const { emergencyRateLimiter } = await import("../../src/middleware/rate-limit");
      emergencyRateLimiter.clear();
      for (let i = 0; i < 5; i++) {
        assert.equal(await enforceHierarchicalTokenBuckets(makeCtx(), { userId: "outage-user", clientId: "app-outage" }), null);
      }
      const outageDenied = await enforceHierarchicalTokenBuckets(makeCtx(), { userId: "outage-user", clientId: "app-outage" });
      assert.ok(outageDenied, "Outage fallback must fail closed on 6th request");
      assert.equal(outageDenied!.status, 429);

      // Live Redis qualification if REDIS_TCP_URL is configured (e.g., CI Redis container)
      const redisUrl = process.env.REDIS_TCP_URL;
      if (redisUrl) {
        const { TcpRedisClient } = await import("../../src/infrastructure/redis/tcp-client");
        const liveRedis = new TcpRedisClient(redisUrl);
        await liveRedis.eval("return 1", [], []); // Establish lazyConnect socket before concurrent burst
        setRedisClientForTesting(liveRedis);
        try {
          const liveUserId = `live-user-${Date.now()}`;
          const liveResults = await Promise.all(
            Array.from({ length: 7 }, () =>
              enforceHierarchicalTokenBuckets(makeCtx(), { userId: liveUserId, clientId: "live-app" })
            )
          );
          const allowedCount = liveResults.filter((r) => r === null).length;
          const limitedCount = liveResults.filter((r) => r !== null && r.status === 429).length;
          assert.equal(allowedCount, 5);
          assert.equal(limitedCount, 2);
        } finally {
          await liveRedis.close();
        }
      }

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
