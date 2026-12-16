import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { requireAuth } from "../../../test/react-express-app/backend/src/middleware/auth";
import { BoundedEmergencyLimiter } from "../../src/middleware/rate-limit";
import { getTrustedClientIp } from "../../src/security/validation/security";
import { closeDb } from "../../src/infrastructure/database/mongo";
import { closeRedis } from "../../src/infrastructure/redis/redis";

describe("P8 DDoS & Abuse Protection + Consumer JWT Optimization", () => {
  after(async () => {
    await closeRedis().catch(() => {});
    await closeDb().catch(() => {});
  });
  it("verifies 1,000 valid consumer API requests with 0 SWYRA API calls after JWKS warmup and measures p50/p95", async () => {
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const jwk = await exportJWK(publicKey);
    jwk.kid = "key-v1";
    jwk.alg = "RS256";
    jwk.use = "sig";

    let jwksCalls = 0;
    let introspectCalls = 0;
    let tokenCalls = 0;

    const mockSwyra = http.createServer((req, res) => {
      if (req.url === "/.well-known/jwks.json") {
        jwksCalls += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ keys: [jwk] }));
        return;
      }
      if (req.url === "/api/auth/oauth2/introspect") {
        introspectCalls += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ active: true, sub: "user-1", client_id: "client-1" }));
        return;
      }
      if (req.url === "/api/auth/oauth2/token") {
        tokenCalls += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ access_token: "new-at", refresh_token: "new-rt", expires_in: 3600 }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockSwyra.listen(0, "127.0.0.1", resolve));
    const swyraPort = (mockSwyra.address() as any).port;
    const issuer = `http://127.0.0.1:${swyraPort}`;

    process.env.AUTH_ISSUER = issuer;
    process.env.CLIENT_ID = "client-1";
    process.env.JWKS_URL = `${issuer}/.well-known/jwks.json`;
    delete process.env.PUBLIC_KEY;
    delete process.env.REQUIRE_ONLINE_INTROSPECTION;

    async function invokeRequireAuth(authHeader?: string): Promise<{ status: number; body: any }> {
      return new Promise((resolve) => {
        const req: any = { headers: authHeader ? { authorization: authHeader } : {}, cookies: {} };
        const res: any = {
          statusCode: 200,
          status(code: number) {
            this.statusCode = code;
            return this;
          },
          json(body: any) {
            resolve({ status: this.statusCode, body });
          },
          cookie() {},
          clearCookie() {},
        };
        requireAuth(req, res, () => {
          resolve({ status: 200, body: { ok: true, sub: req.user?.sub } });
        });
      });
    }

    try {
      const validAccessToken = await new SignJWT({ scope: "openid profile", token_use: "access" })
        .setProtectedHeader({ alg: "RS256", kid: "key-v1", typ: "at+jwt" })
        .setIssuer(issuer)
        .setAudience("client-1")
        .setSubject("user-1")
        .setIssuedAt()
        .setExpirationTime("10m")
        .sign(privateKey);

      // Warmup JWKS cache
      const warmup = await invokeRequireAuth(`Bearer ${validAccessToken}`);
      assert.equal(warmup.status, 200);
      assert.equal(jwksCalls, 1);

      // 1,000 valid requests -> 0 SWYRA API calls
      const latenciesMs: number[] = [];
      for (let i = 0; i < 1000; i++) {
        const t0 = performance.now();
        const r = await invokeRequireAuth(`Bearer ${validAccessToken}`);
        assert.equal(r.status, 200);
        latenciesMs.push(performance.now() - t0);
      }
      assert.equal(jwksCalls, 1, "JWKS should be cached with 0 extra SWYRA calls");
      assert.equal(introspectCalls, 0, "Introspection must not be called for valid JWTs");

      latenciesMs.sort((a, b) => a - b);
      const p50 = latenciesMs[Math.floor(latenciesMs.length * 0.5)];
      const p95 = latenciesMs[Math.floor(latenciesMs.length * 0.95)];
      console.log(`Consumer local JWT verification (1,000 reqs): p50=${p50.toFixed(2)}ms, p95=${p95.toFixed(2)}ms`);

      // Reject ID token as access token (no introspect call)
      const idToken = await new SignJWT({ nonce: "n-1", token_use: "id" })
        .setProtectedHeader({ alg: "RS256", kid: "key-v1", typ: "id+jwt" })
        .setIssuer(issuer)
        .setAudience("client-1")
        .setSubject("user-1")
        .setIssuedAt()
        .setExpirationTime("10m")
        .sign(privateKey);
      const idRes = await invokeRequireAuth(`Bearer ${idToken}`);
      assert.equal(idRes.status, 403);
      assert.equal(introspectCalls, 0);

      // Reject invalid JWT without hitting introspection
      const badJwtRes = await invokeRequireAuth("Bearer header.payload.invalidsig");
      assert.equal(badJwtRes.status, 401);
      assert.equal(introspectCalls, 0);

      // Expired JWT -> 401 token_expired
      const expiredToken = await new SignJWT({ scope: "openid", token_use: "access" })
        .setProtectedHeader({ alg: "RS256", kid: "key-v1", typ: "at+jwt" })
        .setIssuer(issuer)
        .setAudience("client-1")
        .setSubject("user-1")
        .setIssuedAt(Math.floor(Date.now() / 1000) - 3600)
        .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
        .sign(privateKey);
      const expRes = await invokeRequireAuth(`Bearer ${expiredToken}`);
      assert.equal(expRes.status, 401);

      // Immediate online revocation when REQUIRE_ONLINE_INTROSPECTION=true
      process.env.REQUIRE_ONLINE_INTROSPECTION = "true";
      const onlineRes = await invokeRequireAuth(`Bearer ${validAccessToken}`);
      assert.equal(onlineRes.status, 200);
      assert.equal(introspectCalls, 1);
      delete process.env.REQUIRE_ONLINE_INTROSPECTION;
    } finally {
      mockSwyra.closeAllConnections?.();
      mockSwyra.close();
    }
  });

  it("enforces bounded emergency rate limiting, spoofed header rejection, and legitimate-user isolation", () => {
    // 1. Spoofed X-Forwarded-For from untrusted proxy is ignored
    const spoofedHeaders = new Headers({
      "x-forwarded-for": "1.2.3.4",
      "x-real-ip": "5.6.7.8",
    });
    const resolvedIp = getTrustedClientIp(spoofedHeaders, []);
    assert.notEqual(resolvedIp, "1.2.3.4");
    assert.notEqual(resolvedIp, "5.6.7.8");

    // 2. BoundedEmergencyLimiter caps memory under flood and isolates legitimate users
    const limiter = new BoundedEmergencyLimiter(100);
    const now = Date.now();
    for (let i = 0; i < 500; i++) {
      limiter.increment(`attacker-${i}`, now, 60_000, 10);
    }
    assert.ok(limiter.size() <= 100, "Emergency limiter must bound memory to maxEntries");

    const legit = limiter.increment("legit-user-ip", now, 60_000, 10);
    assert.equal(legit.allowed, true);
    assert.equal(legit.count, 1);
  });

  it("enforces independent route budgets without duplicate counting across /api/auth/oauth2/token and /api/auth/*", async () => {
    const { Hono } = await import("hono");
    const { setRedisClientForTesting } = await import("../../src/infrastructure/redis/redis");
    const { oauthTokenRateLimit, authRateLimit } = await import("../../src/middleware/rate-limit");

    const buckets = new Map<string, number>();
    setRedisClientForTesting({
      async eval(_script, keys, args) {
        const key = keys[0];
        const limit = Number(args[1]);
        const current = buckets.get(key) ?? 0;
        if (current >= limit) {
          return [0, 0];
        }
        buckets.set(key, current + 1);
        return [1, limit - current - 1];
      },
      async get() { return null; },
      async set() {},
      async del() { return 0; },
      async ping() { return "PONG"; },
    });

    try {
      const testApp = new Hono();
      testApp.use("/api/auth/oauth2/token", oauthTokenRateLimit);
      testApp.use("/api/auth/*", async (c, next) => {
        if (c.req.path === "/api/auth/oauth2/token") return next();
        return authRateLimit(c, next);
      });
      testApp.post("/api/auth/oauth2/token", (c) => c.json({ ok: true }));
      testApp.post("/api/auth/sign-in/email", (c) => c.json({ ok: true }));

      // Concurrent requests to /api/auth/oauth2/token (limit 60, not double-counted against signIn limit 20)
      const tokenResponses = await Promise.all(
        Array.from({ length: 61 }, () => testApp.request("/api/auth/oauth2/token", { method: "POST" }))
      );
      const tokenOk = tokenResponses.filter((r) => r.status === 200).length;
      const tokenLimited = tokenResponses.filter((r) => r.status === 429).length;
      assert.equal(tokenOk, 60);
      assert.equal(tokenLimited, 1);

      // /api/auth/sign-in/email still has its own independent budget of 20
      const signInResponses = await Promise.all(
        Array.from({ length: 21 }, () => testApp.request("/api/auth/sign-in/email", { method: "POST" }))
      );
      const signInOk = signInResponses.filter((r) => r.status === 200).length;
      const signInLimited = signInResponses.filter((r) => r.status === 429).length;
      assert.equal(signInOk, 20);
      assert.equal(signInLimited, 1);
    } finally {
      setRedisClientForTesting(null);
    }
  });
});
