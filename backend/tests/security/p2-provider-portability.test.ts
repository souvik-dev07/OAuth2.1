import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { after, describe, it } from "node:test";
import { Redis as UpstashRedis } from "@upstash/redis";
import { createRealRedisServer, type RealRedisServerInstance } from "../fixtures/real-redis-server";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p2_provider_portability");
const realRedis: RealRedisServerInstance = await createRealRedisServer();

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = "portability-secret-at-least-32-chars-ok";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32";
process.env.INTERNAL_GATEWAY_SECRET = "g".repeat(32);
process.env.IDENTITY_REGISTRATION_MODE = "verified";
process.env.IDENTITY_OTP_VERIFIER_KEY_REF = "otp-portability-secret-at-least-32-chars";
process.env.IDENTITY_LOOKUP_KEY_REF = "lookup-portability-secret-at-least-32";
process.env.IDENTITY_MAIL_PAYLOAD_KEY_REF = "mail-portability-secret-at-least-32-chars";
process.env.IDENTITY_MAIL_FROM = "noreply@swyra.test";

const { envSchema } = await import("../../src/config/schema");
const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { TcpRedisClient, TcpSlidingWindowLimiter } = await import("../../src/infrastructure/redis/tcp-client");
const redisMod = await import("../../src/infrastructure/redis/redis");
const { enqueueTransactionalEmail } = await import("../../src/infrastructure/mail/outbox-enqueue");
const { runMailOutboxPass } = await import("../../src/infrastructure/mail/mail-service");
const {
  getMailProvider,
  registerMailProvider,
  unregisterMailProviderForTesting,
} = await import("../../src/infrastructure/mail/provider-registry");
const { resendSender } = await import("../../src/infrastructure/mail/resend-transport");

describe("P2 Provider-Independent Redis & Extensible Mail Adapters", () => {
  after(async () => {
    redisMod.setRedisClientForTesting(null);
    await closeDb();
    await realRedis.close();
    await suite.cleanup();
  });

  it("validates Redis and mail provider configuration schemas", () => {
    const baseProd = {
      NODE_ENV: "production",
      MONGO_URI: "mongodb://127.0.0.1:27017/swyra",
      BETTER_AUTH_SECRET: "a".repeat(32),
      BETTER_AUTH_URL: "https://auth.example.com",
      FRONTEND_URL: "https://app.example.com",
      GOOGLE_CLIENT_ID: "gid",
      GOOGLE_CLIENT_SECRET: "gsec",
      INTERNAL_GATEWAY_SECRET: "g".repeat(32),
      IDENTITY_REGISTRATION_MODE: "verified",
      IDENTITY_OTP_VERIFIER_KEY_REF: "o".repeat(32),
      IDENTITY_LOOKUP_KEY_REF: "l".repeat(32),
      IDENTITY_MAIL_PAYLOAD_KEY_REF: "m".repeat(32),
      IDENTITY_MAIL_FROM: "noreply@example.com",
    };

    assert.equal(envSchema.safeParse({ ...baseProd, REDIS_PROVIDER: "tcp", REDIS_TCP_URL: "redis://127.0.0.1:6379", IDENTITY_MAIL_TRANSPORT: "resend", RESEND_API_KEY: "re_test_123" }).success, true);
    assert.equal(envSchema.safeParse({ ...baseProd, REDIS_PROVIDER: "tcp", IDENTITY_MAIL_TRANSPORT: "resend", RESEND_API_KEY: "re_test_123" }).success, false);
    assert.equal(envSchema.safeParse({ ...baseProd, REDIS_PROVIDER: "upstash", IDENTITY_MAIL_TRANSPORT: "resend", RESEND_API_KEY: "re_test_123" }).success, false);
    assert.equal(envSchema.safeParse({ ...baseProd, IDENTITY_MAIL_TRANSPORT: "resend" }).success, false);
    assert.equal(envSchema.safeParse({ ...baseProd, IDENTITY_MAIL_TRANSPORT: "ses" }).success, false);
  });

  it("enforces shared Redis contract across native TCP and Upstash REST including Lua CORS, rate limits, isolation, and outages", async () => {
    const tcpUrl = realRedis.tcpUrl;

    const tcpA = new TcpRedisClient(tcpUrl);
    const tcpB = new TcpRedisClient(tcpUrl);
    const upstash = new UpstashRedis({ url: realRedis.url, token: realRedis.token, retry: false });

    try {
      // 1. Shared Lua CORS origin cache & global invalidation on native TCP
      redisMod.setRedisClientForTesting(tcpA);
      const origin = "https://portal-tcp.example.com";
      const leased = await redisMod.setOriginLeaseRedis(origin, 100, 60);
      assert.equal(leased, true);
      const cached = await redisMod.setCachedOriginRedis(origin, true, 100);
      assert.equal(cached, true);
      assert.equal(await redisMod.getCachedOriginRedis(origin), true);

      // Upstash client sees the same Redis state & prefix
      redisMod.setRedisClientForTesting(upstash as any);
      assert.equal(await redisMod.getCachedOriginRedis(origin), true);
      await redisMod.invalidateCachedOriginRedis(undefined, 200);
      redisMod.setRedisClientForTesting(tcpB);
      assert.equal(await redisMod.getCachedOriginRedis(origin), null);

      // 2. Concurrent multi-client sliding-window rate limiting on native TCP
      const rlPrefix = `swyra:test:rl:${crypto.randomBytes(4).toString("hex")}`;
      const limA = new TcpSlidingWindowLimiter(tcpA, 5, 60_000, rlPrefix);
      const limB = new TcpSlidingWindowLimiter(tcpB, 5, 60_000, rlPrefix);
      const results = await Promise.all([
        limA.limit("user-1"),
        limB.limit("user-1"),
        limA.limit("user-1"),
        limB.limit("user-1"),
        limA.limit("user-1"),
      ]);
      assert.equal(results.filter((r) => r.success).length, 5);
      const denied = await limB.limit("user-1");
      assert.equal(denied.success, false);
      assert.equal(denied.remaining, 0);

      // 3. Outage & recovery: unreachable TCP endpoint degrades gracefully to MongoDB fallback
      const brokenTcp = new TcpRedisClient("redis://127.0.0.1:1");
      redisMod.setRedisClientForTesting(brokenTcp);
      assert.equal(await redisMod.getCachedOriginRedis(origin), null);
      const outRes = await redisMod.checkRateLimit(redisMod.rateLimiters!.signIn, "ip-outage");
      assert.deepEqual(outRes, { allowed: true, remaining: -1 });
      await brokenTcp.close();

      // Recovery on live TCP client
      redisMod.setRedisClientForTesting(tcpA);
      assert.equal(await redisMod.setOriginLeaseRedis(origin, 300, 60), true);
      assert.equal(await redisMod.setCachedOriginRedis(origin, true, 300), true);
      assert.equal(await redisMod.getCachedOriginRedis(origin), true);
    } finally {
      redisMod.setRedisClientForTesting(null);
      await tcpA.close();
      await tcpB.close();
    }
  });

  it("supports Resend HTTP adapter, custom registered providers, explicit rejections, and provider switching via outbox", async () => {
    const db = await getDb();
    let mode: "ok" | "401" | "422" | "429" | "slow" = "ok";
    const received: Array<{ to: string[]; idempotencyKey: string | undefined }> = [];

    const mockResend = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => { body += c.toString("utf8"); });
      req.on("end", () => {
        if (mode === "slow") {
          setTimeout(() => { if (!res.destroyed) { res.writeHead(200); res.end('{"id":"late"}'); } }, 400);
          return;
        }
        if (mode === "401") { res.writeHead(401); res.end('{"message":"unauthorized"}'); return; }
        if (mode === "422") { res.writeHead(422); res.end('{"message":"invalid_to"}'); return; }
        if (mode === "429") { res.writeHead(429); res.end('{"message":"rate_limit"}'); return; }
        const parsed = JSON.parse(body);
        received.push({ to: parsed.to, idempotencyKey: req.headers["idempotency-key"] as string | undefined });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ id: `re_${crypto.randomBytes(4).toString("hex")}` }));
      });
    });
    await new Promise<void>((r) => mockResend.listen(0, "127.0.0.1", r));
    const port = (mockResend.address() as any).port;

    const orig = {
      IDENTITY_MAIL_TRANSPORT: process.env.IDENTITY_MAIL_TRANSPORT,
      RESEND_API_KEY: process.env.RESEND_API_KEY,
      RESEND_API_URL: process.env.RESEND_API_URL,
    };

    try {
      // Unsupported provider throws explicit permanent error
      assert.throws(() => getMailProvider("ses"), (err: any) => err?.permanent === true && err?.category === "mail_provider_unsupported");

      // Incomplete Resend config fails closed
      delete process.env.RESEND_API_KEY;
      await assert.rejects(
        () => resendSender.send({ to: "a@example.com", from: "b@example.com", subject: "s", text: "t", html: "<p>t</p>", purpose: "p", templateVersion: "v1" }, "idem-0", Date.now() + 5000),
        (err: any) => err?.permanent === true && err?.category === "resend_unconfigured"
      );

      // Expired deadline fails before network call
      process.env.RESEND_API_KEY = "re_test_key";
      process.env.RESEND_API_URL = `http://127.0.0.1:${port}/emails`;
      await assert.rejects(
        () => resendSender.send({ to: "a@example.com", from: "b@example.com", subject: "s", text: "t", html: "<p>t</p>", purpose: "p", templateVersion: "v1" }, "idem-1", Date.now() - 10),
        (err: any) => err?.permanent === true && err?.category === "deadline_expired"
      );

      // Error classification: 401 permanent, 422 permanent, 429 transient, timeout uncertain
      mode = "401";
      await assert.rejects(() => resendSender.send({ to: "a@example.com", from: "b@example.com", subject: "s", text: "t", html: "<p>t</p>", purpose: "p", templateVersion: "v1" }, "idem-2", Date.now() + 5000), (e: any) => e?.permanent === true && e?.category === "resend_auth_failed");
      mode = "422";
      await assert.rejects(() => resendSender.send({ to: "a@example.com", from: "b@example.com", subject: "s", text: "t", html: "<p>t</p>", purpose: "p", templateVersion: "v1" }, "idem-3", Date.now() + 5000), (e: any) => e?.permanent === true && e?.category === "resend_permanent_rejected");
      mode = "429";
      await assert.rejects(() => resendSender.send({ to: "a@example.com", from: "b@example.com", subject: "s", text: "t", html: "<p>t</p>", purpose: "p", templateVersion: "v1" }, "idem-4", Date.now() + 5000), (e: any) => e?.transient === true && e?.category === "resend_http_429");
      mode = "slow";
      await assert.rejects(() => resendSender.send({ to: "a@example.com", from: "b@example.com", subject: "s", text: "t", html: "<p>t</p>", purpose: "p", templateVersion: "v1" }, "idem-5", Date.now() + 80), (e: any) => e?.transient === true && e?.uncertainDelivery === true && e?.category === "resend_timeout");

      // Provider switching via outbox: Resend -> Custom registered provider
      mode = "ok";
      process.env.IDENTITY_MAIL_TRANSPORT = "resend";
      const { jobId: resendJobId } = await enqueueTransactionalEmail({
        to: "user-resend@example.com",
        subject: "Resend Test",
        text: "Hello Resend",
        html: "<p>Hello Resend</p>",
        purpose: "password_reset",
        templateVersion: "v1",
      });
      assert.equal(await runMailOutboxPass(1, { jobId: resendJobId }), 1);
      const rDoc = await db.collection("mail_outbox").findOne({ jobId: resendJobId });
      assert.equal(rDoc?.status, "sent");
      assert.equal(received.length, 1);

      const customDelivered: string[] = [];
      registerMailProvider("custom_test", {
        async send(message) {
          customDelivered.push(message.to);
          return { providerMessageId: "custom-msg-1" };
        },
      });
      process.env.IDENTITY_MAIL_TRANSPORT = "custom_test";
      const { jobId: customJobId } = await enqueueTransactionalEmail({
        to: "user-custom@example.com",
        subject: "Custom Test",
        text: "Hello Custom",
        html: "<p>Hello Custom</p>",
        purpose: "email_change_verify",
        templateVersion: "v1",
      });
      assert.equal(await runMailOutboxPass(1, { jobId: customJobId }), 1);
      assert.deepEqual(customDelivered, ["user-custom@example.com"]);

      // API Lambda bundle must not pull Nodemailer or Resend provider code
      const apiBundlePath = path.resolve(process.cwd(), "dist/index.cjs");
      if (fs.existsSync(apiBundlePath)) {
        const bundleText = fs.readFileSync(apiBundlePath, "utf8");
        assert.equal(bundleText.includes("resend_auth_failed"), false, "Resend adapter must stay out of API bundle");
        assert.equal(bundleText.includes("createTransport"), false, "Nodemailer must stay out of API bundle");
      }
    } finally {
      unregisterMailProviderForTesting("custom_test");
      for (const [k, v] of Object.entries(orig)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      await new Promise<void>((r) => mockResend.close(() => r()));
    }
  });
});
