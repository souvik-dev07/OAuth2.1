import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { after, describe, it } from "node:test";
import { Redis as UpstashRedis } from "@upstash/redis";
import { createRealRedisServer, type RealRedisServerInstance } from "../fixtures/real-redis-server";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";
import { startValkeyTlsAclServer } from "../fixtures/valkey-tls-fixture";

const suite = await setupSuiteDatabase("p2_provider_portability");
const realRedis: RealRedisServerInstance = await createRealRedisServer();
const valkey = await startValkeyTlsAclServer();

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
const { default: app } = await import("../../src/app");
const { TcpRedisClient, TcpSlidingWindowLimiter } = await import("../../src/infrastructure/redis/tcp-client");
const redisMod = await import("../../src/infrastructure/redis/redis");
const { enqueueTransactionalEmail } = await import("../../src/infrastructure/mail/outbox-enqueue");
const { runMailOutboxPass } = await import("../../src/infrastructure/mail/mail-service");
const {
  registerMailProvider,
  unregisterMailProviderForTesting,
  validateRegisteredMailProvider,
} = await import("../../src/infrastructure/mail/provider-registry");
const { resendSender } = await import("../../src/infrastructure/mail/resend-transport");

describe("P2 Provider-Independent Redis & Extensible Mail Adapters", () => {
  after(async () => {
    redisMod.setRedisClientForTesting(null);
    await closeDb();
    await realRedis.close();
    valkey.cleanup();
    await suite.cleanup();
  });

  it("validates Redis, custom mail provider startup config, and worker-only mail credentials", () => {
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

    // API role does NOT require SMTP or Resend credentials
    assert.equal(envSchema.safeParse({ ...baseProd, SWYRA_PROCESS_ROLE: "api", IDENTITY_MAIL_TRANSPORT: "approved_smtp" }).success, true);
    assert.equal(envSchema.safeParse({ ...baseProd, SWYRA_PROCESS_ROLE: "api", IDENTITY_MAIL_TRANSPORT: "resend" }).success, true);
    // Worker role DOES require SMTP / Resend credentials
    assert.equal(envSchema.safeParse({ ...baseProd, SWYRA_PROCESS_ROLE: "worker", IDENTITY_MAIL_TRANSPORT: "approved_smtp" }).success, false);
    assert.equal(envSchema.safeParse({ ...baseProd, SWYRA_PROCESS_ROLE: "worker", IDENTITY_MAIL_TRANSPORT: "resend" }).success, false);
    // Custom provider identifier passes schema and is validated at worker startup
    assert.equal(envSchema.safeParse({ ...baseProd, SWYRA_PROCESS_ROLE: "worker", IDENTITY_MAIL_TRANSPORT: "custom_postmark" }).success, true);
    assert.throws(() => validateRegisteredMailProvider("custom_postmark"), (e: any) => e?.category === "mail_provider_unsupported");
    // Redis provider validation
    assert.equal(envSchema.safeParse({ ...baseProd, REDIS_PROVIDER: "tcp", REDIS_TCP_URL: "rediss://127.0.0.1:6379/2", IDENTITY_MAIL_TRANSPORT: "resend", RESEND_API_KEY: "re_123" }).success, true);
    assert.equal(envSchema.safeParse({ ...baseProd, REDIS_PROVIDER: "tcp", IDENTITY_MAIL_TRANSPORT: "resend", RESEND_API_KEY: "re_123" }).success, false);
    assert.equal(envSchema.safeParse({ ...baseProd, REDIS_PROVIDER: "upstash", IDENTITY_MAIL_TRANSPORT: "resend", RESEND_API_KEY: "re_123" }).success, false);
  });

  it("verifies real Redis & Valkey TLS/ACL/DB2, concurrent processes, namespace isolation, outage recovery, and HTTP MongoDB fallback", async () => {
    const tcpA = new TcpRedisClient(realRedis.tcpUrl);
    const upstash = new UpstashRedis({ url: realRedis.url, token: realRedis.token, retry: false });
    const valkeyUntrusted = new TcpRedisClient(valkey.tlsUrlDb2);
    const valkeyDb2 = new TcpRedisClient(valkey.tlsUrlDb2, { tls: { ca: valkey.caCertPem } });
    const valkeyDb0 = new TcpRedisClient(valkey.tlsUrlDb0, { tls: { ca: valkey.caCertPem } });

    try {
      // 1. Valkey TLS verification rejects untrusted cert; trusted CA + ACL + DB 2 works and isolates from DB 0
      await assert.rejects(() => valkeyUntrusted.command(["PING"]));
      assert.equal(await valkeyDb2.command(["PING"]), "PONG");
      await valkeyDb2.command(["SET", "swyra:db2:key", "v2"]);
      assert.equal(await valkeyDb0.command(["GET", "swyra:db2:key"]), null);

      // 2. Shared Lua CORS origin cache & namespace isolation across native TCP & Upstash REST
      redisMod.setRedisClientForTesting(tcpA);
      const origin = "https://portal-tcp.example.com";
      assert.equal(await redisMod.setOriginLeaseRedis(origin, 100, 60), true);
      assert.equal(await redisMod.setCachedOriginRedis(origin, true, 100), true);
      redisMod.setRedisClientForTesting(upstash as any);
      assert.equal(await redisMod.getCachedOriginRedis(origin), true);
      await redisMod.invalidateCachedOriginRedis(undefined, 200);
      redisMod.setRedisClientForTesting(valkeyDb2);
      assert.equal(await redisMod.setOriginLeaseRedis(origin, 300, 60), true);
      assert.equal(await redisMod.setCachedOriginRedis(origin, true, 300), true);
      assert.equal(await redisMod.getCachedOriginRedis(origin), true);

      // 3. Concurrent independent OS processes sharing Valkey server-TIME sliding-window rate limiter
      const rlPrefix = `swyra:mp:rl:${crypto.randomBytes(4).toString("hex")}`;
      const caDir = fs.mkdtempSync(path.join("/tmp", "swyra-vk-ca-"));
      const caFile = path.join(caDir, "ca.pem");
      fs.writeFileSync(caFile, valkey.caCertPem, "utf8");
      try {
        const script = `
          import { TcpRedisClient, TcpSlidingWindowLimiter } from "./src/infrastructure/redis/tcp-client.ts";
          const c = new TcpRedisClient(process.env.VK_URL);
          const l = new TcpSlidingWindowLimiter(c, 5, 60000, process.env.RL_PREFIX);
          const r = [];
          for (let i = 0; i < 4; i++) r.push((await l.limit("shared-user")).success);
          await c.close();
          console.log(JSON.stringify(r));
        `;
        const runChild = () =>
          new Promise<boolean[]>((resolve, reject) => {
            const p = spawn(path.resolve(process.cwd(), "node_modules/.bin/tsx"), ["--input-type=module", "-e", script], {
              env: { ...process.env, VK_URL: valkey.tlsUrlDb2, RL_PREFIX: rlPrefix, NODE_EXTRA_CA_CERTS: caFile },
            });
            let out = "";
            p.stdout.on("data", (d) => (out += d.toString()));
            p.on("exit", (code) => (code === 0 ? resolve(JSON.parse(out.trim())) : reject(new Error(`child exit ${code}`))));
          });
        const [r1, r2] = await Promise.all([runChild(), runChild()]);
        const allowedTotal = [...r1, ...r2].filter(Boolean).length;
        assert.equal(allowedTotal, 5, "Two OS processes must enforce exact aggregate sliding-window limit of 5");
      } finally {
        fs.rmSync(caDir, { recursive: true, force: true });
      }

      // 4. Actual HTTP-level MongoDB fallback when Redis TCP is down
      const brokenTcp = new TcpRedisClient("redis://127.0.0.1:1");
      redisMod.setRedisClientForTesting(brokenTcp);
      const res = await app.request("/api/identity/registration/start", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": "10.88.0.1" },
        body: JSON.stringify({ email: `fallback-${crypto.randomBytes(3).toString("hex")}@example.com`, acceptedTermsVersion: "v1" }),
      });
      assert.equal(res.status, 202, "HTTP endpoint must fall back to MongoDB rate limiting when Redis is down");
      await brokenTcp.close();

      // Recovery on live Valkey
      redisMod.setRedisClientForTesting(valkeyDb2);
      assert.equal(await redisMod.getCachedOriginRedis(origin), true);
    } finally {
      redisMod.setRedisClientForTesting(null);
      await Promise.all([tcpA.close(), valkeyUntrusted.close(), valkeyDb2.close(), valkeyDb0.close()]);
    }
  });

  it("rejects malformed Resend responses, supports custom startup validation, and enforces mandatory bundle isolation", async () => {
    const db = await getDb();
    let mode: "ok" | "bad_json" | "missing_id" | "401" | "429" | "slow" = "ok";

    const mockResend = http.createServer((_req, res) => {
      if (mode === "slow") {
        setTimeout(() => { if (!res.destroyed) { res.writeHead(200); res.end('{"id":"late"}'); } }, 400);
        return;
      }
      if (mode === "bad_json") { res.writeHead(200, { "content-type": "application/json" }); res.end("not-json"); return; }
      if (mode === "missing_id") { res.writeHead(200, { "content-type": "application/json" }); res.end('{"status":"ok"}'); return; }
      if (mode === "401") { res.writeHead(401); res.end('{"message":"unauthorized"}'); return; }
      if (mode === "429") { res.writeHead(429); res.end('{"message":"rate_limit"}'); return; }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ id: `re_${crypto.randomBytes(4).toString("hex")}` }));
    });
    await new Promise<void>((r) => mockResend.listen(0, "127.0.0.1", r));
    const port = (mockResend.address() as any).port;
    const orig = { IDENTITY_MAIL_TRANSPORT: process.env.IDENTITY_MAIL_TRANSPORT, RESEND_API_KEY: process.env.RESEND_API_KEY, RESEND_API_URL: process.env.RESEND_API_URL };

    try {
      process.env.RESEND_API_KEY = "re_test_key";
      process.env.RESEND_API_URL = `http://127.0.0.1:${port}/emails`;
      const msg = { to: "a@example.com", from: "b@example.com", subject: "s", text: "t", html: "<p>t</p>", purpose: "p", templateVersion: "v1" };

      mode = "bad_json";
      await assert.rejects(() => resendSender.send(msg, "k1", Date.now() + 5000), (e: any) => e?.transient === true && e?.uncertainDelivery === true && e?.category === "resend_malformed_response");
      mode = "missing_id";
      await assert.rejects(() => resendSender.send(msg, "k2", Date.now() + 5000), (e: any) => e?.transient === true && e?.uncertainDelivery === true && e?.category === "resend_malformed_response");
      mode = "401";
      await assert.rejects(() => resendSender.send(msg, "k3", Date.now() + 5000), (e: any) => e?.permanent === true && e?.category === "resend_auth_failed");
      mode = "429";
      await assert.rejects(() => resendSender.send(msg, "k4", Date.now() + 5000), (e: any) => e?.transient === true && e?.category === "resend_http_429");
      mode = "slow";
      await assert.rejects(() => resendSender.send(msg, "k5", Date.now() + 80), (e: any) => e?.transient === true && e?.uncertainDelivery === true && e?.category === "resend_timeout");

      mode = "ok";
      process.env.IDENTITY_MAIL_TRANSPORT = "resend";
      const { jobId } = await enqueueTransactionalEmail({ to: "u@example.com", subject: "Ok", text: "ok", html: "<p>ok</p>", purpose: "password_reset", templateVersion: "v1" });
      assert.equal(await runMailOutboxPass(1, { jobId }), 1);
      assert.equal((await db.collection("mail_outbox").findOne({ jobId }))?.status, "sent");

      registerMailProvider("custom_postmark", { async send() { return { providerMessageId: "pm-1" }; } });
      assert.ok(validateRegisteredMailProvider("custom_postmark"));

      // Mandatory bundle isolation: fail if dist/index.cjs is missing!
      const apiBundlePath = path.resolve(process.cwd(), "dist/index.cjs");
      assert.ok(fs.existsSync(apiBundlePath), "dist/index.cjs must exist for bundle-isolation verification");
      const bundleText = fs.readFileSync(apiBundlePath, "utf8");
      assert.equal(bundleText.includes("resend_malformed_response"), false, "Resend adapter must stay out of API bundle");
      assert.equal(bundleText.includes("createTransport"), false, "Nodemailer must stay out of API bundle");
    } finally {
      unregisterMailProviderForTesting("custom_postmark");
      for (const [k, v] of Object.entries(orig)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      await new Promise<void>((r) => mockResend.close(() => r()));
    }
  });
});
