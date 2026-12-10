import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { after, describe, it } from "node:test";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p2_verified_reg_qual");

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = "verified-reg-qual-secret-at-least-32-chars";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";
process.env.INTERNAL_GATEWAY_SECRET = "g".repeat(32);
process.env.IDENTITY_REGISTRATION_MODE = "verified";
process.env.IDENTITY_OTP_VERIFIER_KEY_REF = "otp-qual-secret-at-least-32-chars-long";
process.env.IDENTITY_LOOKUP_KEY_REF = "lookup-qual-secret-at-least-32-chars";
process.env.IDENTITY_MAIL_PAYLOAD_KEY_REF = "mail-qual-secret-at-least-32-chars-ok";
process.env.IDENTITY_MAIL_WEBHOOK_KEY_REF = "webhook-qual-secret-32-chars-minimum";
process.env.IDENTITY_MAIL_FROM = "noreply@swyra.test";

const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { default: app } = await import("../../src/app");
const {
  clearTestMailSink,
  runMailOutboxPass,
  setMailWorkerAutoDispatchForTesting,
} = await import("../../src/infrastructure/mail/mail-service");
const { config } = await import("../../src/config");

function extractCookies(res: Response): Record<string, string> {
  const out: Record<string, string> = {};
  const list = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  for (const h of list) {
    const [nv] = h.split(";");
    const eq = nv.indexOf("=");
    if (eq > 0) out[nv.slice(0, eq).trim()] = nv.slice(eq + 1).trim();
  }
  return out;
}

function formatCookies(jar: Record<string, string>): string {
  return Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
}

describe("P2 Verified Registration, Signed Webhook Transport & Account Bootstrap Qualification", () => {
  after(async () => {
    setMailWorkerAutoDispatchForTesting(true);
    await closeDb();
    await suite.cleanup();
  });

  it("delivers OTP via HMAC-SHA256 signed_webhook with retry on 5xx and rejects concurrent double-verify", async () => {
    const db = await getDb();
    setMailWorkerAutoDispatchForTesting(false);
    clearTestMailSink();

    const received: Array<{ body: any; sig: string; ts: string; nonce: string; idem: string }> = [];
    let failFirst = true;
    const webhookServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        if (failFirst) {
          failFirst = false;
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "transient_outage" }));
          return;
        }
        const ts = String(req.headers["x-mail-timestamp"] || "");
        const nonce = String(req.headers["x-mail-nonce"] || "");
        const sig = String(req.headers["x-mail-signature"] || "");
        const idem = String(req.headers["idempotency-key"] || "");
        const digest = crypto.createHash("sha256").update(raw).digest("hex");
        const expected = crypto.createHmac("sha256", config.identity.mailWebhookKeyRef).update(`${ts}.${nonce}.${digest}`).digest("hex");
        assert.equal(sig, expected, "signed_webhook HMAC signature must match IDENTITY_MAIL_WEBHOOK_KEY_REF");
        received.push({ body: JSON.parse(raw), sig, ts, nonce, idem });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ messageId: `wh-${nonce}` }));
      });
    });
    await new Promise<void>((r) => webhookServer.listen(0, "127.0.0.1", r));
    const port = (webhookServer.address() as any).port;

    const origTransport = process.env.IDENTITY_MAIL_TRANSPORT;
    const origUrl = process.env.IDENTITY_MAIL_PROVIDER_URL;
    process.env.IDENTITY_MAIL_TRANSPORT = "signed_webhook";
    process.env.IDENTITY_MAIL_PROVIDER_URL = `http://127.0.0.1:${port}/send`;

    try {
      const email = `webhook-${crypto.randomBytes(4).toString("hex")}@example.com`;
      const startRes = await app.request("/api/identity/registration/start", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": "10.20.0.1" },
        body: JSON.stringify({ email, acceptedTermsVersion: "v1", oauthTransactionId: "tx_oauth_cont_1" }),
      });
      assert.equal(startRes.status, 202);
      const startBody = await startRes.json();
      const jar = extractCookies(startRes);

      // First worker pass hits 503 -> schedules bounded retry; force nextAttemptAt to now and run second pass
      await runMailOutboxPass(5, db);
      assert.equal(received.length, 0);
      await db.collection("mail_outbox").updateMany({ intentId: startBody.intentId }, { $set: { nextAttemptAt: new Date(Date.now() - 1000) } });
      await runMailOutboxPass(5, db);
      assert.equal(received.length, 1);
      assert.equal(received[0].body.to, email);
      const codeMatch = String(received[0].body.text).match(/\b(\d{6})\b/);
      assert.ok(codeMatch, "Delivered email must contain 6-digit OTP");

      // Concurrent OTP verification: strictly 1 wins (200) and 1 gets 409
      const [v1, v2] = await Promise.all([
        app.request("/api/identity/registration/verify", {
          method: "POST",
          headers: { "content-type": "application/json", origin: "http://localhost:5174", cookie: formatCookies(jar) },
          body: JSON.stringify({ intentId: startBody.intentId, code: codeMatch[1] }),
        }),
        app.request("/api/identity/registration/verify", {
          method: "POST",
          headers: { "content-type": "application/json", origin: "http://localhost:5174", cookie: formatCookies(jar) },
          body: JSON.stringify({ intentId: startBody.intentId, code: codeMatch[1] }),
        }),
      ]);
      const statuses = [v1.status, v2.status].sort((a, b) => a - b);
      assert.deepEqual(statuses, [200, 409]);

      const winRes = v1.status === 200 ? v1 : v2;
      Object.assign(jar, extractCookies(winRes));

      // Screening outage fail_closed preserves proof and creates 0 users
      const origPolicy = process.env.PASSWORD_SCREENING_OUTAGE_POLICY;
      const origH = globalThis.fetch;
      process.env.PASSWORD_SCREENING_OUTAGE_POLICY = "fail_closed";
      process.env.ENABLE_HIBP_IN_TEST = "true";
      globalThis.fetch = (async () => new Response("err", { status: 503 })) as any;
      try {
        const failClosedRes = await app.request("/api/identity/registration/complete", {
          method: "POST",
          headers: { "content-type": "application/json", origin: "http://localhost:5174", cookie: formatCookies(jar) },
          body: JSON.stringify({ username: `wh_user_${crypto.randomBytes(3).toString("hex")}`, password: "Strong!Qual#Pass2026", acceptedTermsVersion: "v1" }),
        });
        assert.equal(failClosedRes.status, 503);
        assert.equal((await failClosedRes.json()).code, "ERR_PASSWORD_SCREENING_UNAVAILABLE");
      } finally {
        globalThis.fetch = origH;
        delete process.env.ENABLE_HIBP_IN_TEST;
        if (origPolicy === undefined) delete process.env.PASSWORD_SCREENING_OUTAGE_POLICY;
        else process.env.PASSWORD_SCREENING_OUTAGE_POLICY = origPolicy;
      }

      // Complete registration cleanly -> ordinary session created, zero cryptographic trusted devices auto-granted
      const compRes = await app.request("/api/identity/registration/complete", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", cookie: formatCookies(jar) },
        body: JSON.stringify({ username: `wh_user_${crypto.randomBytes(3).toString("hex")}`, password: "Strong!Qual#Pass2026", acceptedTermsVersion: "v1" }),
      });
      assert.equal(compRes.status, 201);
      const compBody = await compRes.json();
      assert.equal(compBody.completed, true);
      assert.equal(compBody.user.role, "user");
      const trustedCount = await db.collection("trusted_devices").countDocuments({ userId: compBody.user.id, status: "trusted" });
      assert.equal(trustedCount, 0, "Email-verified registration must never auto-mark a device as cryptographically trusted");
    } finally {
      if (origTransport === undefined) delete process.env.IDENTITY_MAIL_TRANSPORT;
      else process.env.IDENTITY_MAIL_TRANSPORT = origTransport;
      if (origUrl === undefined) delete process.env.IDENTITY_MAIL_PROVIDER_URL;
      else process.env.IDENTITY_MAIL_PROVIDER_URL = origUrl;
      webhookServer.closeAllConnections?.();
      webhookServer.close();
    }
  });
});
