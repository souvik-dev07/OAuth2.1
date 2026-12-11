import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { after, describe, it } from "node:test";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p2_smtp_qual");

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = "smtp-qual-secret-at-least-32-chars-minimum";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";
process.env.INTERNAL_GATEWAY_SECRET = "g".repeat(32);
process.env.IDENTITY_REGISTRATION_MODE = "verified";
process.env.IDENTITY_OTP_VERIFIER_KEY_REF = "otp-smtp-secret-at-least-32-chars-ok";
process.env.IDENTITY_LOOKUP_KEY_REF = "lookup-smtp-secret-at-least-32-chars";
process.env.IDENTITY_MAIL_PAYLOAD_KEY_REF = "mail-smtp-secret-at-least-32-chars-ok";
process.env.IDENTITY_MAIL_FROM = "noreply@swyra.test";

const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { default: app } = await import("../../src/app");
const {
  runMailOutboxPass,
  sendTransactionalEmail,
} = await import("../../src/infrastructure/mail/mail-service");
const {
  setSmtpTestCaForTesting,
  resetSmtpTransporterForTesting,
} = await import("../../src/infrastructure/mail/smtp-transport");
const { envSchema } = await import("../../src/config/schema");

function createSelfSignedCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-smtp-cert-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "1",
    "-subj", "/CN=127.0.0.1",
    "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { stdio: "ignore" });
  const key = fs.readFileSync(keyPath, "utf8");
  const cert = fs.readFileSync(certPath, "utf8");
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

type SmtpMode = "ok" | "auth_fail" | "temp_451_once" | "perm_550" | "stall";

function startControlledTlsSmtpServer(cert: { key: string; cert: string }) {
  let mode: SmtpMode = "ok";
  const delivered: Array<{ from: string; to: string; data: string; authed: boolean }> = [];
  const sockets = new Set<tls.TLSSocket>();

  const server = tls.createServer({ key: cert.key, cert: cert.cert }, (sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
    if (mode === "stall") return;

    let buf = "";
    let inData = false;
    let authed = false;
    let from = "";
    let to = "";
    let dataBuf = "";
    let authStage = 0;

    sock.write("220 127.0.0.1 ESMTP Test\r\n");
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      while (true) {
        const idx = buf.indexOf("\r\n");
        if (idx === -1) break;
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 2);

        if (inData) {
          if (line === ".") {
            inData = false;
            if (mode === "temp_451_once") {
              mode = "ok";
              sock.write("451 4.3.0 Temporary local error\r\n");
            } else if (mode === "perm_550") {
              sock.write("550 5.1.1 User unknown\r\n");
            } else {
              delivered.push({ from, to, data: dataBuf, authed });
              sock.write("250 2.0.0 Ok: queued\r\n");
            }
          } else {
            dataBuf += line + "\r\n";
          }
          continue;
        }

        const upper = line.toUpperCase();
        if (authStage === 1) {
          authStage = 2;
          sock.write("334 UGFzc3dvcmQ6\r\n");
        } else if (authStage === 2) {
          authStage = 0;
          if (mode === "auth_fail") {
            sock.write("535 5.7.8 Authentication credentials invalid\r\n");
          } else {
            authed = true;
            sock.write("235 2.7.0 Authentication successful\r\n");
          }
        } else if (upper.startsWith("EHLO") || upper.startsWith("HELO")) {
          sock.write("250-127.0.0.1\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n");
        } else if (upper.startsWith("AUTH PLAIN")) {
          if (mode === "auth_fail") {
            sock.write("535 5.7.8 Authentication credentials invalid\r\n");
          } else {
            authed = true;
            sock.write("235 2.7.0 Authentication successful\r\n");
          }
        } else if (upper.startsWith("AUTH LOGIN")) {
          authStage = 1;
          sock.write("334 VXNlcm5hbWU6\r\n");
        } else if (upper.startsWith("MAIL FROM:")) {
          from = line.slice(10).trim();
          sock.write("250 2.1.0 Ok\r\n");
        } else if (upper.startsWith("RCPT TO:")) {
          to = line.slice(8).trim();
          sock.write("250 2.1.5 Ok\r\n");
        } else if (upper === "DATA") {
          inData = true;
          dataBuf = "";
          sock.write("354 End data with <CR><LF>.<CR><LF>\r\n");
        } else if (upper === "QUIT") {
          sock.write("221 2.0.0 Bye\r\n");
          sock.end();
        } else {
          sock.write("250 Ok\r\n");
        }
      }
    });
  });

  return {
    server,
    delivered,
    setMode: (m: SmtpMode) => { mode = m; },
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

describe("P2 Native Nodemailer SMTP Transport & Unified Mail Qualification", () => {
  after(async () => {
    setSmtpTestCaForTesting(undefined);
    resetSmtpTransporterForTesting();
    await closeDb();
    await suite.cleanup();
  });

  it("enforces production SMTP schema without requiring IDENTITY_MAIL_PROVIDER_URL", () => {
    const base = {
      NODE_ENV: "production",
      MONGO_URI: "mongodb://u:p@cluster.example.com:27017/db",
      BETTER_AUTH_SECRET: "s".repeat(32),
      BETTER_AUTH_URL: "https://auth.example.com",
      GOOGLE_CLIENT_ID: "gid",
      GOOGLE_CLIENT_SECRET: "gsec",
      FRONTEND_URL: "https://app.example.com",
      INTERNAL_GATEWAY_SECRET: "g".repeat(32),
      IDENTITY_REGISTRATION_MODE: "verified",
      IDENTITY_OTP_VERIFIER_KEY_REF: "k1",
      IDENTITY_LOOKUP_KEY_REF: "k2",
      IDENTITY_MAIL_PAYLOAD_KEY_REF: "k3",
      IDENTITY_MAIL_FROM: "noreply@example.com",
      IDENTITY_MAIL_TRANSPORT: "approved_smtp",
    };
    assert.equal(envSchema.safeParse(base).success, false, "Missing SMTP credentials must fail closed");
    assert.equal(envSchema.safeParse({ ...base, SMTP_HOST: "smtp.example.com", SMTP_PORT: 25, SMTP_USER: "u", SMTP_PASS: "p" }).success, false, "Port 25 disallowed");
    assert.equal(envSchema.safeParse({ ...base, SMTP_HOST: "smtp.example.com", SMTP_PORT: 465, SMTP_SECURE: "true", SMTP_USER: "u", SMTP_PASS: "p" }).success, true, "Valid SMTP must pass without IDENTITY_MAIL_PROVIDER_URL");
  });

  it("delivers registration OTP over TLS SMTP, handles 451 retry, 535 auth fail, 550 permanent fail, timeout, and unified reset mail", async () => {
    const db = await getDb();
    const cert = createSelfSignedCert();
    const smtp = startControlledTlsSmtpServer(cert);
    await new Promise<void>((r) => smtp.server.listen(0, "127.0.0.1", r));
    const port = (smtp.server.address() as any).port;

    const origEnv = {
      IDENTITY_MAIL_TRANSPORT: process.env.IDENTITY_MAIL_TRANSPORT,
      SMTP_HOST: process.env.SMTP_HOST,
      SMTP_PORT: process.env.SMTP_PORT,
      SMTP_SECURE: process.env.SMTP_SECURE,
      SMTP_USER: process.env.SMTP_USER,
      SMTP_PASS: process.env.SMTP_PASS,
    };

    process.env.IDENTITY_MAIL_TRANSPORT = "approved_smtp";
    process.env.SMTP_HOST = "127.0.0.1";
    process.env.SMTP_PORT = String(port);
    process.env.SMTP_SECURE = "true";
    process.env.SMTP_USER = "smtp-test-user";
    process.env.SMTP_PASS = "smtp-test-pass";
    setSmtpTestCaForTesting(cert.cert);

    try {
      // 1. 451 transient error -> queued -> worker retry -> 250 OK
      smtp.setMode("temp_451_once");
      const email1 = `smtp-ok-${crypto.randomBytes(4).toString("hex")}@example.com`;
      const sRes = await app.request("/api/identity/registration/start", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": "10.30.0.1" },
        body: JSON.stringify({ email: email1, acceptedTermsVersion: "v1" }),
      });
      assert.equal(sRes.status, 202);
      const sBody = await sRes.json();
      assert.equal(smtp.delivered.length, 0);

      // First worker pass hits 451 transient error -> stays queued
      await runMailOutboxPass(5);
      assert.equal(smtp.delivered.length, 0);

      // Simulate worker restart/next pass after backoff
      await db.collection("mail_outbox").updateMany({ intentId: sBody.intentId }, { $set: { nextAttemptAt: new Date(Date.now() - 1000) } });
      await runMailOutboxPass(5);
      assert.equal(smtp.delivered.length, 1);
      assert.equal(smtp.delivered[0].authed, true);
      assert.ok(smtp.delivered[0].to.includes(email1));
      assert.ok(smtp.delivered[0].from.includes("noreply@swyra.test"));
      const code = smtp.delivered[0].data.match(/\b(\d{6})\b/)?.[1];
      assert.ok(code, "SMTP message must contain 6-digit OTP");

      const sentJob = await db.collection("mail_outbox").findOne({ intentId: sBody.intentId });
      assert.equal(sentJob?.status, "sent");
      assert.equal(sentJob?.encryptedPayload, undefined, "Encrypted payload must be scrubbed after send");

      // 2. 535 Auth failure -> permanent dead_letter without retries
      smtp.setMode("auth_fail");
      resetSmtpTransporterForTesting();
      const email2 = `smtp-auth-${crypto.randomBytes(4).toString("hex")}@example.com`;
      const sRes2 = await app.request("/api/identity/registration/start", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": "10.30.0.2" },
        body: JSON.stringify({ email: email2, acceptedTermsVersion: "v1" }),
      });
      assert.equal(sRes2.status, 202);
      const sBody2 = await sRes2.json();
      await runMailOutboxPass(5);
      const dlAuth = await db.collection("mail_outbox").findOne({ intentId: sBody2.intentId });
      assert.equal(dlAuth?.status, "dead_letter");
      assert.equal(dlAuth?.errorCategory, "smtp_auth_failed");

      // 3. 550 Permanent rejection -> dead_letter
      smtp.setMode("perm_550");
      resetSmtpTransporterForTesting();
      const email3 = `smtp-550-${crypto.randomBytes(4).toString("hex")}@example.com`;
      const sRes3 = await app.request("/api/identity/registration/start", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": "10.30.0.3" },
        body: JSON.stringify({ email: email3, acceptedTermsVersion: "v1" }),
      });
      assert.equal(sRes3.status, 202);
      const sBody3 = await sRes3.json();
      await runMailOutboxPass(5);
      const dl550 = await db.collection("mail_outbox").findOne({ intentId: sBody3.intentId });
      assert.equal(dl550?.status, "dead_letter");
      assert.equal(dl550?.errorCategory, "smtp_permanent_rejected");

      // 4. Unified transactional email (password reset) over approved_smtp
      smtp.setMode("ok");
      resetSmtpTransporterForTesting();
      await sendTransactionalEmail({
        to: email1,
        subject: "Reset your SWYRA Auth password",
        text: "Reset link: https://auth.example.com/reset?token=test123",
        html: "<p>Reset</p>",
        purpose: "password_reset",
        templateVersion: "v1",
      });
      assert.equal(smtp.delivered.length, 2);

      // 5. Connection timeout -> socket closed and classified as uncertainDelivery
      smtp.setMode("stall");
      resetSmtpTransporterForTesting();
      await assert.rejects(
        () => sendTransactionalEmail(
          { to: email1, subject: "Timeout test", text: "hi", html: "<p>hi</p>", purpose: "test", templateVersion: "v1" },
          { deadlineMs: Date.now() + 400 }
        ),
        (err: any) => err?.transient === true && err?.uncertainDelivery === true && err?.category === "smtp_timeout"
      );
    } finally {
      for (const [k, v] of Object.entries(origEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
      setSmtpTestCaForTesting(undefined);
      resetSmtpTransporterForTesting();
      await smtp.close();
    }
  });
});
