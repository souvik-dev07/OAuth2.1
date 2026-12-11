import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { after, describe, it } from "node:test";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p2_async_mail");

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = "async-mail-secret-at-least-32-chars-min";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";
process.env.INTERNAL_GATEWAY_SECRET = "g".repeat(32);
process.env.IDENTITY_REGISTRATION_MODE = "verified";
process.env.IDENTITY_OTP_VERIFIER_KEY_REF = "otp-async-secret-at-least-32-chars-ok";
process.env.IDENTITY_LOOKUP_KEY_REF = "lookup-async-secret-at-least-32-chars";
process.env.IDENTITY_MAIL_PAYLOAD_KEY_REF = "mail-async-secret-at-least-32-chars-ok";
process.env.IDENTITY_MAIL_FROM = "noreply@swyra.test";
process.env.IDENTITY_MAIL_RESEND_SECONDS = "1";
delete process.env.AWS_ACCESS_KEY_ID;
delete process.env.AWS_SECRET_ACCESS_KEY;
delete process.env.MAIL_QUEUE_URL;

const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { default: app } = await import("../../src/app");
const { enqueueTransactionalEmail } = await import("../../src/infrastructure/mail/outbox-enqueue");
const { runMailOutboxPass } = await import("../../src/infrastructure/mail/mail-service");
const { startMailWorker } = await import("../../src/workers/mail");
const { handler: mailLambdaHandler } = await import("../../src/entrypoints/mail-lambda");
const { setSmtpTestCaForTesting, resetSmtpTransporterForTesting } = await import("../../src/infrastructure/mail/smtp-transport");

function createSelfSignedCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-async-smtp-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "1",
    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { stdio: "ignore" });
  const key = fs.readFileSync(keyPath, "utf8");
  const cert = fs.readFileSync(certPath, "utf8");
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

function startSmtpServer(cert: { key: string; cert: string }) {
  let fail451 = false;
  const delivered: Array<{ to: string; data: string }> = [];
  const sockets = new Set<tls.TLSSocket>();
  const server = tls.createServer({ key: cert.key, cert: cert.cert }, (sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
    let buf = "", inData = false, to = "", dataBuf = "", authStage = 0;
    sock.write("220 127.0.0.1 ESMTP Async\r\n");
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
            if (fail451) sock.write("451 4.3.0 Transient error\r\n");
            else { delivered.push({ to, data: dataBuf }); sock.write("250 2.0.0 Ok\r\n"); }
          } else dataBuf += line + "\r\n";
          continue;
        }
        const u = line.toUpperCase();
        if (authStage === 1) { authStage = 2; sock.write("334 UGFzc3dvcmQ6\r\n"); }
        else if (authStage === 2) { authStage = 0; sock.write("235 2.7.0 Ok\r\n"); }
        else if (u.startsWith("EHLO")) sock.write("250-127.0.0.1\r\n250-AUTH PLAIN LOGIN\r\n250 OK\r\n");
        else if (u.startsWith("AUTH PLAIN")) sock.write("235 2.7.0 Ok\r\n");
        else if (u.startsWith("AUTH LOGIN")) { authStage = 1; sock.write("334 VXNlcm5hbWU6\r\n"); }
        else if (u.startsWith("RCPT TO:")) { to = line.slice(8).trim(); sock.write("250 Ok\r\n"); }
        else if (u === "DATA") { inData = true; dataBuf = ""; sock.write("354 Data\r\n"); }
        else if (u === "QUIT") { sock.write("221 Bye\r\n"); sock.end(); }
        else sock.write("250 Ok\r\n");
      }
    });
  });
  return {
    server,
    delivered,
    setFail451: (v: boolean) => { fail451 = v; },
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

describe("P2 Cloud-Independent Async Mail Architecture Qualification", () => {
  after(async () => {
    setSmtpTestCaForTesting(undefined);
    resetSmtpTransporterForTesting();
    await closeDb();
    await suite.cleanup();
  });

  it("qualifies self-hosted async worker, concurrent fencing, lease recovery, SQS Lambda failures, and time budgets without AWS credentials", async () => {
    const db = await getDb();
    const cert = createSelfSignedCert();
    const smtp = startSmtpServer(cert);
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
    process.env.SMTP_USER = "async-user";
    process.env.SMTP_PASS = "async-pass";
    setSmtpTestCaForTesting(cert.cert);

    try {
      // 1. HTTP registration/start returns 202 with ZERO inline SMTP execution
      const regEmail = `async-reg-${crypto.randomBytes(4).toString("hex")}@example.com`;
      const startRes = await app.request("/api/identity/registration/start", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": "10.40.0.1" },
        body: JSON.stringify({ email: regEmail, acceptedTermsVersion: "v1" }),
      });
      assert.equal(startRes.status, 202);
      const startBody = await startRes.json();
      assert.equal(smtp.delivered.length, 0, "HTTP handler must NOT execute SMTP synchronously");

      // 2. Enqueue password reset + email change + duplicate batch for concurrent workers
      await enqueueTransactionalEmail({
        to: regEmail,
        subject: "Reset your SWYRA Auth password",
        text: "Reset link: https://auth.example.com/reset?token=abc",
        html: "<p>Reset</p>",
        purpose: "password_reset",
        templateVersion: "v1",
      });
      await enqueueTransactionalEmail({
        to: regEmail,
        subject: "Confirm your new SWYRA Auth email address",
        text: "Confirm email change token: xyz",
        html: "<p>Confirm</p>",
        purpose: "email_change_verify",
        templateVersion: "v1",
      });

      // 3. Start two concurrent self-hosted mail workers -> strictly 3 unique deliveries, zero duplicates
      const w1 = startMailWorker({ pollIntervalMs: 100, batchSize: 2 });
      const w2 = startMailWorker({ pollIntervalMs: 100, batchSize: 2 });
      for (let i = 0; i < 30 && smtp.delivered.length < 3; i++) {
        await new Promise((r) => setTimeout(r, 100));
      }
      await Promise.all([w1.stop(), w2.stop()]);
      assert.equal(smtp.delivered.length, 3, "Concurrent workers must deliver all 3 jobs without duplicates");

      // Verify resend invalidates old OTP and delivers new generation
      const regCookies = (startRes.headers.getSetCookie?.() || []).map((c) => c.split(";")[0]).join("; ");
      await new Promise((r) => setTimeout(r, 1100));
      const resendRes = await app.request("/api/identity/registration/resend", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://localhost:5174", cookie: regCookies, "x-forwarded-for": "10.40.0.1" },
        body: JSON.stringify({ intentId: startBody.intentId }),
      });
      assert.equal(resendRes.status, 202);

      // 4. Simulate expired lease recovery (worker crash mid-send) -> EventBridge reconciliation recovers it
      await db.collection("mail_outbox").updateOne(
        { intentId: startBody.intentId, generation: 2 },
        { $set: { status: "sending", leaseOwner: "crashed-worker", leaseExpiry: new Date(Date.now() - 5000) } }
      );
      const recRes = await mailLambdaHandler({ source: "aws.events" });
      assert.equal(recRes.reconciled, 1);
      assert.equal(smtp.delivered.length, 4);

      // 5. SQS Lambda batch handler: returns batchItemFailures on 451 transient failure, empty on 250
      const { jobId: sqsJobId } = await enqueueTransactionalEmail({
        to: regEmail,
        subject: "SQS Test",
        text: "SQS body",
        html: "<p>SQS</p>",
        purpose: "email_change_notice",
        templateVersion: "v1",
      });
      smtp.setFail451(true);
      const sqsFail = await mailLambdaHandler({ Records: [{ messageId: "sqs-msg-1", body: JSON.stringify({ jobId: sqsJobId }) }] });
      assert.deepEqual(sqsFail.batchItemFailures, [{ itemIdentifier: "sqs-msg-1" }]);

      smtp.setFail451(false);
      await db.collection("mail_outbox").updateOne({ jobId: sqsJobId }, { $set: { nextAttemptAt: new Date(Date.now() - 1000) } });
      const sqsOk = await mailLambdaHandler({ Records: [{ messageId: "sqs-msg-1", body: JSON.stringify({ jobId: sqsJobId }) }] });
      assert.deepEqual(sqsOk.batchItemFailures, []);
      assert.equal(smtp.delivered.length, 5);

      // 6. Zero remaining budget must process zero jobs
      await enqueueTransactionalEmail({ to: regEmail, subject: "B1", text: "1", html: "<p>1</p>", purpose: "t", templateVersion: "v1" });
      await enqueueTransactionalEmail({ to: regEmail, subject: "B2", text: "2", html: "<p>2</p>", purpose: "t", templateVersion: "v1" });
      const processedWithZeroBudget = await runMailOutboxPass(5, { maxDurationMs: 0 });
      assert.equal(processedWithZeroBudget, 0, "Zero remaining budget must process zero jobs");
      await runMailOutboxPass(5);

      // 7. HTTP enqueue must NOT block on slow/unreachable SQS endpoint
      const slowSqs = http.createServer((_req, res) => {
        setTimeout(() => { res.writeHead(200); res.end("ok"); }, 1200);
      });
      await new Promise<void>((r) => slowSqs.listen(0, "127.0.0.1", r));
      const sqsPort = (slowSqs.address() as any).port;
      process.env.MAIL_QUEUE_URL = `http://127.0.0.1:${sqsPort}/queue`;
      process.env.AWS_ACCESS_KEY_ID = "test-ak";
      process.env.AWS_SECRET_ACCESS_KEY = "test-sk";
      try {
        const t0 = performance.now();
        await enqueueTransactionalEmail({ to: regEmail, subject: "FastSQS", text: "fast", html: "<p>fast</p>", purpose: "t", templateVersion: "v1" });
        const elapsedMs = performance.now() - t0;
        assert.ok(elapsedMs < 400, `Expected non-blocking SQS enqueue (<400ms), got ${elapsedMs.toFixed(1)}ms`);
      } finally {
        delete process.env.MAIL_QUEUE_URL;
        delete process.env.AWS_ACCESS_KEY_ID;
        delete process.env.AWS_SECRET_ACCESS_KEY;
        await new Promise<void>((r) => slowSqs.close(() => r()));
      }
      await runMailOutboxPass(5);

      // 8. Expiry-aware retry & attempt limit (3 transient failures -> dead_letter)
      smtp.setFail451(true);
      const { jobId: retryJobId } = await enqueueTransactionalEmail({
        to: regEmail,
        subject: "RetryLimit",
        text: "retry",
        html: "<p>retry</p>",
        purpose: "t",
        templateVersion: "v1",
      });
      for (let attempt = 0; attempt < 3; attempt++) {
        await db.collection("mail_outbox").updateOne({ jobId: retryJobId }, { $set: { nextAttemptAt: new Date(Date.now() - 1000) } });
        await runMailOutboxPass(1, { jobId: retryJobId });
      }
      const deadJob = await db.collection("mail_outbox").findOne({ jobId: retryJobId });
      assert.equal(deadJob?.status, "dead_letter");
      assert.equal(deadJob?.attemptCount, 3);
      assert.equal(deadJob?.encryptedPayload, undefined);

      // Short-TTL job must not schedule a retry past its deadline
      const { jobId: shortJobId } = await enqueueTransactionalEmail(
        {
          to: regEmail,
          subject: "ShortTTL",
          text: "short",
          html: "<p>short</p>",
          purpose: "t",
          templateVersion: "v1",
        },
        { deadlineMs: Date.now() + 80 }
      );
      await runMailOutboxPass(1, { jobId: shortJobId });
      const shortJob = await db.collection("mail_outbox").findOne({ jobId: shortJobId });
      assert.equal(shortJob?.status, "dead_letter");
      smtp.setFail451(false);

      // 9. Independent worker OS processes: concurrent zero-duplicate delivery + SIGKILL crash recovery
      const beforeMulti = smtp.delivered.length;
      const batchJobs = 4;
      for (let i = 0; i < batchJobs; i++) {
        await enqueueTransactionalEmail({ to: regEmail, subject: `MP-${i}`, text: `mp-${i}`, html: `<p>${i}</p>`, purpose: "t", templateVersion: "v1" });
      }
      const workerScript = path.resolve(process.cwd(), "src/entrypoints/mail-worker.ts");
      const tsxBin = path.resolve(process.cwd(), "node_modules/.bin/tsx");
      const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-worker-ca-"));
      const caPath = path.join(caDir, "ca.pem");
      fs.writeFileSync(caPath, cert.cert, "utf8");
      const childEnv: Record<string, string> = {
        ...process.env as Record<string, string>,
        MONGO_URI: suite.uri,
        MAIL_WORKER_POLL_MS: "200",
        MAIL_WORKER_BATCH_SIZE: "2",
        NODE_EXTRA_CA_CERTS: caPath,
      };
      try {
        const procA = spawn(tsxBin, [workerScript], { env: childEnv, stdio: "ignore" });
        const procB = spawn(tsxBin, [workerScript], { env: childEnv, stdio: "ignore" });
        for (let i = 0; i < 60 && smtp.delivered.length < beforeMulti + batchJobs; i++) {
          await new Promise((r) => setTimeout(r, 150));
        }
        procA.kill("SIGTERM");
        procB.kill("SIGTERM");
        await Promise.all([
          new Promise<void>((r) => procA.once("exit", () => r())),
          new Promise<void>((r) => procB.once("exit", () => r())),
        ]);
        assert.equal(smtp.delivered.length - beforeMulti, batchJobs, "Two independent worker processes must deliver all jobs with zero duplicates");

        // Crash recovery: simulate SIGKILLed worker leaving an expired lease, then fresh worker process recovers it
        const { jobId: crashJobId } = await enqueueTransactionalEmail({
          to: regEmail,
          subject: "CrashRecovery",
          text: "crash",
          html: "<p>crash</p>",
          purpose: "t",
          templateVersion: "v1",
        });
        await db.collection("mail_outbox").updateOne(
          { jobId: crashJobId },
          { $set: { status: "sending", leaseOwner: "sigkilled-worker", leaseExpiry: new Date(Date.now() - 5000) } }
        );
        const procC = spawn(tsxBin, [workerScript], { env: childEnv, stdio: "ignore" });
        for (let i = 0; i < 60; i++) {
          const doc = await db.collection("mail_outbox").findOne({ jobId: crashJobId });
          if (doc?.status === "sent") break;
          await new Promise((r) => setTimeout(r, 150));
        }
        procC.kill("SIGTERM");
        await new Promise<void>((r) => procC.once("exit", () => r()));
        const recovered = await db.collection("mail_outbox").findOne({ jobId: crashJobId });
        assert.equal(recovered?.status, "sent", "Fresh worker process must recover expired lease after crash");
      } finally {
        fs.rmSync(caDir, { recursive: true, force: true });
      }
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
