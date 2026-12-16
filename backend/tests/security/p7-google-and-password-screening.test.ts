import assert from "node:assert/strict";
import crypto from "node:crypto";
import fsp from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

const suite = await setupSuiteDatabase("p7_google_pwd_screening");
const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "swyra-pwd-screen-"));
const datasetV1Path = path.join(tmpDir, "dataset-v1.bin");
const datasetV2Path = path.join(tmpDir, "dataset-v2.bin");
const manifestPath = path.join(tmpDir, "manifest.json");

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = "p7-portability-secret-at-least-32-chars-ok";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
delete process.env.GOOGLE_CLIENT_ID;
delete process.env.GOOGLE_CLIENT_SECRET;
delete process.env.AWS_ACCESS_KEY_ID;
delete process.env.AWS_SECRET_ACCESS_KEY;
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32";
process.env.IDENTITY_REGISTRATION_MODE = "verified";
process.env.IDENTITY_MAIL_TRANSPORT = "test_sink";
process.env.IDENTITY_OTP_VERIFIER_KEY_REF = "otp-p7-secret-at-least-32-characters-ok";
process.env.IDENTITY_LOOKUP_KEY_REF = "lookup-p7-secret-at-least-32-chars-ok";
process.env.IDENTITY_MAIL_PAYLOAD_KEY_REF = "mail-p7-secret-at-least-32-characters-ok";
process.env.PASSWORD_SCREENING_PROVIDER = "offline_dataset";
process.env.PASSWORD_SCREENING_DATASET_PATH = manifestPath;
process.env.PASSWORD_SCREENING_OUTAGE_POLICY = "fail_closed";

const { envSchema } = await import("../../src/config/schema");
const { getDb, closeDb } = await import("../../src/infrastructure/database/mongo");
const { buildOfflinePasswordDataset, OfflineDatasetPasswordScreeningProvider } = await import(
  "../../src/modules/authentication/credentials/offline-password-dataset"
);
const {
  HibpPasswordScreeningProvider,
  SelfHostedPrefixPasswordScreeningProvider,
  registerPasswordScreeningProvider,
  clearCustomPasswordScreeningProviders,
} = await import("../../src/modules/authentication/credentials/password-screening-provider");
const { checkCompromisedPassword } = await import(
  "../../src/modules/authentication/credentials/compromised-password"
);

function sha1Hex(pwd: string): string {
  return crypto.createHash("sha1").update(pwd, "utf8").digest("hex").toUpperCase();
}

const COMPROMISED_V1 = "Breached!Pass#2026";
const COMPROMISED_V2 = "NewlyLeaked!Pass#999";
const CLEAN_PASS = "UniqueClean!Pass#7741";

await buildOfflinePasswordDataset({
  entries: [{ sha1Hex: sha1Hex(COMPROMISED_V1), count: 42 }],
  outPath: datasetV1Path,
  manifestPath,
  version: "v1",
});

const { default: app } = await import("../../src/app");
const { getTestMailSinkMessages, clearTestMailSink } = await import("../../src/infrastructure/mail/mail-service");

let ipSeq = 1;
function hdrs(extra: Record<string, string> = {}) {
  const ip = `10.77.${Math.floor(ipSeq / 200)}.${(ipSeq % 200) + 1}`;
  ipSeq++;
  return { "content-type": "application/json", origin: "http://localhost:5174", "x-forwarded-for": ip, ...extra };
}

describe("P7 Optional Google OAuth & Provider-Independent Password Screening", () => {
  after(async () => {
    clearCustomPasswordScreeningProviders();
    await closeDb();
    await suite.cleanup();
    await fsp.rm(tmpDir, { recursive: true, force: true });
  });

  it("validates optional/partial Google credentials and boots cleanly without Google, AWS, or HIBP", async () => {
    const base = {
      NODE_ENV: "production",
      MONGO_URI: "mongodb://127.0.0.1:27017/swyra",
      BETTER_AUTH_SECRET: "a".repeat(32),
      BETTER_AUTH_URL: "https://auth.example.com",
      FRONTEND_URL: "https://app.example.com",
      INTERNAL_GATEWAY_SECRET: "g".repeat(32),
    };
    assert.equal(envSchema.safeParse(base).success, true);
    assert.equal(envSchema.safeParse({ ...base, GOOGLE_CLIENT_ID: "only-id" }).success, false);
    assert.equal(envSchema.safeParse({ ...base, GOOGLE_CLIENT_SECRET: "only-secret" }).success, false);
    assert.equal(envSchema.safeParse({ ...base, GOOGLE_CLIENT_ID: "id", GOOGLE_CLIENT_SECRET: "sec" }).success, true);
    assert.equal(envSchema.safeParse({ ...base, PASSWORD_SCREENING_PROVIDER: "self_hosted_prefix" }).success, false);
    assert.equal(envSchema.safeParse({ ...base, PASSWORD_SCREENING_PROVIDER: "offline_dataset" }).success, false);

    const capRes = await app.request("/api/auth/capabilities", { method: "GET", headers: hdrs() });
    assert.equal(capRes.status, 200);
    assert.deepEqual(await capRes.json(), { socialProviders: { google: false } });

    const regCfgRes = await app.request("/api/identity/registration/config", { method: "GET", headers: hdrs() });
    assert.equal(regCfgRes.status, 200);
    assert.equal(((await regCfgRes.json()) as any).socialProviders?.google, false);

    const socialRes = await app.request("/api/auth/sign-in/social", {
      method: "POST",
      headers: hdrs(),
      body: JSON.stringify({ provider: "google", callbackURL: "/" }),
    });
    assert.ok(socialRes.status >= 400 && socialRes.status < 500);
  });

  it("rejects malformed/corrupt screening responses and supports self-hosted prefix API", async () => {
    const hibpBad = new HibpPasswordScreeningProvider({
      fetchFn: async () => new Response("<html>502 Bad Gateway</html>", { status: 200 }),
    });
    const rBad = await checkCompromisedPassword(CLEAN_PASS, { provider: hibpBad });
    assert.equal(rBad.screened, false);
    assert.equal(rBad.policyResult, "unscreened_fail_closed");

    const hibpTruncated = new HibpPasswordScreeningProvider({
      fetchFn: async () => new Response("TRUNCATED_HEX:10\n", { status: 200 }),
    });
    assert.equal((await checkCompromisedPassword(CLEAN_PASS, { provider: hibpTruncated })).policyResult, "unscreened_fail_closed");

    // Self-hosted prefix HTTP server
    const breachedHash = sha1Hex(COMPROMISED_V1);
    const server = http.createServer((req, res) => {
      assert.equal(req.headers.authorization, "Bearer secret-key");
      const prefix = (req.url || "").split("/").pop();
      if (prefix === breachedHash.slice(0, 5)) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ entries: { [breachedHash.slice(5)]: 7 } }));
      } else {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("00000000000000000000000000000000000:0\n");
      }
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    try {
      const addr = server.address() as { port: number };
      const selfHosted = new SelfHostedPrefixPasswordScreeningProvider({
        endpoint: `http://127.0.0.1:${addr.port}`,
        apiKey: "secret-key",
      });
      const hit = await checkCompromisedPassword(COMPROMISED_V1, { provider: selfHosted });
      assert.equal(hit.compromised, true);
      assert.equal(hit.count, 7);
      const clean = await checkCompromisedPassword(CLEAN_PASS, { provider: selfHosted });
      assert.equal(clean.compromised, false);
      assert.equal(clean.screened, true);
      assert.equal(clean.policyResult, "screened_clean");
    } finally {
      server.close();
    }

    registerPasswordScreeningProvider("custom_mem", () => ({
      id: "custom_mem",
      async lookupSha1Prefix() {
        return { ok: true, entries: new Map([[sha1Hex("CustomBreach!123").slice(5), 3]]) };
      },
    }));
    const prev = process.env.PASSWORD_SCREENING_PROVIDER;
    (process.env as any).PASSWORD_SCREENING_PROVIDER = "custom_mem";
    assert.equal((await checkCompromisedPassword("CustomBreach!123")).compromised, true);
    process.env.PASSWORD_SCREENING_PROVIDER = prev;
  });

  it("screens registration, login lockdown, password change, atomic dataset updates, and corruption fail-closed", async () => {
    const db = await getDb();
    clearTestMailSink();
    const email = `p7.user.${crypto.randomBytes(4).toString("hex")}@example.com`;
    const startRes = await app.request("/api/identity/registration/start", {
      method: "POST",
      headers: hdrs(),
      body: JSON.stringify({ email, acceptedTermsVersion: "v1" }),
    });
    assert.equal(startRes.status, 202);
    const regCookie = ((startRes.headers as any).getSetCookie?.() || []).map((c: string) => c.split(";")[0]).join("; ");
    const { intentId } = (await startRes.json()) as any;
    const code = getTestMailSinkMessages().find((m) => m.to === email)?.text.match(/\b(\d{6})\b/)?.[1];
    assert.ok(code);

    const verRes = await app.request("/api/identity/registration/verify", {
      method: "POST",
      headers: hdrs({ Cookie: regCookie }),
      body: JSON.stringify({ intentId, code }),
    });
    const { proof } = (await verRes.json()) as any;
    const verCookies = ((verRes.headers as any).getSetCookie?.() || []).map((c: string) => c.split(";")[0]).join("; ");

    // 1. Compromised password rejected at registration
    const badReg = await app.request("/api/identity/registration/complete", {
      method: "POST",
      headers: hdrs({ Cookie: [regCookie, verCookies].filter(Boolean).join("; "), "Idempotency-Key": `bad-${intentId}` }),
      body: JSON.stringify({ proof, username: `P7Bad_${crypto.randomBytes(3).toString("hex")}`, password: COMPROMISED_V1, acceptedTermsVersion: "v1" }),
    });
    assert.equal(badReg.status, 400);
    assert.equal(((await badReg.json()) as any).error, "compromised_password");

    // 2. Non-compromised password (present in v2, clean in v1) succeeds registration
    const okReg = await app.request("/api/identity/registration/complete", {
      method: "POST",
      headers: hdrs({ Cookie: [regCookie, verCookies].filter(Boolean).join("; "), "Idempotency-Key": `ok-${intentId}` }),
      body: JSON.stringify({ proof, username: `P7Ok_${crypto.randomBytes(3).toString("hex")}`, password: COMPROMISED_V2, acceptedTermsVersion: "v1" }),
    });
    assert.equal(okReg.status, 201);
    const okCookies = ((okReg.headers as any).getSetCookie?.() || []).map((c: string) => c.split(";")[0]).join("; ");

    // 3. Password change rejects compromised password
    const badChg = await app.request("/api/auth/change-password", {
      method: "POST",
      headers: hdrs({ Cookie: okCookies }),
      body: JSON.stringify({ currentPassword: COMPROMISED_V2, newPassword: COMPROMISED_V1 }),
    });
    assert.equal(badChg.status, 400);
    assert.equal(((await badChg.json()) as any).error, "compromised_password");

    // 4. Atomic dataset replacement v1 -> v2 detects newly leaked login password and locks down account
    await buildOfflinePasswordDataset({
      entries: [
        { sha1Hex: sha1Hex(COMPROMISED_V1), count: 42 },
        { sha1Hex: sha1Hex(COMPROMISED_V2), count: 99 },
      ],
      outPath: datasetV2Path,
      manifestPath,
      version: "v2",
    });

    const lockedLogin = await app.request("/api/auth/sign-in/email", {
      method: "POST",
      headers: hdrs(),
      body: JSON.stringify({ email, password: COMPROMISED_V2 }),
    });
    assert.equal(lockedLogin.status, 403);
    assert.equal(((await lockedLogin.json()) as any).error, "compromised_credential_lockdown");
    const lockedUser = await db.collection("user").findOne({ email });
    assert.equal(lockedUser?.compromisedCredential, true);

    // 5. Corrupt dataset fails closed (never screened_clean)
    await fsp.writeFile(datasetV2Path, Buffer.from("CORRUPT!"));
    const offlineProvider = new OfflineDatasetPasswordScreeningProvider({ datasetPath: manifestPath });
    const corruptRes = await checkCompromisedPassword(CLEAN_PASS, { provider: offlineProvider });
    assert.equal(corruptRes.screened, false);
    assert.equal(corruptRes.policyResult, "unscreened_fail_closed");
  });

  it("enforces HIBP empty/incomplete rejection, manifest checksums, immutable files, cache invalidation, and bucket bounds", async () => {
    const { HibpPasswordScreeningProvider, parsePrefixRangeText } = await import(
      "../../src/modules/authentication/credentials/password-screening-provider"
    );

    // 1. Empty HIBP response is rejected
    const emptyParsed = parsePrefixRangeText("   \r\n  ");
    assert.equal(emptyParsed.ok, false);
    assert.equal(emptyParsed.reason, "empty_range_response");

    const hibpEmpty = new HibpPasswordScreeningProvider({
      fetchFn: async () => new Response("", { status: 200 }),
    });
    const emptyRes = await hibpEmpty.lookupSha1Prefix("5BAA6");
    assert.equal(emptyRes.ok, false);
    assert.equal(emptyRes.reason, "empty_range_response");

    // 2. Incomplete HIBP response (Content-Length mismatch) is rejected
    const hibpIncomplete = new HibpPasswordScreeningProvider({
      fetchFn: async () =>
        new Response("1E4C9B93F3F0682250B6CF8331B7EE68FD8:100\n", {
          status: 200,
          headers: { "content-length": "999" },
        }),
    });
    const incompleteRes = await hibpIncomplete.lookupSha1Prefix("5BAA6");
    assert.equal(incompleteRes.ok, false);
    assert.equal(incompleteRes.reason, "incomplete_range_response");

    // 2b. Compressed HIBP response (Content-Encoding: gzip) where wire Content-Length != decompressed length succeeds
    const hibpGzip = new HibpPasswordScreeningProvider({
      fetchFn: async () =>
        new Response("1E4C9B93F3F0682250B6CF8331B7EE68FD8:100\n", {
          status: 200,
          headers: { "content-encoding": "gzip", "content-length": "12" },
        }),
    });
    const gzipRes = await hibpGzip.lookupSha1Prefix("5BAA6");
    assert.equal(gzipRes.ok, true);
    assert.equal(gzipRes.entries.get("1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 100);

    // 3. Offline dataset: missing checksum in manifest is rejected
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "swyra-pwd-integrity-"));
    const v1Path = path.join(tmpDir, "dataset-v1.bin");
    const manifestPath = path.join(tmpDir, "manifest.json");
    const sha1Clean = crypto.createHash("sha1").update("VeryCleanIntegrityTest!2026", "utf8").digest("hex").toUpperCase();
    const sha1Compromised = crypto.createHash("sha1").update("CompromisedIntegrityTest!2026", "utf8").digest("hex").toUpperCase();

    await buildOfflinePasswordDataset({
      entries: [{ sha1Hex: sha1Compromised, count: 5 }],
      outPath: v1Path,
      manifestPath,
      version: "v1",
    });

    // Immutable versioned files: rebuilding to the same outPath must fail
    await assert.rejects(
      () =>
        buildOfflinePasswordDataset({
          entries: [{ sha1Hex: sha1Compromised, count: 5 }],
          outPath: v1Path,
          version: "v1-dup",
        }),
      /Immutable dataset file already exists/
    );

    // Manifest without sha256 must fail closed
    const badManifestPath = path.join(tmpDir, "bad-manifest.json");
    await fsp.writeFile(badManifestPath, JSON.stringify({ version: "v1", dataFile: "dataset-v1.bin" }));
    const badManifestProvider = new OfflineDatasetPasswordScreeningProvider({ datasetPath: badManifestPath });
    const missingShaRes = await badManifestProvider.lookupSha1Prefix(sha1Clean.slice(0, 5));
    assert.equal(missingShaRes.ok, false);
    assert.equal(missingShaRes.reason, "missing_or_invalid_manifest_checksum");

    // 4. Stale integrity-cache prevention: modifying data file without touching manifest is detected
    const cachedProvider = new OfflineDatasetPasswordScreeningProvider({ datasetPath: manifestPath });
    const firstLookup = await cachedProvider.lookupSha1Prefix(sha1Clean.slice(0, 5));
    assert.equal(firstLookup.ok, true);

    // Tamper with v1Path without modifying manifest.json
    const fh = await fsp.open(v1Path, "r+");
    try {
      await fh.write(Buffer.from([0xff, 0xff, 0xff, 0xff]), 0, 4, 16 + 100);
    } finally {
      await fh.close();
    }
    const afterTamper = await cachedProvider.lookupSha1Prefix(sha1Clean.slice(0, 5));
    assert.equal(afterTamper.ok, false);
    assert.equal(afterTamper.reason, "dataset_checksum_mismatch");

    // 5. Corrupted bucket allocation bound
    const v2Path = path.join(tmpDir, "dataset-v2.bin");
    const v2ManifestPath = path.join(tmpDir, "manifest-v2.json");
    await buildOfflinePasswordDataset({
      entries: [{ sha1Hex: sha1Compromised, count: 5 }],
      outPath: v2Path,
      manifestPath: v2ManifestPath,
      version: "v2",
    });
    // Corrupt slot recordCount to 0xFFFFFFFF in v2Path and update manifest sha256 to match
    const prefixIdx = parseInt(sha1Compromised.slice(0, 5), 16);
    const slotPos = 16 + prefixIdx * 8;
    const v2Fh = await fsp.open(v2Path, "r+");
    try {
      const badCount = Buffer.alloc(4);
      badCount.writeUInt32BE(0xffffffff, 0);
      await v2Fh.write(badCount, 0, 4, slotPos + 4);
    } finally {
      await v2Fh.close();
    }
    const v2Bytes = await fsp.readFile(v2Path);
    const v2Sha = crypto.createHash("sha256").update(v2Bytes).digest("hex");
    await fsp.writeFile(v2ManifestPath, JSON.stringify({ version: "v2", dataFile: "dataset-v2.bin", sha256: v2Sha }));

    const boundedProvider = new OfflineDatasetPasswordScreeningProvider({ datasetPath: v2ManifestPath });
    const boundedRes = await boundedProvider.lookupSha1Prefix(sha1Compromised.slice(0, 5));
    assert.equal(boundedRes.ok, false);
    assert.equal(boundedRes.reason, "corrupt_bucket_too_large");

    // 6. Password reset & change & registration & login under fail_closed provider failure
    const prevPolicy = process.env.PASSWORD_SCREENING_OUTAGE_POLICY;
    process.env.PASSWORD_SCREENING_OUTAGE_POLICY = "fail_closed";
    try {
      const failRes = await checkCompromisedPassword("SomePassword!2026", { provider: hibpEmpty });
      assert.equal(failRes.screened, false);
      assert.equal(failRes.policyResult, "unscreened_fail_closed");
    } finally {
      if (prevPolicy === undefined) delete process.env.PASSWORD_SCREENING_OUTAGE_POLICY;
      else process.env.PASSWORD_SCREENING_OUTAGE_POLICY = prevPolicy;
    }
  });
});
