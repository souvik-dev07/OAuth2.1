import { isolateTestEnvironment } from "../tests/fixtures/test-env-isolation";
isolateTestEnvironment();

import crypto from "node:crypto";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { setupSuiteDatabase } from "../tests/fixtures/test-docker-mongo";

const durationArgIdx = process.argv.indexOf("--duration-ms");
const durationPerLevelMs =
  durationArgIdx !== -1 && process.argv[durationArgIdx + 1]
    ? Math.max(1000, Number(process.argv[durationArgIdx + 1]))
    : 450_000;

const suite = await setupSuiteDatabase("v2_30m_soak");
process.env.NODE_ENV = "test";
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = "s".repeat(32);
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
const GATEWAY_SECRET = "g".repeat(32);
process.env.INTERNAL_GATEWAY_SECRET = GATEWAY_SECRET;
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";

const { getDb, closeDb } = await import("../src/infrastructure/database/mongo");
const { default: app } = await import("../src/app");
const { authProvider } = await import("../src/infrastructure/better-auth/auth");
const { mintJwtAccessToken } = await import("../src/modules/oauth/discovery/jwt");
const { closeRedis } = await import("../src/infrastructure/redis/redis");

const db = await getDb();
const clientId = "soak-client-v2";
await db.collection("oauthClient").insertOne({
  clientId,
  name: "Soak Test Client",
  clientType: "public",
  accessPolicy: "open",
  isPublic: true,
  isDev: true,
  disabled: false,
  signingAlg: "RS256",
  redirectUris: ["http://localhost:5174/callback"],
  allowedOrigins: ["http://localhost:5174"],
});

// Seed 20 synthetic users with sessions and valid RS256 access tokens
const USER_COUNT = 20;
const users: Array<{ userId: string; email: string; cookie: string; accessToken: string }> = [];
const password = "SoakV2!Password99";

for (let i = 0; i < USER_COUNT; i++) {
  const email = `soak_u${i}_${crypto.randomBytes(3).toString("hex")}@example.com`;
  await authProvider.api.signUpEmail({ body: { email, password, name: `Soak User ${i}` } });
  const userDoc = await db.collection("user").findOne({ email });
  const userId = String(userDoc?.id || userDoc?._id);
  await db.collection("user").updateOne({ _id: userDoc!._id }, { $set: { emailVerified: true } });

  const loginRes = await app.request("/api/auth/sign-in/email", {
    method: "POST",
    headers: new Headers({
      "content-type": "application/json",
      host: "localhost:3000",
      origin: "http://localhost:5174",
      referer: "http://localhost:5174/",
      "x-gateway-secret": GATEWAY_SECRET,
      "x-forwarded-for": `198.51.100.${i + 1}, 10.0.0.1`,
    }),
    body: JSON.stringify({ email, password }),
  });
  const cookie = (loginRes.headers.get("set-cookie") || "").split(";")[0];
  const accessToken = await mintJwtAccessToken({ userId, clientId, scope: "openid profile email", expiresInSeconds: 3600 });
  if (!accessToken) throw new Error("Failed to mint access token");
  await db.collection("oauthAccessToken").insertOne({
    token: accessToken,
    clientId,
    userId,
    scopes: ["openid", "profile", "email"],
    expiresAt: new Date(Date.now() + 7200_000),
  });
  users.push({ userId, email, cookie, accessToken });
}

function pct(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  return Number(sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))].toFixed(2));
}

const levels = [1, 10, 25, 50];
const levelReports: Array<Record<string, unknown>> = [];

for (const concurrency of levels) {
  const acceptedLat: number[] = [];
  const rejected429Lat: number[] = [];
  let unexpectedErrors = 0;

  const eld = monitorEventLoopDelay({ resolution: 20 });
  eld.enable();
  const cpuBefore = process.cpuUsage();
  const memBefore = process.memoryUsage();
  const deadline = Date.now() + durationPerLevelMs;
  const tStart = performance.now();
  let opCounter = 0;

  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (Date.now() < deadline) {
        const idx = opCounter++;
        const u = users[idx % users.length];
        const ip = `198.51.${100 + Math.floor(idx / 200) % 50}.${(idx % 200) + 1}`;
        const t0 = performance.now();

        let status = 500;
        let validContent = false;
        if (idx % 2 === 0) {
          const res = await app.request("/api/auth/get-session", {
            method: "GET",
            headers: new Headers({
              host: "localhost:3000",
              cookie: u.cookie,
              "x-gateway-secret": GATEWAY_SECRET,
              "x-forwarded-for": `${ip}, 10.0.0.1`,
            }),
          });
          status = res.status;
          if (status === 200) {
            const body = await res.json().catch(() => null);
            validContent = Boolean(body?.user?.email === u.email);
          }
        } else {
          const res = await app.request("/api/auth/oauth2/userinfo", {
            method: "GET",
            headers: new Headers({
              host: "localhost:3000",
              authorization: `Bearer ${u.accessToken}`,
              "x-forwarded-for": `${ip}, 10.0.0.1`,
            }),
          });
          status = res.status;
          if (status === 200) {
            const body = await res.json().catch(() => null);
            validContent = Boolean(body?.sub === u.userId && body?.email === u.email);
          }
        }
        const dt = performance.now() - t0;
        if (status === 200 && validContent) {
          acceptedLat.push(dt);
        } else if (status === 429) {
          rejected429Lat.push(dt);
        } else {
          unexpectedErrors++;
        }
      }
    })
  );

  const elapsedMs = performance.now() - tStart;
  eld.disable();
  const cpuDelta = process.cpuUsage(cpuBefore);
  const memAfter = process.memoryUsage();
  const mongoStatus = await db.admin().serverStatus().catch(() => null);

  acceptedLat.sort((a, b) => a - b);
  rejected429Lat.sort((a, b) => a - b);

  levelReports.push({
    concurrency,
    durationMs: Math.round(elapsedMs),
    acceptedCount: acceptedLat.length,
    rejected429Count: rejected429Lat.length,
    unexpectedErrors,
    acceptedRps: Number((acceptedLat.length / (elapsedMs / 1000)).toFixed(1)),
    acceptedLatencyMs: { p50: pct(acceptedLat, 0.5), p95: pct(acceptedLat, 0.95), p99: pct(acceptedLat, 0.99) },
    rejected429LatencyMs: { p50: pct(rejected429Lat, 0.5), p95: pct(rejected429Lat, 0.95), p99: pct(rejected429Lat, 0.99) },
    rssMb: { before: Number((memBefore.rss / 1048576).toFixed(2)), after: Number((memAfter.rss / 1048576).toFixed(2)) },
    heapUsedMb: { before: Number((memBefore.heapUsed / 1048576).toFixed(2)), after: Number((memAfter.heapUsed / 1048576).toFixed(2)) },
    cpuMs: { user: Math.round(cpuDelta.user / 1000), system: Math.round(cpuDelta.system / 1000) },
    eventLoopDelayP99Ms: Number((eld.percentile(99) / 1e6).toFixed(2)),
    mongoCurrentConnections: mongoStatus?.connections?.current ?? null,
  });
}

// Post-load recovery check with fresh token
const freshRecoveryToken = await mintJwtAccessToken({ userId: users[0].userId, clientId, scope: "openid profile email", expiresInSeconds: 300 });
if (freshRecoveryToken) {
  await db.collection("oauthAccessToken").insertOne({
    token: freshRecoveryToken,
    clientId,
    userId: users[0].userId,
    scopes: ["openid", "profile", "email"],
    expiresAt: new Date(Date.now() + 300_000),
  });
}
await new Promise((r) => setTimeout(r, 1500));
const recoveryRes = await app.request("/api/auth/oauth2/userinfo", {
  method: "GET",
  headers: new Headers({
    host: "localhost:3000",
    authorization: `Bearer ${freshRecoveryToken || users[0].accessToken}`,
    "x-forwarded-for": "198.51.250.1, 10.0.0.1",
  }),
});
const recoveryBody = await recoveryRes.json().catch(() => null);
const postLoadRecoveryOk = recoveryRes.status === 200 && recoveryBody?.sub === users[0].userId;

console.log(
  JSON.stringify(
    {
      durationPerLevelMs,
      levels: levelReports,
      postLoadRecoveryOk,
    },
    null,
    2
  )
);

await closeRedis().catch(() => {});
await closeDb().catch(() => {});
await suite.cleanup().catch(() => {});
