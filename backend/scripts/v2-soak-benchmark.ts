import { isolateTestEnvironment } from "../tests/fixtures/test-env-isolation";
isolateTestEnvironment();

import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import { setupSuiteDatabase } from "../tests/fixtures/test-docker-mongo";

const durationArgIdx = process.argv.indexOf("--duration-ms");
const durationPerLevelMs =
  durationArgIdx !== -1 && process.argv[durationArgIdx + 1]
    ? Math.max(1000, Number(process.argv[durationArgIdx + 1]))
    : 5000;

const coldT0 = performance.now();
const suite = await setupSuiteDatabase("v2_soak_bench");
process.env.NODE_ENV = "test";
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = "s".repeat(32);
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
const GATEWAY_SECRET = "g".repeat(32);
process.env.INTERNAL_GATEWAY_SECRET = GATEWAY_SECRET;
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";

const { closeDb } = await import("../src/infrastructure/database/mongo");
const { default: app } = await import("../src/app");
const { authProvider } = await import("../src/infrastructure/better-auth/auth");

const coldInitMs = performance.now() - coldT0;
const tFirst0 = performance.now();
const firstRes = await app.request("/.well-known/openid-configuration");
const coldFirstReqMs = performance.now() - tFirst0;
if (firstRes.status !== 200) throw new Error(`OIDC discovery failed: ${firstRes.status}`);

for (let i = 0; i < 20; i++) {
  await app.request("/.well-known/openid-configuration");
}

const email = `soak_${crypto.randomBytes(4).toString("hex")}@example.com`;
const password = "SoakPassword123!Aa";
await authProvider.api.signUpEmail({ body: { email, password, name: "Soak User" } });
const loginRes = await app.request("/api/auth/sign-in/email", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    referer: "http://localhost:5174/",
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.100.10, 10.0.0.1",
  }),
  body: JSON.stringify({ email, password }),
});
const cookie = (loginRes.headers.get("set-cookie") || "").split(";")[0];

const levels = [1, 10, 25, 50];
const results: Array<Record<string, unknown>> = [];

for (const concurrency of levels) {
  const latencies: number[] = [];
  let errors = 0;
  const deadline = Date.now() + durationPerLevelMs;
  const rssBeforeMb = process.memoryUsage().rss / (1024 * 1024);
  const cpuBefore = process.cpuUsage();
  const tStart = performance.now();

  let reqIdx = 0;
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (Date.now() < deadline) {
        const idx = reqIdx++;
        const t0 = performance.now();
        const res = await app.request("/api/auth/get-session", {
          method: "GET",
          headers: new Headers({
            host: "localhost:3000",
            cookie,
            "x-gateway-secret": GATEWAY_SECRET,
            "x-forwarded-for": `198.51.102.${(idx % 200) + 1}, 10.0.0.1`,
          }),
        });
        latencies.push(performance.now() - t0);
        if (res.status !== 200) errors++;
      }
    })
  );

  const elapsedMs = performance.now() - tStart;
  const cpuDelta = process.cpuUsage(cpuBefore);
  const rssAfterMb = process.memoryUsage().rss / (1024 * 1024);
  latencies.sort((a, b) => a - b);

  results.push({
    concurrency,
    durationMs: Math.round(elapsedMs),
    totalRequests: latencies.length,
    errors,
    rps: Number((latencies.length / (elapsedMs / 1000)).toFixed(1)),
    p50Ms: Number(latencies[Math.floor(latencies.length * 0.5)].toFixed(2)),
    p95Ms: Number(latencies[Math.floor(latencies.length * 0.95)].toFixed(2)),
    p99Ms: Number(latencies[Math.floor(latencies.length * 0.99)].toFixed(2)),
    rssBeforeMb: Number(rssBeforeMb.toFixed(2)),
    rssAfterMb: Number(rssAfterMb.toFixed(2)),
    cpuUserMs: Math.round(cpuDelta.user / 1000),
    cpuSystemMs: Math.round(cpuDelta.system / 1000),
  });
}

console.log(
  JSON.stringify(
    {
      coldInitMs: Number(coldInitMs.toFixed(2)),
      coldFirstReqMs: Number(coldFirstReqMs.toFixed(2)),
      durationPerLevelMs,
      levels: results,
    },
    null,
    2
  )
);

await closeDb();
await suite.cleanup();
