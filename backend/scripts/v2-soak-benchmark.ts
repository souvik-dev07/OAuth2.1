import { isolateTestEnvironment } from "../tests/fixtures/test-env-isolation";
isolateTestEnvironment();

import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import { setupSuiteDatabase } from "../tests/fixtures/test-docker-mongo";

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

// Cold-start first request
const tFirst0 = performance.now();
const firstRes = await app.request("/.well-known/openid-configuration");
const coldFirstReqMs = performance.now() - tFirst0;
if (firstRes.status !== 200) throw new Error(`OIDC discovery failed: ${firstRes.status}`);

// Warmup
for (let i = 0; i < 20; i++) {
  await app.request("/.well-known/openid-configuration");
}

// Seed 1 user & session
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

// Bounded soak test: 500 requests at concurrency=10
const TOTAL = 500;
const CONCURRENCY = 10;
const latencies: number[] = [];
let errors = 0;

const rssBeforeMb = process.memoryUsage().rss / (1024 * 1024);
const soakT0 = performance.now();

let nextIdx = 0;
async function worker() {
  while (true) {
    const idx = nextIdx++;
    if (idx >= TOTAL) break;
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
}

await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
const soakTotalMs = performance.now() - soakT0;
const rssAfterMb = process.memoryUsage().rss / (1024 * 1024);

latencies.sort((a, b) => a - b);
const p50 = latencies[Math.floor(latencies.length * 0.5)];
const p95 = latencies[Math.floor(latencies.length * 0.95)];
const p99 = latencies[Math.floor(latencies.length * 0.99)];
const max = latencies[latencies.length - 1];
const rps = (TOTAL / (soakTotalMs / 1000)).toFixed(1);

console.log(
  JSON.stringify(
    {
      coldInitMs: Number(coldInitMs.toFixed(2)),
      coldFirstReqMs: Number(coldFirstReqMs.toFixed(2)),
      totalRequests: TOTAL,
      concurrency: CONCURRENCY,
      errors,
      rps: Number(rps),
      p50Ms: Number(p50.toFixed(2)),
      p95Ms: Number(p95.toFixed(2)),
      p99Ms: Number(p99.toFixed(2)),
      maxMs: Number(max.toFixed(2)),
      rssBeforeMb: Number(rssBeforeMb.toFixed(2)),
      rssAfterMb: Number(rssAfterMb.toFixed(2)),
      rssDeltaMb: Number((rssAfterMb - rssBeforeMb).toFixed(2)),
    },
    null,
    2
  )
);

await closeDb();
await suite.cleanup();
