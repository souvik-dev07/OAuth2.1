const passedRedisTcpUrl = process.env.REDIS_TCP_URL;
const { isolateTestEnvironment } = await import("../tests/fixtures/test-env-isolation");
isolateTestEnvironment();
if (passedRedisTcpUrl) {
  process.env.REDIS_TCP_URL = passedRedisTcpUrl;
  process.env.TEST_REDIS_TCP_URL = passedRedisTcpUrl;
  process.env.ALLOW_TEST_REDIS = "1";
  process.env.REDIS_PROVIDER = "tcp";
}

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { setupSuiteDatabase } from "../tests/fixtures/test-docker-mongo";

const durationArgIdx = process.argv.indexOf("--duration-ms");
const durationPerLevelMs =
  durationArgIdx !== -1 && process.argv[durationArgIdx + 1]
    ? Math.max(1000, Number(process.argv[durationArgIdx + 1]))
    : 450_000;

const outArgIdx = process.argv.indexOf("--out");
const outPath =
  outArgIdx !== -1 && process.argv[outArgIdx + 1]
    ? path.resolve(process.argv[outArgIdx + 1])
    : null;

const suite = await setupSuiteDatabase("v2_30m_soak_real_oauth");
process.env.NODE_ENV = "test";
process.env.MONGO_URI = suite.uri;
process.env.BETTER_AUTH_SECRET = "s".repeat(32);
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
const GATEWAY_SECRET = "g".repeat(32);
process.env.INTERNAL_GATEWAY_SECRET = GATEWAY_SECRET;
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";
if (process.env.REDIS_TCP_URL) {
  process.env.REDIS_PROVIDER = "tcp";
}

const { getDb, closeDb } = await import("../src/infrastructure/database/mongo");
const { default: app } = await import("../src/app");
const { authProvider } = await import("../src/infrastructure/better-auth/auth");
const { redis, closeRedis } = await import("../src/infrastructure/redis/redis");
const { TcpRedisClient } = await import("../src/infrastructure/redis/tcp-client");

const db = await getDb();

// Create a real OAuth client directly through admin/engine setup
function generateTotpCode(base32Secret: string): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of base32Secret.replace(/=+$/, "").toUpperCase()) {
    const idx = alphabet.indexOf(ch);
    if (idx !== -1) bits += idx.toString(2).padStart(5, "0");
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const key = Buffer.from(bytes);
  const counter = BigInt(Math.floor(Date.now() / 1000 / 30));
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(counter);
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

const superEmail = `soak_admin_${crypto.randomBytes(3).toString("hex")}@example.com`;
const superPass = "SoakAdmin!Password99";
await authProvider.api.signUpEmail({ body: { email: superEmail, password: superPass, name: "Soak Admin" } });
await db.collection("user").updateOne({ email: superEmail }, { $set: { role: "super-admin", emailVerified: true } });

const superLoginRes = await app.request("/api/auth/sign-in/email", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    referer: "http://localhost:5174/",
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.100.252, 10.0.0.1",
  }),
  body: JSON.stringify({ email: superEmail, password: superPass }),
});
const superCookieRaw = ((superLoginRes.headers as any).getSetCookie?.() || [superLoginRes.headers.get("set-cookie") || ""])
  .map((c: string) => c.split(";")[0])
  .filter(Boolean)
  .join("; ");

const enableTotpRes = await app.request("/api/auth/two-factor/enable", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    Cookie: superCookieRaw,
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.100.252, 10.0.0.1",
  }),
  body: JSON.stringify({ password: superPass }),
});
const enableTotpJson = (await enableTotpRes.json()) as { totpURI?: string };
const totpSecret = new URL(enableTotpJson.totpURI || "").searchParams.get("secret") || "";
await app.request("/api/auth/two-factor/verify-totp", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    Cookie: superCookieRaw,
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.100.252, 10.0.0.1",
  }),
  body: JSON.stringify({ code: generateTotpCode(totpSecret) }),
});

const superMfaLoginRes = await app.request("/api/auth/sign-in/email", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.100.253, 10.0.0.1",
  }),
  body: JSON.stringify({ email: superEmail, password: superPass }),
});
const pendingCookie = ((superMfaLoginRes.headers as any).getSetCookie?.() || [superMfaLoginRes.headers.get("set-cookie") || ""])
  .map((c: string) => c.split(";")[0])
  .filter(Boolean)
  .join("; ");
const mfaVerifyRes = await app.request("/api/auth/two-factor/verify-totp", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    Cookie: pendingCookie,
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.100.253, 10.0.0.1",
  }),
  body: JSON.stringify({ code: generateTotpCode(totpSecret) }),
});
const superCookie = ((mfaVerifyRes.headers as any).getSetCookie?.() || [mfaVerifyRes.headers.get("set-cookie") || ""])
  .map((c: string) => c.split(";")[0])
  .filter(Boolean)
  .join("; ");

const redirectUri = "https://soak-app.example.com/callback";
const createClientRes = await app.request("/api/admin/clients", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    referer: "http://localhost:5174/",
    "x-gateway-secret": GATEWAY_SECRET,
    "x-csrf-token": "soak-csrf",
    Cookie: `${superCookie}; csrf_token=soak-csrf`,
    "x-forwarded-for": "198.51.100.253, 10.0.0.1",
  }),
  body: JSON.stringify({
    client_name: "Soak V2 Client",
    redirect_uris: [redirectUri],
    allowed_origins: ["https://soak-app.example.com"],
    is_public: true,
    skip_consent: true,
  }),
});
const createdClient = await createClientRes.json();
const clientId = createdClient.client_id || createdClient.clientId || createdClient.id;
const clientSecret = createdClient.client_secret || createdClient.clientSecret;
const basicAuth = Buffer.from(`${clientId}:${clientSecret}`).toString("base64");

// Seed 20 synthetic users and issue tokens through REAL OAuth authorization-code + PKCE flow (900s production TTL)
interface SoakUser {
  userId: string;
  email: string;
  cookie: string;
  accessToken: string;
  refreshToken: string;
  inFlightRefresh: Promise<boolean> | null;
}

const USER_COUNT = 20;
const users: SoakUser[] = [];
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

  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
  const authUrl = `/api/auth/oauth2/authorize?client_id=${clientId}&response_type=code&redirect_uri=${encodeURIComponent(redirectUri)}&scope=openid%20profile%20email%20offline_access&state=st_${i}&code_challenge=${codeChallenge}&code_challenge_method=S256`;
  const authRes = await app.request(authUrl, {
    method: "GET",
    headers: new Headers({
      host: "localhost:3000",
      Cookie: cookie,
      "x-gateway-secret": GATEWAY_SECRET,
      "x-forwarded-for": `198.51.100.${i + 1}, 10.0.0.1`,
    }),
  });
  const loc = authRes.headers.get("location") || "";
  const code = new URL(loc).searchParams.get("code");
  if (!code) throw new Error(`Authorize failed for user ${i}: ${loc}`);

  const tokRes = await app.request("/api/auth/oauth2/token", {
    method: "POST",
    headers: new Headers({
      host: "localhost:3000",
      Authorization: `Basic ${basicAuth}`,
      "Content-Type": "application/x-www-form-urlencoded",
      "x-gateway-secret": GATEWAY_SECRET,
      "x-forwarded-for": `198.51.100.${i + 1}, 10.0.0.1`,
    }),
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    }).toString(),
  });
  const tokJson = await tokRes.json();
  if (tokRes.status !== 200 || !tokJson.access_token || !tokJson.refresh_token) {
    throw new Error(`Token exchange failed for user ${i}: ${tokRes.status} ${JSON.stringify(tokJson)}`);
  }

  users.push({
    userId,
    email,
    cookie,
    accessToken: tokJson.access_token,
    refreshToken: tokJson.refresh_token,
    inFlightRefresh: null,
  });
}

async function refreshUserToken(u: SoakUser, ip: string): Promise<boolean> {
  if (u.inFlightRefresh) return u.inFlightRefresh;
  u.inFlightRefresh = (async () => {
    try {
      const r = await app.request("/api/auth/oauth2/token", {
        method: "POST",
        headers: new Headers({
          host: "localhost:3000",
          Authorization: `Basic ${basicAuth}`,
          "Content-Type": "application/x-www-form-urlencoded",
          "x-gateway-secret": GATEWAY_SECRET,
          "x-forwarded-for": `${ip}, 10.0.0.1`,
        }),
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: u.refreshToken,
        }).toString(),
      });
      if (r.status !== 200) return false;
      const d = await r.json().catch(() => null);
      if (d?.access_token && d?.refresh_token) {
        u.accessToken = d.access_token;
        u.refreshToken = d.refresh_token;
        return true;
      }
      return false;
    } finally {
      u.inFlightRefresh = null;
    }
  })();
  return u.inFlightRefresh;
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
  let expectedExpiry401 = 0;
  let refreshSuccessCount = 0;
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
        const ip = `198.51.${100 + (Math.floor(idx / 200) % 50)}.${(idx % 200) + 1}`;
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
          } else if (status === 401) {
            expectedExpiry401++;
            const refreshed = await refreshUserToken(u, ip);
            if (refreshed) refreshSuccessCount++;
            continue;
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
  let redisConnectedClients: number | null = null;
  if (redis && redis instanceof TcpRedisClient) {
    const infoStr = await (redis as any).client?.info?.("clients").catch(() => "");
    const m = /connected_clients:(\d+)/.exec(String(infoStr || ""));
    if (m) redisConnectedClients = Number(m[1]);
  }

  acceptedLat.sort((a, b) => a - b);
  rejected429Lat.sort((a, b) => a - b);

  levelReports.push({
    concurrency,
    durationMs: Math.round(elapsedMs),
    acceptedCount: acceptedLat.length,
    rejected429Count: rejected429Lat.length,
    expectedExpiry401Count: expectedExpiry401,
    refreshSuccessCount,
    unexpectedErrors,
    acceptedRps: Number((acceptedLat.length / (elapsedMs / 1000)).toFixed(1)),
    acceptedLatencyMs: { p50: pct(acceptedLat, 0.5), p95: pct(acceptedLat, 0.95), p99: pct(acceptedLat, 0.99) },
    rejected429LatencyMs: { p50: pct(rejected429Lat, 0.5), p95: pct(rejected429Lat, 0.95), p99: pct(rejected429Lat, 0.99) },
    rssMb: { before: Number((memBefore.rss / 1048576).toFixed(2)), after: Number((memAfter.rss / 1048576).toFixed(2)) },
    heapUsedMb: { before: Number((memBefore.heapUsed / 1048576).toFixed(2)), after: Number((memAfter.heapUsed / 1048576).toFixed(2)) },
    cpuMs: { user: Math.round(cpuDelta.user / 1000), system: Math.round(cpuDelta.system / 1000) },
    eventLoopDelayP99Ms: Number((eld.percentile(99) / 1e6).toFixed(2)),
    mongoCurrentConnections: mongoStatus?.connections?.current ?? null,
    redisConnectedClients,
  });
}

// Post-load recovery: wait 2.5s for bucket refill, then refresh + userinfo + revoke
await new Promise((r) => setTimeout(r, 2500));
const refreshedOk = await refreshUserToken(users[0], "198.51.250.1");
const recoveryRes = await app.request("/api/auth/oauth2/userinfo", {
  method: "GET",
  headers: new Headers({
    host: "localhost:3000",
    authorization: `Bearer ${users[0].accessToken}`,
    "x-forwarded-for": "198.51.250.1, 10.0.0.1",
  }),
});
const recoveryBody = await recoveryRes.json().catch(() => null);
const revokeRes = await app.request("/api/auth/oauth2/revoke", {
  method: "POST",
  headers: new Headers({
    host: "localhost:3000",
    Authorization: `Basic ${basicAuth}`,
    "Content-Type": "application/x-www-form-urlencoded",
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.250.1, 10.0.0.1",
  }),
  body: new URLSearchParams({ token: users[0].refreshToken }).toString(),
});
const postLoadRecoveryOk =
  refreshedOk && recoveryRes.status === 200 && recoveryBody?.sub === users[0].userId && revokeRes.status === 200;

const finalReport = {
  commit: "bbcc553",
  redisProvider: process.env.REDIS_PROVIDER || "disabled",
  redisActive: Boolean(redis),
  accessTokenTtlSeconds: 900,
  durationPerLevelMs,
  levels: levelReports,
  postLoadRecoveryOk,
  postLoadRecoveryDetails: {
    refreshedOk,
    recoveryStatus: recoveryRes.status,
    revokeStatus: revokeRes.status,
  },
};

const jsonStr = JSON.stringify(finalReport, null, 2);
if (outPath) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, jsonStr);
}
console.log(jsonStr);

await closeRedis().catch(() => {});
await closeDb().catch(() => {});
await suite.cleanup().catch(() => {});
