import { isolateTestEnvironment, assertNoExternalInfrastructure } from "../tests/fixtures/test-env-isolation";
isolateTestEnvironment();

import crypto from "node:crypto";
import { setupSuiteDatabase } from "../tests/fixtures/test-docker-mongo";
import { performance } from "node:perf_hooks";
import * as jose from "jose";

const suite = await setupSuiteDatabase("perf_baseline");
const mongoUri = suite.uri;

process.env.NODE_ENV = "test";
process.env.MONGO_URI = mongoUri;
process.env.BETTER_AUTH_SECRET = "p".repeat(32);
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
const GATEWAY_SECRET = "g".repeat(32);
process.env.INTERNAL_GATEWAY_SECRET = GATEWAY_SECRET;
process.env.GOOGLE_CLIENT_ID = "test-google-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-secret";
process.env.TRUSTED_PROXY_CIDRS = "127.0.0.1/32,10.0.0.0/8";

const { getDb, closeDb } = await import("../src/infrastructure/database/mongo");
const { default: app } = await import("../src/app");
const { authProvider } = await import("../src/infrastructure/better-auth/auth");
const { isOriginAllowed } = await import("../src/middleware/cors");
const { getCachedOrigin, setCachedOrigin, clearOriginCache } = await import("../src/cache/origin-cache");

const db = await getDb();

function computePercentiles(samples: number[]) {
  if (samples.length === 0) return { p50: 0, p95: 0, p99: 0, min: 0, max: 0, avg: 0, count: 0 };
  const sorted = [...samples].sort((a, b) => a - b);
  const p50 = sorted[Math.floor(sorted.length * 0.50)];
  const p95 = sorted[Math.floor(sorted.length * 0.95)];
  const p99 = sorted[Math.floor(sorted.length * 0.99)];
  const min = sorted[0];
  const max = sorted[sorted.length - 1];
  const avg = sorted.reduce((sum, v) => sum + v, 0) / sorted.length;
  return {
    p50: Number(p50.toFixed(2)),
    p95: Number(p95.toFixed(2)),
    p99: Number(p99.toFixed(2)),
    min: Number(min.toFixed(2)),
    max: Number(max.toFixed(2)),
    avg: Number(avg.toFixed(2)),
    count: samples.length,
  };
}

console.log("================================================================");
console.log("  SWYRA AUTH -- PERFORMANCE ASSESSMENT BENCHMARK HARNESS");
console.log("================================================================\n");

// -----------------------------------------------------------------------------
// BENCHMARK 1: Login (POST /api/auth/sign-in/email)
// -----------------------------------------------------------------------------
const LOGIN_ITERATIONS = 30;
console.log(`[1/4] Benchmarking Login (${LOGIN_ITERATIONS} iterations with fresh credentials)...`);
const loginLatencies: number[] = [];

for (let i = 0; i < LOGIN_ITERATIONS; i++) {
  const email = `bench_login_${i}_${crypto.randomBytes(3).toString("hex")}@example.com`;
  const password = "BenchPassword123!Aa";
  await authProvider.api.signUpEmail({
    body: { email, password, name: `Bench User ${i}` },
  });

  const ip = `198.51.100.${(i % 240) + 1}`;
  const t0 = performance.now();
  const res = await app.request("/api/auth/sign-in/email", {
    method: "POST",
    headers: new Headers({
      "content-type": "application/json",
      host: "localhost:3000",
      origin: "http://localhost:5174",
      referer: "http://localhost:5174/",
      "x-forwarded-for": `${ip}, 10.0.0.1`,
      "x-gateway-secret": GATEWAY_SECRET,
    }),
    body: JSON.stringify({ email, password }),
  });
  const t1 = performance.now();
  if (res.status === 200) {
    loginLatencies.push(t1 - t0);
  }
}

// -----------------------------------------------------------------------------
// BENCHMARK 2: Session Validation (GET /api/auth/get-session)
// -----------------------------------------------------------------------------
const SESSION_ITERATIONS = 100;
console.log(`[2/4] Benchmarking Session Validation (${SESSION_ITERATIONS} iterations)...`);

// Create a stable session
const sessionEmail = `session_bench_${crypto.randomBytes(4).toString("hex")}@example.com`;
const sessionPass = "SessionPass123!Aa";
await authProvider.api.signUpEmail({
  body: { email: sessionEmail, password: sessionPass, name: "Session Bench User" },
});
const loginRes = await app.request("/api/auth/sign-in/email", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    referer: "http://localhost:5174/",
    "x-gateway-secret": GATEWAY_SECRET,
    "x-forwarded-for": "198.51.100.250, 10.0.0.1",
  }),
  body: JSON.stringify({ email: sessionEmail, password: sessionPass }),
});
const sessionCookie = (loginRes.headers.get("set-cookie") || "").split(";")[0];

const sessionLatencies: number[] = [];
for (let i = 0; i < SESSION_ITERATIONS; i++) {
  const ip = `198.51.101.${(i % 240) + 1}`;
  const t0 = performance.now();
  const res = await app.request("/api/auth/get-session", {
    method: "GET",
    headers: new Headers({
      host: "localhost:3000",
      Cookie: sessionCookie,
      "x-gateway-secret": GATEWAY_SECRET,
      "x-forwarded-for": `${ip}, 10.0.0.1`,
    }),
  });
  const t1 = performance.now();
  if (res.status === 200) {
    sessionLatencies.push(t1 - t0);
  }
}

// -----------------------------------------------------------------------------
// BENCHMARK 3: Token Verification (Offline RS256 JWT verify via JWKS)
// -----------------------------------------------------------------------------
const TOKEN_ITERATIONS = 100;
console.log(`[3/4] Benchmarking Token Verification (${TOKEN_ITERATIONS} iterations)...`);

// Create OAuth client and issue real access token via authorization code flow
const perfRedirectUri = "https://bench-app.example.com/callback";

// Seed super-admin to create client via official admin endpoint
const superEmail = `super_perf_${crypto.randomBytes(3).toString("hex")}@swyra.com`;
const superPass = "SuperPerfPass123!Aa";
await authProvider.api.signUpEmail({
  body: { email: superEmail, password: superPass, name: "Super Admin Perf" },
});
await db.collection("user").updateOne(
  { email: superEmail },
  { $set: { role: "super-admin", scopedClientId: null, emailVerified: true } }
);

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

// Enroll and verify TOTP MFA through the legitimate MFA flow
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
  const code = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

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
const enableTotpJson = await enableTotpRes.json() as { totpURI?: string };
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
const mfaSetCookies = (mfaVerifyRes.headers as any).getSetCookie?.() || [];
const superCookie = mfaSetCookies.length > 0
  ? mfaSetCookies.map((c: string) => c.split(";")[0]).join("; ")
  : pendingCookie;

const createClientRes = await app.request("/api/admin/clients", {
  method: "POST",
  headers: new Headers({
    "content-type": "application/json",
    host: "localhost:3000",
    origin: "http://localhost:5174",
    referer: "http://localhost:5174/",
    "x-gateway-secret": GATEWAY_SECRET,
    "x-csrf-token": "perf-csrf",
    Cookie: `${superCookie}; csrf_token=perf-csrf`,
    "x-forwarded-for": "198.51.100.253, 10.0.0.1",
  }),
  body: JSON.stringify({
    client_name: "Bench Client",
    redirect_uris: [perfRedirectUri],
    allowed_origins: ["https://bench-app.example.com"],
    is_public: true,
    skip_consent: true,
  }),
});
const createdClient = await createClientRes.json();
const perfClientId = createdClient.client_id || createdClient.clientId || createdClient.id;
const perfClientSecret = createdClient.client_secret || createdClient.clientSecret;

// Authorize to get code
const codeVerifier = crypto.randomBytes(32).toString("base64url");
const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");
const authUrl = `/api/auth/oauth2/authorize?client_id=${perfClientId}&response_type=code&redirect_uri=${encodeURIComponent(perfRedirectUri)}&scope=openid%20profile%20email&state=state123&code_challenge=${codeChallenge}&code_challenge_method=S256`;
const authRes = await app.request(authUrl, {
  method: "GET",
  headers: new Headers({
    host: "localhost:3000",
    Cookie: sessionCookie,
    "x-gateway-secret": GATEWAY_SECRET,
  }),
});
const redirectLoc = authRes.headers.get("location") || "";
const authCode = new URL(redirectLoc).searchParams.get("code");
if (!authCode) {
  throw new Error(`Authorize failed: redirect location was ${redirectLoc}`);
}

const basicAuth = Buffer.from(`${perfClientId}:${perfClientSecret}`).toString("base64");
const tokenExchangeRes = await app.request("/api/auth/oauth2/token", {
  method: "POST",
  headers: new Headers({
    host: "localhost:3000",
    Authorization: `Basic ${basicAuth}`,
    "Content-Type": "application/x-www-form-urlencoded",
    "x-gateway-secret": GATEWAY_SECRET,
  }),
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code: authCode,
    redirect_uri: perfRedirectUri,
    code_verifier: codeVerifier,
  }).toString(),
});
const tokenPayload = await tokenExchangeRes.json();
const testJwt = tokenPayload.id_token || tokenPayload.access_token;
if (!testJwt) {
  throw new Error(`Token exchange failed: ${JSON.stringify(tokenPayload)}`);
}

// Fetch JWKS
const jwksRes = await app.request("/.well-known/jwks.json", {
  method: "GET",
  headers: new Headers({ host: "localhost:3000" }),
});
const jwksData = await jwksRes.json();
const localJwks = jose.createLocalJWKSet(jwksData);

const tokenLatencies: number[] = [];
for (let i = 0; i < TOKEN_ITERATIONS; i++) {
  const t0 = performance.now();
  const verifyResult = await jose.jwtVerify(testJwt, localJwks, {
    issuer: "http://localhost:3000",
  });
  const t1 = performance.now();
  if (verifyResult.payload.sub) {
    tokenLatencies.push(t1 - t0);
  }
}

// -----------------------------------------------------------------------------
// BENCHMARK 4: CORS Origin Lookup (Uncached DB query vs Origin-Cache hit)
// -----------------------------------------------------------------------------
console.log(`[4/4] Benchmarking CORS Lookup (50 uncached novel lookups + 100 cache hits)...`);
await clearOriginCache();

const corsUncachedLatencies: number[] = [];
for (let i = 0; i < 50; i++) {
  const novelOrigin = `https://novel-origin-${i}.example.com`;
  await clearOriginCache(); // force uncached database evaluation
  const t0 = performance.now();
  await isOriginAllowed(novelOrigin);
  const t1 = performance.now();
  corsUncachedLatencies.push(t1 - t0);
}

// Populate cache for benchmark
const cachedOrigin = "https://bench-app.example.com";
await setCachedOrigin(cachedOrigin, true);
const corsCachedLatencies: number[] = [];
for (let i = 0; i < 100; i++) {
  const t0 = performance.now();
  const allowed = await getCachedOrigin(cachedOrigin);
  const t1 = performance.now();
  if (allowed === true) {
    corsCachedLatencies.push(t1 - t0);
  }
}

// -----------------------------------------------------------------------------
// REPORT SUMMARY
// -----------------------------------------------------------------------------
const loginStats = computePercentiles(loginLatencies);
const sessionStats = computePercentiles(sessionLatencies);
const tokenStats = computePercentiles(tokenLatencies);
const corsUncachedStats = computePercentiles(corsUncachedLatencies);
const corsCachedStats = computePercentiles(corsCachedLatencies);

console.log("\n================================================================");
console.log("  BENCHMARK MEASUREMENT RESULTS (in milliseconds)");
console.log("================================================================");
console.log(`Environment: Node ${process.version}, Linux ${process.platform} ${process.arch}, Disposable Docker MongoDB`);
console.log("----------------------------------------------------------------");
console.log("Operation                    | p50 (ms) | p95 (ms) | p99 (ms) | Avg (ms) | Min (ms) | Max (ms)");
console.log("-----------------------------|----------|----------|----------|----------|----------|----------");
console.log(`Login (/sign-in/email)       | ${String(loginStats.p50).padEnd(8)} | ${String(loginStats.p95).padEnd(8)} | ${String(loginStats.p99).padEnd(8)} | ${String(loginStats.avg).padEnd(8)} | ${String(loginStats.min).padEnd(8)} | ${String(loginStats.max)}`);
console.log(`Session (/get-session)       | ${String(sessionStats.p50).padEnd(8)} | ${String(sessionStats.p95).padEnd(8)} | ${String(sessionStats.p99).padEnd(8)} | ${String(sessionStats.avg).padEnd(8)} | ${String(sessionStats.min).padEnd(8)} | ${String(sessionStats.max)}`);
console.log(`Token Verify (RS256 JWKS)    | ${String(tokenStats.p50).padEnd(8)} | ${String(tokenStats.p95).padEnd(8)} | ${String(tokenStats.p99).padEnd(8)} | ${String(tokenStats.avg).padEnd(8)} | ${String(tokenStats.min).padEnd(8)} | ${String(tokenStats.max)}`);
console.log(`CORS Lookup (Uncached DB)    | ${String(corsUncachedStats.p50).padEnd(8)} | ${String(corsUncachedStats.p95).padEnd(8)} | ${String(corsUncachedStats.p99).padEnd(8)} | ${String(corsUncachedStats.avg).padEnd(8)} | ${String(corsUncachedStats.min).padEnd(8)} | ${String(corsUncachedStats.max)}`);
console.log(`CORS Lookup (Cached Hit)     | ${String(corsCachedStats.p50).padEnd(8)} | ${String(corsCachedStats.p95).padEnd(8)} | ${String(corsCachedStats.p99).padEnd(8)} | ${String(corsCachedStats.avg).padEnd(8)} | ${String(corsCachedStats.min).padEnd(8)} | ${String(corsCachedStats.max)}`);
console.log("================================================================\n");

console.log("Database Indexes Verified on Critical Paths:");
const collections = ["oauthClient", "user_app_registrations", "session", "user", "account"];
for (const col of collections) {
  try {
    const indexes = await db.collection(col).indexes();
    console.log(`\nCollection: ${col}`);
    for (const idx of indexes) {
      console.log(`  - ${idx.name}: ${JSON.stringify(idx.key)}`);
    }
  } catch (err: any) {
    console.log(`  (collection ${col} not found or no indexes)`);
  }
}

// [5/5] Benchmarking RS256 vs ML-DSA-44, ML-DSA-65, ML-DSA-87 (Keygen, Sign, Verify, Sizes)
console.log("[5/5] Benchmarking RS256 vs ML-DSA-44, ML-DSA-65, ML-DSA-87...");
const { generateKeyPair: genKp, exportJWK: expJwk, SignJWT: SJwt, jwtVerify: jVerify } = await import("jose");
const pqcBenchRows: Array<{
  alg: string;
  keygenMs: number;
  signP50: number;
  signP95: number;
  signP99: number;
  verifyP50: number;
  verifyP95: number;
  verifyP99: number;
  jwtBytes: number;
  jwkBytes: number;
}> = [];
for (const alg of ["RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
  const tk0 = performance.now();
  const { publicKey, privateKey } = await genKp(alg, { extractable: true });
  const keygenMs = Number((performance.now() - tk0).toFixed(2));
  const pubJwk = await expJwk(publicKey);
  const jwkBytes = Buffer.byteLength(JSON.stringify(pubJwk), "utf8");

  const signLat: number[] = [];
  const verifyLat: number[] = [];
  let sampleJwt = "";
  for (let i = 0; i < 50; i++) {
    const ts0 = performance.now();
    sampleJwt = await new SJwt({ sub: "bench-user", scope: "openid profile", jti: String(i) })
      .setProtectedHeader({ alg, kid: `bench-${alg}` })
      .setIssuedAt()
      .setIssuer("http://localhost:3000")
      .setAudience("bench-client")
      .setExpirationTime("15m")
      .sign(privateKey);
    signLat.push(performance.now() - ts0);

    const tv0 = performance.now();
    await jVerify(sampleJwt, publicKey, { algorithms: [alg], issuer: "http://localhost:3000", audience: "bench-client" });
    verifyLat.push(performance.now() - tv0);
  }
  const sStats = computePercentiles(signLat);
  const vStats = computePercentiles(verifyLat);
  pqcBenchRows.push({
    alg,
    keygenMs,
    signP50: sStats.p50,
    signP95: sStats.p95,
    signP99: sStats.p99,
    verifyP50: vStats.p50,
    verifyP95: vStats.p95,
    verifyP99: vStats.p99,
    jwtBytes: Buffer.byteLength(sampleJwt, "utf8"),
    jwkBytes,
  });
}

console.log("\n=== PQC vs RS256 CRYPTO BENCHMARK (50 iterations each) ===");
console.log("Alg       | Keygen(ms) | Sign p50/p95/p99 (ms) | Verify p50/p95/p99 (ms) | JWT(B) | PubJWK(B)");
for (const r of pqcBenchRows) {
  console.log(
    `${r.alg.padEnd(9)} | ${String(r.keygenMs).padEnd(10)} | ${`${r.signP50}/${r.signP95}/${r.signP99}`.padEnd(21)} | ${`${r.verifyP50}/${r.verifyP95}/${r.verifyP99}`.padEnd(23)} | ${String(r.jwtBytes).padEnd(6)} | ${r.jwkBytes}`
  );
}

await closeDb();
await suite.cleanup();
