import dotenv from "dotenv";
dotenv.config();

import assert from "node:assert/strict";
import crypto from "crypto";

// Configure test environment
process.env.NODE_ENV = "test";
delete process.env.UPSTASH_REDIS_REST_URL;
delete process.env.UPSTASH_REDIS_REST_TOKEN;
const { setupSuiteDatabase } = await import("../fixtures/test-docker-mongo");
const suite = await setupSuiteDatabase("direct_backend");
process.env.BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET || "a".repeat(32);
process.env.BETTER_AUTH_URL = process.env.BETTER_AUTH_URL || "https://auth.example.com";
process.env.FRONTEND_URL = process.env.FRONTEND_URL || "https://app.example.com";
process.env.GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "test-google-id";
process.env.GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || "test-google-secret";
process.env.TRUSTED_PROXY_CIDRS = process.env.TRUSTED_PROXY_CIDRS || "10.0.0.0/8,172.16.0.0/12,127.0.0.1/32";
process.env.INTERNAL_GATEWAY_SECRET = process.env.INTERNAL_GATEWAY_SECRET || "g".repeat(32);

const { default: app } = await import("../../src/app");
const { getDb } = await import("../../src/infrastructure/database/mongo");
const { authProvider } = await import("../../src/infrastructure/better-auth/auth");
const { config } = await import("../../src/config");
const { enrollAndLoginAdminMfa } = await import("../fixtures/admin-mfa-fixture");

console.log("================================================================");
console.log("  SWYRA AUTH -- DIRECT BACKEND ACCESS & PROTOCOL BOUNDARY SUITE");
console.log("================================================================");

let passed = 0;
let failed = 0;

async function runTest(name: string, fn: () => Promise<void> | void) {
  try {
    await fn();
    console.log(`[PASS] ${name}`);
    passed++;
  } catch (err: any) {
    console.error(`[FAIL] ${name}:`, err.message || err);
    failed++;
  }
}

function getTestHeaders(overrides: Record<string, string> = {}): Headers {
  const h = new Headers();
  h.set("host", "auth.example.com");
  h.set("content-type", "application/json");
  for (const [k, v] of Object.entries(overrides)) {
    if (v === "") h.delete(k);
    else h.set(k, v);
  }
  return h;
}

// --------------------------------------------------------------------------
// TEST 1: Public Protocol Endpoints are Usable by Direct HTTP (curl-like)
// --------------------------------------------------------------------------
await runTest("DIR-1: Public OIDC Discovery is ALLOWED to unauthenticated curl", async () => {
  const res = await app.request("/.well-known/openid-configuration", {
    method: "GET",
    headers: getTestHeaders({ "User-Agent": "curl/8.5.0", Origin: "" }),
  });
  assert.equal(res.status, 200, "OIDC discovery must return 200 to curl");
  const data = await res.json();
  assert.equal(data.issuer, process.env.BETTER_AUTH_URL || "https://auth.example.com");
  assert.ok(data.jwks_uri);
  assert.ok(data.authorization_endpoint);
  assert.ok(data.token_endpoint);
});

await runTest("DIR-2: Public JWKS Endpoints are ALLOWED to unauthenticated curl", async () => {
  for (const path of ["/.well-known/jwks.json", "/.well-known/jwks", "/api/auth/jwks"]) {
    const res = await app.request(path, {
      method: "GET",
      headers: getTestHeaders({ "User-Agent": "curl/8.5.0", Origin: "" }),
    });
    assert.equal(res.status, 200, `JWKS on ${path} must return 200 to curl`);
    const data = await res.json();
    assert.ok(Array.isArray(data.keys), "JWKS must contain keys array");
    assert.ok(data.keys.length > 0, "JWKS must contain at least one key");
  }
});

// --------------------------------------------------------------------------
// TEST 3: OAuth Token Endpoint is Accessible to Confidential Clients via Direct POST
// --------------------------------------------------------------------------
await runTest("DIR-3: OAuth token endpoint is exempt from browser CSRF for confidential client curl POST", async () => {
  // A direct curl POST to /api/auth/oauth2/token with invalid client credentials must fail with 400/401 (client error), NOT 403 CSRF!
  const res = await app.request("/api/auth/oauth2/token", {
    method: "POST",
    headers: getTestHeaders({
      "User-Agent": "curl/8.5.0",
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: "Basic " + Buffer.from("fake-client:fake-secret").toString("base64"),
      Origin: "", // Server-to-server HTTP request has no Origin
    }),
    body: "grant_type=client_credentials",
  });
  // Must return 400 or 401 client error, NEVER 403 CSRF Forbidden
  assert.ok(
    res.status === 400 || res.status === 401,
    `Token endpoint must return 400/401 invalid_client to server curl, got ${res.status}`
  );
  const data = await res.json();
  assert.equal(data.error, "invalid_client");
});

// --------------------------------------------------------------------------
// TEST 4: Direct Access to Admin Management Endpoints Fails Without Session
// --------------------------------------------------------------------------
await runTest("DIR-4: Admin management endpoints strictly DENY unauthenticated curl", async () => {
  const endpoints = [
    { method: "GET", path: "/api/admin/clients" },
    { method: "POST", path: "/api/admin/clients", body: JSON.stringify({ name: "Hacked" }) },
    { method: "GET", path: "/api/admin/users" },
    { method: "GET", path: "/api/admin/stats" },
    { method: "GET", path: "/api/admin/logs" },
  ];

  for (const ep of endpoints) {
    const res = await app.request(ep.path, {
      method: ep.method,
      headers: getTestHeaders({ "User-Agent": "curl/8.5.0", Origin: "" }),
      body: ep.body,
    });
    assert.ok(
      res.status === 401 || res.status === 403,
      `Unauthenticated curl access to ${ep.method} ${ep.path} must return 401 or 403, got ${res.status}`
    );
  }
});

// --------------------------------------------------------------------------
// TEST 5: Forged Origin Rejection on Admin Endpoints
// --------------------------------------------------------------------------
await runTest("DIR-5: Admin endpoints strictly DENY requests with forged malicious Origin", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "POST",
    headers: getTestHeaders({
      "User-Agent": "curl/8.5.0",
      Origin: "https://evil-attacker.com",
      Referer: "https://evil-attacker.com/dashboard",
    }),
    body: JSON.stringify({ name: "Attacker Client" }),
  });
  assert.equal(res.status, 403, "Forged origin must be rejected with 403 CSRF");
});

// --------------------------------------------------------------------------
// TEST 6: Regular Authenticated User Cannot Access Admin Management Endpoints
// --------------------------------------------------------------------------
await runTest("DIR-6: Stolen regular user session DENIED on admin endpoints", async () => {
  const db = await getDb();
  const userEmail = `reguser_${crypto.randomBytes(4).toString("hex")}@example.com`;
  const userPass = "NormalUser@1234!";

  await authProvider.api.signUpEmail({
    body: { email: userEmail, password: userPass, name: "Normal User" },
  });

  const origin = process.env.FRONTEND_URL || "https://app.example.com";
  const loginRes = await app.request("/api/auth/sign-in/email", {
    method: "POST",
    headers: getTestHeaders({ Origin: origin }),
    body: JSON.stringify({ email: userEmail, password: userPass }),
  });
  assert.equal(loginRes.status, 200);
  const cookie = loginRes.headers.get("set-cookie") || "";

  // Regular user attempts to access /api/admin/clients (with gateway secret, reaching admin role check)
  const adminRes = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      Cookie: cookie,
      Origin: origin,
      "x-gateway-secret": process.env.INTERNAL_GATEWAY_SECRET || "",
    }),
  });
  assert.equal(adminRes.status, 403, "Regular user must receive 403 Forbidden on admin endpoints");
  const data = await adminRes.json();
  assert.equal(data.error, "Admin access required");
});

// --------------------------------------------------------------------------
// TEST 7: App Admin Endpoints Require Bearer Token and Reject Direct Curl
// --------------------------------------------------------------------------
await runTest("DIR-7: App Admin legacy endpoints return HTTP 410 Gone", async () => {
  const res = await app.request("/api/auth/app-admin/verify", {
    method: "POST",
    headers: getTestHeaders({ "User-Agent": "curl/8.5.0", Origin: "" }),
  });
  assert.equal(res.status, 410, "App admin legacy verify must return 410 Gone");
  const data = await res.json();
  assert.equal(data.error, "endpoint_retired");
});

// --------------------------------------------------------------------------
// TEST 8: Internal Dynamic Registration Endpoints Are Strictly Blocked
// --------------------------------------------------------------------------
await runTest("DIR-8: Internal dynamic client registration endpoints return 403 to all callers", async () => {
  const internalRoutes = [
    { method: "POST", path: "/api/auth/oauth2/register" },
    { method: "POST", path: "/api/auth/oauth2/create-client" },
    { method: "POST", path: "/api/auth/oauth2/update-client" },
    { method: "POST", path: "/api/auth/oauth2/delete-client" },
    { method: "GET", path: "/api/auth/oauth2/get-client" },
    { method: "GET", path: "/api/auth/oauth2/get-clients" },
    { method: "POST", path: "/api/auth/oauth2/client/rotate-secret" },
  ];

  for (const route of internalRoutes) {
    const res = await app.request(route.path, {
      method: route.method,
      headers: getTestHeaders({ "User-Agent": "curl/8.5.0" }),
      body: route.method === "POST" ? "{}" : undefined,
    });
    assert.equal(res.status, 403, `${route.method} ${route.path} must return 403 forbidden`);
  }
});

// --------------------------------------------------------------------------
// TEST 9: Forged Client Identity Headers Cannot Bypass Security
// --------------------------------------------------------------------------
await runTest("DIR-9: Forged headers (X-Forwarded-For, Sec-Fetch-Site, User-Agent) cannot bypass auth", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      "X-Forwarded-For": "127.0.0.1",
      "X-Real-IP": "127.0.0.1",
      "Sec-Fetch-Site": "same-origin",
      "User-Agent": "Mozilla/5.0 (Internal Healthcheck)",
      "x-gateway-secret": process.env.INTERNAL_GATEWAY_SECRET || "",
    }),
  });
  assert.equal(res.status, 401, "Spoofed loopback headers must not bypass admin authentication");
});

// --------------------------------------------------------------------------
// TEST 10: Gateway Secret Enforcement on Internal Boundary
// --------------------------------------------------------------------------
await runTest("DIR-10: Gateway secret enforces server-to-server boundary when configured", async () => {
  const secret = "test-internal-gateway-secret-32-chars!!";
  const originalSecret = process.env.INTERNAL_GATEWAY_SECRET;
  // Temporarily set gateway secret in config
  process.env.INTERNAL_GATEWAY_SECRET = secret;

  try {
    // Request without gateway secret -> 403 Forbidden
    const deniedRes = await app.request("/api/admin/clients", {
      method: "GET",
      headers: getTestHeaders({ "x-gateway-secret": "" }),
    });
    assert.equal(deniedRes.status, 403, "Request without gateway secret must be rejected with 403");

    // Request with invalid gateway secret -> 403 Forbidden
    const invalidSecretRes = await app.request("/api/admin/clients", {
      method: "GET",
      headers: getTestHeaders({ "x-gateway-secret": "wrong-secret-value" }),
    });
    assert.equal(invalidSecretRes.status, 403, "Request with wrong gateway secret must be rejected with 403");
  } finally {
    if (originalSecret !== undefined) {
      process.env.INTERNAL_GATEWAY_SECRET = originalSecret;
    } else {
      delete process.env.INTERNAL_GATEWAY_SECRET;
    }
  }
});

// --------------------------------------------------------------------------
// TEST 11-15: GATEWAY-1 through GATEWAY-5 (Conjunctive Gateway Trust Matrix)
// --------------------------------------------------------------------------
const db = await getDb();
const superAdminEmail = `gw_super_${crypto.randomBytes(4).toString("hex")}@example.com`;
const superAdminPass = "SuperAdmin@1234!";
await authProvider.api.signUpEmail({
  body: { email: superAdminEmail, password: superAdminPass, name: "Gateway Super Admin" },
});
await db.collection("user").updateOne({ email: superAdminEmail }, { $set: { role: "admin", scopedClientId: null, emailVerified: true } });

const superCookie = await enrollAndLoginAdminMfa(app, superAdminEmail, superAdminPass, (extra) =>
  getTestHeaders({ Origin: process.env.FRONTEND_URL || "https://app.example.com", ...extra })
);

const scopedAdminEmail = `gw_scoped_${crypto.randomBytes(4).toString("hex")}@example.com`;
const scopedAdminPass = "ScopedAdmin@1234!";
const tenantA = `gw_app_a_${crypto.randomBytes(4).toString("hex")}`;
const tenantB = `gw_app_b_${crypto.randomBytes(4).toString("hex")}`;

await Promise.all([
  db.collection("oauthClient").insertOne({
    clientId: tenantA,
    name: "Gateway App A",
    redirectUris: ["https://app-a.example.com/cb"],
    allowedOrigins: ["https://app-a.example.com"],
    isDev: false,
    createdAt: new Date(),
    updatedAt: new Date(),
  }),
  db.collection("oauthClient").insertOne({
    clientId: tenantB,
    name: "Gateway App B",
    redirectUris: ["https://app-b.example.com/cb"],
    allowedOrigins: ["https://app-b.example.com"],
    isDev: false,
    createdAt: new Date(),
    updatedAt: new Date(),
  }),
]);

await authProvider.api.signUpEmail({
  body: { email: scopedAdminEmail, password: scopedAdminPass, name: "Gateway Scoped Admin" },
});
await db.collection("user").updateOne({ email: scopedAdminEmail }, { $set: { role: "admin", scopedClientId: tenantA, emailVerified: true } });

const scopedCookie = await enrollAndLoginAdminMfa(app, scopedAdminEmail, scopedAdminPass, (extra) =>
  getTestHeaders({ Origin: process.env.FRONTEND_URL || "https://app.example.com", ...extra })
);

const normalUserEmail = `gw_user_${crypto.randomBytes(4).toString("hex")}@example.com`;
const normalUserPass = "NormalUser@1234!";
await authProvider.api.signUpEmail({
  body: { email: normalUserEmail, password: normalUserPass, name: "Gateway Normal User" },
});
const normalLoginRes = await app.request("/api/auth/sign-in/email", {
  method: "POST",
  headers: getTestHeaders({ Origin: process.env.FRONTEND_URL || "https://app.example.com" }),
  body: JSON.stringify({ email: normalUserEmail, password: normalUserPass }),
});
assert.equal(normalLoginRes.status, 200);
const normalCookie = normalLoginRes.headers.get("set-cookie") || "";

const trustedGatewaySecret = process.env.INTERNAL_GATEWAY_SECRET || "g".repeat(32);

await runTest("GATEWAY-1: Direct Lambda URL + Valid Admin Session + No Gateway Secret => DENIED (403)", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      Cookie: superCookie,
      Origin: process.env.FRONTEND_URL || "https://app.example.com",
      "x-gateway-secret": "",
    }),
  });
  assert.equal(res.status, 403, "Direct access with admin session but no gateway secret must return 403");
  const data = await res.json();
  assert.equal(data.error, "forbidden");
});

await runTest("GATEWAY-2: Direct Lambda URL + Gateway Secret Only + No User Session => DENIED (401)", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      "x-gateway-secret": trustedGatewaySecret,
      Cookie: "",
    }),
  });
  assert.equal(res.status, 401, "Gateway secret without admin session must return 401");
  const data = await res.json();
  assert.equal(data.error, "Authentication required");
});

await runTest("GATEWAY-3: Gateway Secret + Valid Super Admin Session => ALLOWED (200)", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      Cookie: superCookie,
      Origin: process.env.FRONTEND_URL || "https://app.example.com",
      "x-gateway-secret": trustedGatewaySecret,
    }),
  });
  assert.equal(res.status, 200, "Valid gateway secret and super admin session must be allowed (200)");
  const data = await res.json();
  assert.ok(Array.isArray(data), "Must return array of clients");
});

await runTest("GATEWAY-4: Forged x-gateway-secret from untrusted client => DENIED (403)", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      Cookie: superCookie,
      Origin: process.env.FRONTEND_URL || "https://app.example.com",
      "x-gateway-secret": "forged_untrusted_gateway_secret_value_attempting_bypass",
    }),
  });
  assert.equal(res.status, 403, "Forged gateway secret must return 403 forbidden");
  const data = await res.json();
  assert.equal(data.error, "forbidden");
});

await runTest("GATEWAY-5: Valid Scoped-Admin Session + Valid Gateway + Target Other Client => DENIED (403)", async () => {
  const res = await app.request(`/api/admin/clients/${tenantB}`, {
    method: "GET",
    headers: getTestHeaders({
      Cookie: scopedCookie,
      Origin: process.env.FRONTEND_URL || "https://app.example.com",
      "x-gateway-secret": trustedGatewaySecret,
    }),
  });
  assert.equal(res.status, 403, "Scoped admin targeting other client must return 403 forbidden");
  const data = await res.json();
  assert.equal(data.error, "forbidden");
});

await runTest("GATEWAY-6: Gateway Secret + Normal User Session => DENIED (403)", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      Cookie: normalCookie,
      Origin: process.env.FRONTEND_URL || "https://app.example.com",
      "x-gateway-secret": trustedGatewaySecret,
    }),
  });
  assert.equal(res.status, 403, "Gateway secret with normal user session must return 403 forbidden");
});

await runTest("GATEWAY-7: Unconfigured Gateway Secret on Server => FAILS CLOSED (403)", async () => {
  const orig = process.env.INTERNAL_GATEWAY_SECRET;
  try {
    process.env.INTERNAL_GATEWAY_SECRET = "";
    const res = await app.request("/api/admin/clients", {
      method: "GET",
      headers: getTestHeaders({
        Cookie: superCookie,
        Origin: process.env.FRONTEND_URL || "https://app.example.com",
        "x-gateway-secret": trustedGatewaySecret,
      }),
    });
    assert.equal(res.status, 403, "Unconfigured gateway secret on server must fail closed with 403");
  } finally {
    if (orig !== undefined) {
      process.env.INTERNAL_GATEWAY_SECRET = orig;
    }
  }
});

await runTest("GATEWAY-8: x-internal-secret alone (deprecated secondary header) => STRICTLY REJECTED (403)", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      Cookie: superCookie,
      Origin: process.env.FRONTEND_URL || "https://app.example.com",
      "x-gateway-secret": "",
      "x-internal-secret": trustedGatewaySecret,
    }),
  });
  assert.equal(res.status, 403, "x-internal-secret alone must be rejected with 403 forbidden");
  const data = await res.json();
  assert.equal(data.error, "forbidden");
});

await runTest("GATEWAY-9: Server configured with short/malformed secret (< 32 chars) => FAILS CLOSED (403)", async () => {
  const orig = process.env.INTERNAL_GATEWAY_SECRET;
  try {
    process.env.INTERNAL_GATEWAY_SECRET = "short_secret_only_20ch";
    const res = await app.request("/api/admin/clients", {
      method: "GET",
      headers: getTestHeaders({
        Cookie: superCookie,
        Origin: process.env.FRONTEND_URL || "https://app.example.com",
        "x-gateway-secret": "short_secret_only_20ch",
      }),
    });
    assert.equal(res.status, 403, "Server with <32 char secret must fail closed with 403");
  } finally {
    if (orig !== undefined) {
      process.env.INTERNAL_GATEWAY_SECRET = orig;
    }
  }
});

await runTest("GATEWAY-10: Client presenting malformed/short x-gateway-secret (< 32 chars) => DENIED (403)", async () => {
  const res = await app.request("/api/admin/clients", {
    method: "GET",
    headers: getTestHeaders({
      Cookie: superCookie,
      Origin: process.env.FRONTEND_URL || "https://app.example.com",
      "x-gateway-secret": "short_secret_123",
    }),
  });
  assert.equal(res.status, 403, "Client short secret must return 403 forbidden");
  const data = await res.json();
  assert.equal(data.error, "forbidden");
});

console.log(`  DIRECT BACKEND SUITE RESULTS: ${passed} PASSED, ${failed} FAILED`);
console.log("================================================================");
await suite.cleanup();
process.exit(failed > 0 ? 1 : 0);
