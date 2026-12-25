import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

process.env.NODE_ENV = "test";
process.env.MONGO_URI = "mongodb://127.0.0.1:27017/swyra_p12_test";
process.env.BETTER_AUTH_SECRET = "p12-test-secret-01234567890123456789";
process.env.BETTER_AUTH_URL = "http://localhost:5174";
process.env.FRONTEND_URL = "http://localhost:5174";

const { diagnoseAccountKeyProvider, resolveAccountKeyProviderKind } = await import(
  "../../src/modules/identity/accounts/key-provider-factory"
);
const { OpenBaoAccountKeyProvider } = await import(
  "../../src/modules/identity/accounts/openbao-account-key-provider"
);
const { envSchema } = await import("../../src/config/schema");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

// 1. Account key provider diagnostics
function withEnv(overrides: Record<string, string | undefined>, fn: () => void) {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(overrides)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

withEnv({ ACCOUNT_KEY_PROVIDER: "auto", OPENBAO_ADDR: undefined, OPENBAO_TOKEN: undefined }, () => {
  const d = diagnoseAccountKeyProvider();
  assert.equal(d.state, "disabled");
  assert.equal(resolveAccountKeyProviderKind(), "disabled");
});

withEnv({ ACCOUNT_KEY_PROVIDER: "auto", OPENBAO_ADDR: "http://127.0.0.1:8200", OPENBAO_TOKEN: undefined }, () => {
  const d = diagnoseAccountKeyProvider();
  assert.equal(d.state, "incomplete");
  assert.throws(() => resolveAccountKeyProviderKind(), /incomplete/i);
});

withEnv({ ACCOUNT_KEY_PROVIDER: "openbao", OPENBAO_ADDR: "http://127.0.0.1:8200", OPENBAO_TOKEN: "tok" }, () => {
  const d = diagnoseAccountKeyProvider();
  assert.equal(d.state, "active");
  assert.equal(resolveAccountKeyProviderKind(), "openbao");
});

withEnv({ ACCOUNT_KEY_PROVIDER: "in_memory", NODE_ENV: "production" }, () => {
  const d = diagnoseAccountKeyProvider();
  assert.equal(d.state, "disallowed_in_production");
  assert.throws(() => resolveAccountKeyProviderKind(), /disallowed/i);
});

// 2. OpenBao sealed / unauthorized / unreachable diagnostics (no live server required)
const origFetch = globalThis.fetch;
try {
  const provider = new OpenBaoAccountKeyProvider({
    address: "http://127.0.0.1:8200",
    token: "secret-should-not-leak",
    timeoutMs: 500,
  });

  const acctKeyRef = `openbao:v1:swyra-acct-${crypto.createHash("sha256").update("acct-1", "utf8").digest("hex").slice(0, 32)}`;

  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ errors: ["Vault is sealed"] }), {
      status: 503,
      headers: { "content-type": "application/json" },
    })) as typeof fetch;

  await assert.rejects(
    () => provider.getKeyState("acct-1", acctKeyRef),
    (err: any) => err.code === "provider_outage" && /sealed/i.test(err.message) && !err.message.includes("secret-should-not-leak"),
  );

  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ errors: ["permission denied"] }), {
      status: 403,
      headers: { "content-type": "application/json" },
    })) as typeof fetch;

  await assert.rejects(
    () => provider.getKeyState("acct-1", acctKeyRef),
    (err: any) => err.code === "provider_outage" && /unauthorized/i.test(err.message) && !err.message.includes("secret-should-not-leak"),
  );

  globalThis.fetch = (async () => {
    throw new TypeError("fetch failed");
  }) as typeof fetch;

  await assert.rejects(
    () => provider.getKeyState("acct-1", acctKeyRef),
    (err: any) => err.code === "provider_outage" && /unavailable/i.test(err.message),
  );
} finally {
  globalThis.fetch = origFetch;
}

// 3. Authoritative env schema rejects half-configured Google OAuth and prod in_memory
const halfGoogle = envSchema.safeParse({
  NODE_ENV: "development",
  MONGO_URI: "mongodb://127.0.0.1:27017/dev",
  BETTER_AUTH_SECRET: "d".repeat(32),
  BETTER_AUTH_URL: "http://localhost:5174",
  FRONTEND_URL: "http://localhost:5174",
  GOOGLE_CLIENT_ID: "only-id",
});
assert.equal(halfGoogle.success, false, "Half-configured Google OAuth must fail schema validation");

const prodInMem = envSchema.safeParse({
  NODE_ENV: "production",
  MONGO_URI: "mongodb://127.0.0.1:27017/prod",
  BETTER_AUTH_SECRET: "p".repeat(32),
  BETTER_AUTH_URL: "https://auth.example.com",
  FRONTEND_URL: "https://auth.example.com",
  INTERNAL_GATEWAY_SECRET: "g".repeat(32),
  ACCOUNT_KEY_PROVIDER: "in_memory",
});
assert.equal(prodInMem.success, false, "Production in_memory key provider must fail schema validation");

// 4. Root and backend .env.example alignment check
const extractKeys = (file: string) =>
  fs
    .readFileSync(file, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => /^[A-Z_]+=/.test(l))
    .map((l) => l.split("=")[0])
    .sort();

const rootKeys = extractKeys(path.join(repoRoot, ".env.example"));
const backendKeys = extractKeys(path.join(repoRoot, "backend/.env.example"));
const missingInBackend = rootKeys.filter((k) => !backendKeys.includes(k));
assert.deepEqual(missingInBackend, ["ALLOW_DEV_CLIENTS_IN_PRODUCTION"], "Only ALLOW_DEV_CLIENTS_IN_PRODUCTION may differ between root and backend .env.example");

console.log("p12-config-and-key-provider passed");
