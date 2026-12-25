import assert from "node:assert/strict";
import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

process.env.NODE_ENV = "test";
process.env.MONGO_URI = "mongodb://127.0.0.1:27017/swyra_p12c_test";
process.env.BETTER_AUTH_SECRET = "p12c-test-secret-01234567890123456789";
process.env.BETTER_AUTH_URL = "http://localhost:5174";
process.env.FRONTEND_URL = "http://localhost:5174";

const { MongoAccountKeyProvider } = await import(
  "../../src/modules/identity/accounts/mongo-account-key-provider"
);
const { diagnoseAccountKeyProvider, resolveAccountKeyProviderKind } = await import(
  "../../src/modules/identity/accounts/key-provider-factory"
);
const { envSchema } = await import("../../src/config/schema");

// Minimal in-memory Mongo-like collection implementing conditional findOneAndUpdate.
class FakeAccountKeysCollection {
  readonly docs = new Map<string, any>();

  private matches(doc: any, filter: Record<string, unknown>): boolean {
    for (const [k, cond] of Object.entries(filter)) {
      if (cond && typeof cond === "object" && !Array.isArray(cond)) {
        const c = cond as Record<string, any>;
        if ("$in" in c && !c.$in.includes(doc[k])) return false;
        if ("$ne" in c && doc[k] === c.$ne) return false;
      } else if (doc[k] !== cond) {
        return false;
      }
    }
    return true;
  }

  async findOne(filter: Record<string, unknown>) {
    const doc = this.docs.get(String(filter._id));
    if (!doc || !this.matches(doc, filter)) return null;
    return structuredClone(doc);
  }

  async insertOne(doc: any) {
    if (this.docs.has(doc._id)) {
      const err: any = new Error("duplicate key");
      err.code = 11000;
      throw err;
    }
    this.docs.set(doc._id, structuredClone(doc));
  }

  async findOneAndUpdate(filter: Record<string, unknown>, update: Record<string, any>) {
    const doc = this.docs.get(String(filter._id));
    if (!doc || !this.matches(doc, filter)) return null;
    if (update.$set) {
      for (const [k, v] of Object.entries(update.$set)) {
        if (k.includes(".")) {
          const [parent, child] = k.split(".");
          doc[parent] = { ...(doc[parent] || {}), [child]: v };
        } else {
          doc[k] = v;
        }
      }
    }
    if (update.$unset) {
      for (const k of Object.keys(update.$unset)) delete doc[k];
    }
    if (update.$inc) {
      for (const [k, v] of Object.entries(update.$inc)) {
        doc[k] = (doc[k] || 0) + Number(v);
      }
    }
    this.docs.set(doc._id, structuredClone(doc));
    return { value: structuredClone(doc) };
  }
}

const masterSecret = crypto.randomBytes(32).toString("base64url");
const otherSecret = crypto.randomBytes(32).toString("base64url");
const col = new FakeAccountKeysCollection();

// 1. Wrap / unwrap round-trip & persistence across new provider instance (simulates restart / Lambda)
const p1 = new MongoAccountKeyProvider({ masterSecret, collection: col });
const dek = crypto.randomBytes(32);
const wrapped = await p1.wrapDataKey("user-a", dek);
assert.ok(wrapped.keyRef.startsWith("builtin:v1:"));
assert.equal(wrapped.state, "active");

const p2 = new MongoAccountKeyProvider({ masterSecret, collection: col });
const unwrapped = await p2.unwrapDataKey("user-a", wrapped.keyRef, wrapped.wrappedKey);
assert.deepEqual(unwrapped, dek, "Unwrapped DEK must match across fresh provider instances");

// 2. Wrong master secret fails closed
const wrongProvider = new MongoAccountKeyProvider({ masterSecret: otherSecret, collection: col });
await assert.rejects(
  () => wrongProvider.unwrapDataKey("user-a", wrapped.keyRef, wrapped.wrappedKey),
  (err: any) => err.code === "provider_outage",
);

// 3. Cross-account isolation
await assert.rejects(
  () => p2.unwrapDataKey("user-b", wrapped.keyRef, wrapped.wrappedKey),
  (err: any) => err.code === "cross_account_denied",
);

// 4. Versioned key rotation preserves readability of old envelopes
const rotated = await p2.rotateKey("user-a", wrapped.keyRef);
assert.equal(rotated.latestVersion, 2);
const oldStillReadable = await p2.unwrapDataKey("user-a", wrapped.keyRef, wrapped.wrappedKey);
assert.deepEqual(oldStillReadable, dek, "v1 wrapped key must remain readable after rotation to v2");
const wrappedV2 = await p2.wrapDataKey("user-a", dek);
assert.ok(wrappedV2.wrappedKey.startsWith("v2:"));
assert.deepEqual(await p2.unwrapDataKey("user-a", wrappedV2.keyRef, wrappedV2.wrappedKey), dek);

// 5. Denial fence blocks unwrap immediately
const denied = await p2.denyAccess("user-a", wrapped.keyRef, "suspended");
assert.equal(denied.state, "denied");
await assert.rejects(
  () => p2.unwrapDataKey("user-a", wrapped.keyRef, wrapped.wrappedKey),
  (err: any) => err.code === "key_denied",
);

// 6. Destruction is permanent, idempotent, unsets wrappedKeks, and cannot be downgraded to denied
const destroyed1 = await p2.scheduleDestruction("user-a", wrapped.keyRef);
assert.equal(destroyed1.state, "destroyed");
assert.equal(destroyed1.idempotent, false);
const destroyed2 = await p2.scheduleDestruction("user-a", wrapped.keyRef);
assert.equal(destroyed2.state, "destroyed");
assert.equal(destroyed2.idempotent, true);

await assert.rejects(
  () => p2.unwrapDataKey("user-a", wrapped.keyRef, wrapped.wrappedKey),
  (err: any) => err.code === "key_destroyed",
);
await assert.rejects(
  () => p2.denyAccess("user-a", wrapped.keyRef, "late_deny"),
  (err: any) => err.code === "key_destroyed",
);
await assert.rejects(
  () => p2.wrapDataKey("user-a", dek),
  (err: any) => err.code === "key_destroyed",
);

// 7. Auto selection picks builtin when ACCOUNT_KEY_MASTER_SECRET is set and OpenBao is unset
const prevProvider = process.env.ACCOUNT_KEY_PROVIDER;
const prevSecret = process.env.ACCOUNT_KEY_MASTER_SECRET;
const prevAddr = process.env.OPENBAO_ADDR;
const prevToken = process.env.OPENBAO_TOKEN;
try {
  process.env.ACCOUNT_KEY_PROVIDER = "auto";
  process.env.ACCOUNT_KEY_MASTER_SECRET = masterSecret;
  delete process.env.OPENBAO_ADDR;
  delete process.env.OPENBAO_TOKEN;
  assert.equal(diagnoseAccountKeyProvider().resolvedKind, "builtin");
  assert.equal(resolveAccountKeyProviderKind(), "builtin");
} finally {
  if (prevProvider === undefined) delete process.env.ACCOUNT_KEY_PROVIDER; else process.env.ACCOUNT_KEY_PROVIDER = prevProvider;
  if (prevSecret === undefined) delete process.env.ACCOUNT_KEY_MASTER_SECRET; else process.env.ACCOUNT_KEY_MASTER_SECRET = prevSecret;
  if (prevAddr === undefined) delete process.env.OPENBAO_ADDR; else process.env.OPENBAO_ADDR = prevAddr;
  if (prevToken === undefined) delete process.env.OPENBAO_TOKEN; else process.env.OPENBAO_TOKEN = prevToken;
}

// 8. envSchema rejects builtin without ACCOUNT_KEY_MASTER_SECRET
const missingSecret = envSchema.safeParse({
  NODE_ENV: "development",
  MONGO_URI: "mongodb://127.0.0.1:27017/dev",
  BETTER_AUTH_SECRET: "d".repeat(32),
  BETTER_AUTH_URL: "http://localhost:5174",
  FRONTEND_URL: "http://localhost:5174",
  ACCOUNT_KEY_PROVIDER: "builtin",
});
assert.equal(missingSecret.success, false, "ACCOUNT_KEY_PROVIDER=builtin without master secret must fail schema validation");

// 9. Micro-benchmark (in-process Node.js crypto + fake collection; excludes network RTT)
const benchCol = new FakeAccountKeysCollection();
const benchProvider = new MongoAccountKeyProvider({ masterSecret, collection: benchCol });
const benchDek = crypto.randomBytes(32);
const bWrap = await benchProvider.wrapDataKey("bench-user", benchDek);
const iterations = 200;
const t0 = performance.now();
for (let i = 0; i < iterations; i++) {
  await benchProvider.unwrapDataKey("bench-user", bWrap.keyRef, bWrap.wrappedKey);
}
const avgUnwrapMs = (performance.now() - t0) / iterations;

console.log(`p12c-builtin-account-key-provider passed (avg_unwrap_local_ms=${avgUnwrapMs.toFixed(3)}, n=${iterations})`);
