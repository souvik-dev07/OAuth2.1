import assert from "node:assert/strict";
import crypto from "node:crypto";

process.env.NODE_ENV = "test";
process.env.MONGO_URI = "mongodb://127.0.0.1:27017/swyra_p12d_test";
process.env.BETTER_AUTH_SECRET = "p12d-test-secret-01234567890123456789";
process.env.BETTER_AUTH_URL = "http://localhost:5174";
process.env.FRONTEND_URL = "http://localhost:5174";

const { MongoAccountKeyProvider } = await import(
  "../../src/modules/identity/accounts/mongo-account-key-provider"
);
const { sealProtectedField, openProtectedField } = await import(
  "../../src/modules/identity/profile/protected-envelope"
);
const { MongoProfileCollection, readProtectedProfile } = await import(
  "../../src/modules/identity/profile/protected-profile-store"
);

class FakeCol {
  readonly docs = new Map<string, any>();
  async findOne(filter: Record<string, unknown>) {
    const key = String(filter._id ?? filter.userId);
    const d = this.docs.get(key);
    return d ? structuredClone(d) : null;
  }
  async insertOne(doc: any) {
    this.docs.set(String(doc._id), structuredClone(doc));
  }
  async updateOne(filter: Record<string, unknown>, update: any) {
    const key = String(filter.userId);
    this.docs.set(key, structuredClone(update.$set));
  }
  async findOneAndUpdate() {
    return null;
  }
}

const keyCol = new FakeCol();
const profileCol = new FakeCol();
const fakeDb = {
  collection: (name: string) => (name === "identity_profiles" ? profileCol : keyCol),
};

const provider = new MongoAccountKeyProvider({
  masterSecret: crypto.randomBytes(32).toString("base64url"),
  collection: keyCol,
});
const store = new MongoProfileCollection(fakeDb);

const nameEnv = await sealProtectedField({
  provider,
  accountId: "u-1",
  collection: "identity_profiles",
  recordId: "u-1",
  fieldPurpose: "profile.name",
  plaintext: "Alice",
});
const emailEnv = await sealProtectedField({
  provider,
  accountId: "u-1",
  collection: "identity_profiles",
  recordId: "u-1",
  fieldPurpose: "profile.email",
  plaintext: "alice@example.com",
});

// 1. Canonical object form
await profileCol.updateOne({ userId: "u-1" }, { $set: { userId: "u-1", schemaVersion: 1, keyVersion: 1, nameEnvelope: nameEnv, emailEnvelope: emailEnv, updatedAt: new Date().toISOString() } });
let res = await readProtectedProfile({ store, provider, accountId: "u-1", migrationMode: "compat", legacyUserDoc: { name: "FALLBACK", email: "fb@example.com" } });
assert.equal(res.source, "protected");
assert.equal(res.name, "Alice");
assert.equal(res.email, "alice@example.com");

// 2. Single-JSON-encoded string form (Better Auth supportsJSON=false)
await profileCol.updateOne({ userId: "u-1" }, { $set: { userId: "u-1", schemaVersion: 1, keyVersion: 1, nameEnvelope: JSON.stringify(nameEnv), emailEnvelope: JSON.stringify(emailEnv), updatedAt: new Date().toISOString() } });
res = await readProtectedProfile({ store, provider, accountId: "u-1", migrationMode: "compat" });
assert.equal(res.name, "Alice");
assert.equal(res.email, "alice@example.com");

// 3. Double-JSON-encoded string form
await profileCol.updateOne({ userId: "u-1" }, { $set: { userId: "u-1", schemaVersion: 1, keyVersion: 1, nameEnvelope: JSON.stringify(JSON.stringify(nameEnv)), emailEnvelope: JSON.stringify(JSON.stringify(emailEnv)), updatedAt: new Date().toISOString() } });
res = await readProtectedProfile({ store, provider, accountId: "u-1", migrationMode: "compat" });
assert.equal(res.name, "Alice");
assert.equal(res.email, "alice@example.com");

// 4. Malformed envelope MUST fail closed and NEVER fall back to plaintext
await profileCol.updateOne({ userId: "u-1" }, { $set: { userId: "u-1", schemaVersion: 1, keyVersion: 1, nameEnvelope: { alg: "AES-256-GCM", keyRef: nameEnv.keyRef }, emailEnvelope: emailEnv, updatedAt: new Date().toISOString() } });
await assert.rejects(
  () => readProtectedProfile({ store, provider, accountId: "u-1", migrationMode: "compat", legacyUserDoc: { name: "MUST_NOT_USE", email: "no@example.com" } }),
  (err: any) => err.code === "invalid_envelope",
);

// 5. Tampered ciphertext MUST fail with decrypt_failed
const tampered = { ...nameEnv, ciphertext: Buffer.from("tampered").toString("base64url") };
await assert.rejects(
  () => openProtectedField({ provider, accountId: "u-1", collection: "identity_profiles", recordId: "u-1", fieldPurpose: "profile.name", envelope: tampered }),
  (err: any) => err.code === "decrypt_failed",
);

// 6. Better Auth adapter serialized null ("null" string) is treated as genuinely unencrypted, never malformed
await profileCol.updateOne({ userId: "u-null" }, { $set: { userId: "u-null", schemaVersion: 1, keyVersion: 1, nameEnvelope: "null", emailEnvelope: "null", updatedAt: new Date().toISOString() } });
const nullRes = await readProtectedProfile({ store, provider, accountId: "u-null", migrationMode: "compat", legacyUserDoc: { name: "Unencrypted", email: "plain@example.com" } });
assert.equal(nullRes.source, "legacy_plaintext");
assert.equal(nullRes.name, "Unencrypted");
assert.equal(nullRes.email, "plain@example.com");

// 7. Partial record (one "null", one invalid object) MUST still fail closed
await profileCol.updateOne({ userId: "u-partial" }, { $set: { userId: "u-partial", schemaVersion: 1, keyVersion: 1, nameEnvelope: "null", emailEnvelope: { alg: "AES-256-GCM" }, updatedAt: new Date().toISOString() } });
await assert.rejects(
  () => readProtectedProfile({ store, provider, accountId: "u-partial", migrationMode: "compat", legacyUserDoc: { name: "NO", email: "no@example.com" } }),
  (err: any) => err.code === "invalid_envelope",
);

// 8. Partial record with missing nameEnvelope (undefined) + valid emailEnvelope MUST fail closed
await profileCol.updateOne({ userId: "u-missing-name" }, { $set: { userId: "u-missing-name", schemaVersion: 1, keyVersion: 1, emailEnvelope: emailEnv, updatedAt: new Date().toISOString() } });
await assert.rejects(
  () => readProtectedProfile({ store, provider, accountId: "u-missing-name", migrationMode: "compat", legacyUserDoc: { name: "NO", email: "no@example.com" } }),
  (err: any) => err.code === "invalid_envelope",
);

// 9. Existing keyRef with both envelopes null MUST fail closed (never classified as legacy)
await profileCol.updateOne({ userId: "u-keyref-only" }, { $set: { userId: "u-keyref-only", schemaVersion: 1, keyVersion: 1, keyRef: nameEnv.keyRef, nameEnvelope: "null", emailEnvelope: "null", updatedAt: new Date().toISOString() } });
await assert.rejects(
  () => readProtectedProfile({ store, provider, accountId: "u-keyref-only", migrationMode: "compat", legacyUserDoc: { name: "NO", email: "no@example.com" } }),
  (err: any) => err.code === "invalid_envelope",
);

// 10. Missing profile with compat mode reads legacy plaintext safely
const legacy = await readProtectedProfile({ store, provider, accountId: "u-legacy", migrationMode: "compat", legacyUserDoc: { name: "Legacy", email: "legacy@example.com" } });
assert.equal(legacy.source, "legacy_plaintext");
assert.equal(legacy.name, "Legacy");

console.log("p12d-envelope-serialization passed");
