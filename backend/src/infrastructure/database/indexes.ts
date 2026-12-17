import { getDb } from "./mongo";
import { selfHealAppAdmins } from "../../modules/admin/access/admin-sync";

const identityIndexCache = new WeakMap<object, Promise<void>>();

export async function ensureIdentityCollectionIndexes(db: Awaited<ReturnType<typeof getDb>>): Promise<void> {
  const existing = identityIndexCache.get(db as unknown as object);
  if (existing) return existing;
  const promise = ensureIdentityCollectionIndexesImpl(db).catch((err) => {
    identityIndexCache.delete(db as unknown as object);
    throw err;
  });
  identityIndexCache.set(db as unknown as object, promise);
  return promise;
}

async function ensureIdentityCollectionIndexesImpl(db: Awaited<ReturnType<typeof getDb>>): Promise<void> {
  const cols = [
    "user",
    "account",
    "session",
    "registration_intents",
    "identity_lookup",
    "identity_profiles",
    "identity_outbox",
    "auth_events",
    "browser_session_sets",
    "identity_contexts",
    "app_invitations",
    "totp_used_steps",
    "export_jobs",
    "deletion_jobs",
    "deletion_ledger",
    "account_key_bindings",
    "webauthn_credentials",
    "trusted_devices",
    "webauthn_challenges",
    "device_step_up_challenges",
    "mail_outbox",
    "mail_suppressions",
  ];
  await Promise.all(cols.map((col) => db.createCollection(col).catch(() => {})));
  const safeCreate = async (col: string, spec: any, options?: any) => {
    try {
      await db.collection(col).createIndex(spec, options);
    } catch (err: any) {
      if (err?.code !== 85 && err?.codeName !== "IndexOptionsConflict" && err?.code !== 86) {
        console.warn(`[INDEX] Warning creating index on ${col}:`, err?.message || err);
      }
    }
  };
  const ensureStrictUniqueIndex = async (col: string, spec: Record<string, 1 | -1>, options?: any) => {
    await db.collection(col).createIndex(spec, { ...options, unique: true });
    const existing = await db.collection(col).indexes();
    const specEntries = Object.entries(spec);
    const matched = existing.find((idx: any) => {
      if (!idx.unique || !idx.key) return false;
      const idxEntries = Object.entries(idx.key);
      return idxEntries.length === specEntries.length && specEntries.every(([k, v], i) => idxEntries[i]?.[0] === k && idxEntries[i]?.[1] === v);
    });
    if (!matched) {
      throw new Error(`Mandatory unique security index missing on ${col}: ${JSON.stringify(spec)}`);
    }
  };
  await Promise.all([
    safeCreate("user", { email: 1 }),
    safeCreate("user", { usernameLookup: 1 }, { unique: true, partialFilterExpression: { usernameLookup: { $type: "string" } } }),
    safeCreate("account", { userId: 1 }),
    safeCreate("registration_intents", { intentId: 1 }, { unique: true }),
    safeCreate("registration_intents", { completeIdempotencyKey: 1 }, { unique: true, partialFilterExpression: { completeIdempotencyKey: { $type: "string" } } }),
    safeCreate("identity_lookup", { kind: 1, keyVersion: 1, keyedLookup: 1 }, { unique: true }),
    safeCreate("identity_lookup", { userId: 1 }),
    safeCreate("identity_profiles", { userId: 1 }, { unique: true }),
    safeCreate("identity_outbox", { eventId: 1 }, { unique: true }),
    safeCreate("identity_outbox", { status: 1, createdAt: 1 }),
    safeCreate("browser_session_sets", { handleDigest: 1 }, { unique: true }),
    safeCreate("browser_session_sets", { setId: 1 }, { unique: true }),
    safeCreate("browser_session_sets", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    safeCreate("browser_session_sets", { "entries.entryId": 1 }),
    safeCreate("browser_session_sets", { "entries.userId": 1 }),
    safeCreate("identity_contexts", { contextDigest: 1 }, { unique: true }),
    safeCreate("identity_contexts", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    safeCreate("identity_contexts", { setId: 1, entryId: 1 }),
    safeCreate("app_invitations", { inviteId: 1 }, { unique: true }),
    safeCreate("app_invitations", { tokenDigest: 1 }, { unique: true }),
    safeCreate("app_invitations", { clientId: 1, status: 1 }),
    safeCreate("app_invitations", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    safeCreate("totp_used_steps", { userId: 1, step: 1, secretDigest: 1 }, { unique: true }),
    safeCreate("totp_used_steps", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    safeCreate("export_jobs", { jobId: 1 }, { unique: true }),
    safeCreate("export_jobs", { ownerUserId: 1, idempotencyKey: 1 }, { unique: true, partialFilterExpression: { idempotencyKey: { $type: "string" } } }),
    safeCreate("export_jobs", { ownerUserId: 1, status: 1, createdAt: -1 }),
    safeCreate("export_jobs", { status: 1, nextAttemptAt: 1, expiresAt: 1 }),
    safeCreate("export_jobs", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    safeCreate("deletion_jobs", { operationId: 1 }, { unique: true }),
    safeCreate("deletion_jobs", { userId: 1 }, { unique: true }),
    safeCreate("deletion_jobs", { receiptDigest: 1 }, { unique: true }),
    safeCreate("deletion_ledger", { userId: 1 }, { unique: true }),
    safeCreate("deletion_ledger", { operationId: 1 }, { unique: true }),
    ensureStrictUniqueIndex("webauthn_credentials", { credentialId: 1 }),
    safeCreate("webauthn_credentials", { userId: 1, status: 1 }),
    ensureStrictUniqueIndex("trusted_devices", { userId: 1, deviceKeyDigest: 1 }),
    ensureStrictUniqueIndex("totp_used_steps", { userId: 1, step: 1, secretDigest: 1 }),
    ensureStrictUniqueIndex("deletion_ledger", { userId: 1 }),
    ensureStrictUniqueIndex("account_key_bindings", { accountId: 1 }),
    ensureStrictUniqueIndex("account_key_bindings", { keyRef: 1 }),
    ensureStrictUniqueIndex("registration_intents", { intentId: 1 }),
    ensureStrictUniqueIndex("identity_lookup", { kind: 1, keyVersion: 1, keyedLookup: 1 }),
    safeCreate("webauthn_challenges", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    safeCreate("device_step_up_challenges", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    ensureStrictUniqueIndex("mail_outbox", { jobId: 1 }),
    safeCreate("mail_outbox", { status: 1, nextAttemptAt: 1 }),
    safeCreate("mail_outbox", { intentId: 1, generation: 1 }),
    safeCreate("mail_suppressions", { emailLookup: 1, active: 1 }),
  ]);
  await db.collection("totp_used_steps").dropIndex("userId_1_step_1_purpose_1").catch(() => {});
  await db.collection("totp_used_steps").dropIndex("userId_1_step_1").catch(() => {});
}

let indexPromise: Promise<void> | null = null;

export async function ensureTtlIndexes(): Promise<void> {
  indexPromise ??= (async () => {
    const db = await getDb();
    await ensureIdentityCollectionIndexes(db);

    const safeIndex = async (col: string, spec: any, options?: any) => {
      try {
        await db.collection(col).createIndex(spec, options);
      } catch (err: any) {
        // Code 85: IndexOptionsConflict / IndexKeySpecsConflict - ignore if already exists
        if (err?.code !== 85 && err?.codeName !== "IndexOptionsConflict" && err?.code !== 86) {
          console.warn(`[INDEX] Warning creating index on ${col}:`, err?.message || err);
        }
      }
    };

    await Promise.all([
      safeIndex("rate_limits", { createdAt: 1 }, { expireAfterSeconds: 60 }),
      safeIndex("origin_cache", { cachedAt: 1 }, { expireAfterSeconds: 300 }),
      safeIndex("oauth_token_families", { familyId: 1 }, { unique: true }),
      safeIndex("oauth_token_families", { activeTokenHash: 1 }),
      safeIndex("oauth_token_families", { consumedTokenHashes: 1 }),
      safeIndex("oauth_token_families", { clientId: 1, activeTokenHash: 1 }),
      safeIndex("oauthClient", { clientId: 1 }),
      safeIndex("oauthRefreshToken", { token: 1 }),
      safeIndex("oauthAccessToken", { token: 1 }),
      safeIndex("oauthAuthorizationCode", { code: 1 }),
      safeIndex("oauthAuthorizationCode", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
      safeIndex("admin_audit", { timestamp: -1 }),
      safeIndex("admin_audit", { eventId: 1 }, { unique: true, sparse: true }),
      safeIndex("audit_outbox", { eventId: 1 }, { unique: true }),
      safeIndex("audit_outbox", { status: 1, nextAttemptAt: 1, leaseExpiry: 1 }),
      safeIndex("audit_archive_manifests", { batchId: 1 }, { unique: true }),
      safeIndex("audit_archive_manifests", { minTimestamp: 1, maxTimestamp: 1 }),
      safeIndex("audit_archive_manifests", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
      safeIndex("auth_failure_counters", { userId: 1 }, { unique: true }),
      safeIndex("auth_failure_counters", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
      safeIndex("auth_events", { timestamp: 1 }, { expireAfterSeconds: 90 * 24 * 3600 }),
      safeIndex("auth_events", { eventId: 1 }, { unique: true, sparse: true }),
      safeIndex("auth_events", { eventType: 1, timestamp: -1 }),
      safeIndex("auth_events", { outcome: 1, timestamp: -1 }),
      safeIndex("auth_events", { clientId: 1, timestamp: -1 }),
      safeIndex("auth_events", { userId: 1, timestamp: -1 }),
      safeIndex("auth_events", { userId: 1, outcome: 1, timestamp: -1 }),
      safeIndex("auth_events", { sessionId: 1, timestamp: -1 }),
      safeIndex("user_app_registrations", { clientId: 1, userId: 1 }, { unique: true }),
      safeIndex("oauthClient", { allowedOrigins: 1, disabled: 1 }),
      safeIndex("oauthClient", { allowed_origins: 1, disabled: 1 }),
      safeIndex("oauthClient", { redirectUris: 1, disabled: 1 }),
      safeIndex("oauthClient", { redirect_uris: 1, disabled: 1 }),
      safeIndex("user", { email: 1 }),
      safeIndex("session", { token: 1 }),
      safeIndex("session", { userId: 1 }),
      safeIndex("session", { createdAt: -1 }),
      safeIndex("oauth_transactions", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
      safeIndex("oauth_transactions", { transactionId: 1 }, { unique: true }),
      safeIndex("oauth_transactions", { state: 1 }),
      safeIndex("registration_intents", { intentId: 1 }, { unique: true }),
      safeIndex("registration_intents", { emailLookup: 1, status: 1 }),
      safeIndex("registration_intents", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
      safeIndex("mail_outbox", { jobId: 1 }, { unique: true }),
      safeIndex("mail_outbox", { idempotencyKey: 1 }, { unique: true, sparse: true }),
      safeIndex("mail_outbox", { status: 1, nextAttemptAt: 1, deadline: 1 }),
      safeIndex("mail_outbox", { intentId: 1, generation: 1 }),
      safeIndex("mail_budgets", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
      safeIndex("mail_suppressions", { emailLookup: 1 }, { unique: true }),
      safeIndex("mail_callback_events", { eventId: 1 }, { unique: true }),
      safeIndex("mail_callback_events", { expiresAt: 1 }, { expireAfterSeconds: 0 }),
    ]);

    // Automatically synchronize app administrators into centralized user & account collections
    try {
      await selfHealAppAdmins(db);
    } catch (healErr: any) {
      console.warn("[INDEX] Warning during self-healing app_admins sync:", healErr?.message || healErr);
    }
  })();

  return indexPromise;
}

/**
 * Safely removes redundant auth_events indexes (e.g. timestamp_-1 superseded by TTL timestamp_1)
 * only after confirming the replacement indexes exist.
 */
export async function dropRedundantAuthEventIndexes(database: any): Promise<string[]> {
  const col = database.collection("auth_events");
  const existing = await col.indexes();
  const names = new Set<string>(existing.map((idx: any) => String(idx.name)));
  const dropped: string[] = [];

  if (names.has("timestamp_-1") && names.has("timestamp_1")) {
    await col.dropIndex("timestamp_-1");
    dropped.push("timestamp_-1");
  }
  return dropped;
}
