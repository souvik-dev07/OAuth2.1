import type { Context } from "hono";
import { getCookie } from "hono/cookie";
import { ObjectId } from "mongodb";
import { client, getDb } from "../../../infrastructure/database/mongo";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getBrowserSessionCookieName } from "../sessions/browser-session-registry";
import { IdentityContextError, resolveOwnerDashboardContext } from "../contexts/owner-contexts";
import { recordAuthEvent } from "../../../infrastructure/database/state";
import { computeUsernameLookup, normalizeUsername } from "../../authentication/registration/registration-crypto";
import { AccountKeyAccessError, type AccountKeyProvider } from "../accounts/account-key-provider";
import { resolveRuntimeProtectedDeps } from "../accounts/key-provider-factory";
import { ProtectedFieldError } from "./protected-envelope";
import { assertNoProtectedProfileWithoutProvider, readProtectedProfile, writeProtectedProfileFields, type ProtectedProfileCollection } from "./protected-profile-store";

export interface OwnerProfileRouteDeps {
  getDb?: () => Promise<any>;
  startSession?: () => any;
  resolveOwner?: (c: Context, database: any) => Promise<
    | { ok: true; userId: string; sessionId: string }
    | { ok: false; response: Response }
  >;
  protectedProfileStore?: ProtectedProfileCollection;
  accountKeyProvider?: AccountKeyProvider;
  migrationMode?: "compat" | "strict";
}

function mapProtectedErrorStatus(err: unknown): { status: number; code: string; message: string } | null {
  if (err instanceof AccountKeyAccessError) {
    const status = err.code === "provider_outage" ? 503 : err.code === "key_not_found" ? 404 : 403;
    return { status, code: err.code, message: err.message };
  }
  if (err instanceof ProtectedFieldError) {
    const status = err.code === "profile_not_found" ? 404 : 500;
    return { status, code: err.code, message: err.message };
  }
  return null;
}

const RECENT_AUTH_WINDOW_MS = 5 * 60 * 1000;

function buildUserIdFilters(userId: string): any[] {
  const filters: any[] = [{ userId }];
  if (ObjectId.isValid(userId) && userId.length === 24) {
    filters.push({ userId: new ObjectId(userId) });
  }
  return filters;
}

async function resolveOwner(c: Context, database: any) {
  try {
    const { verified } = await resolveOwnerDashboardContext({
      database,
      engine: authProvider,
      rawBrowserProof: getCookie(c, getBrowserSessionCookieName()),
      rawContextHandle: c.req.header("x-identity-context"),
      requiredPurpose: "owner_dashboard",
    });
    return { ok: true as const, userId: verified.userId, sessionId: verified.sessionId };
  } catch (err) {
    if (err instanceof IdentityContextError) {
      return { ok: false as const, response: c.json({ error: err.code, message: err.message }, err.status as any) };
    }
    throw err;
  }
}

async function requireRecentAuth(database: any, sessionId: string): Promise<boolean> {
  if (!ObjectId.isValid(sessionId)) return false;
  const sess = await database.collection("session").findOne({ _id: new ObjectId(sessionId) });
  if (!sess) return false;
  // Routine session updatedAt must not count as reauthentication.
  const refTime = Math.max(
    sess.mfaVerifiedAt ? new Date(sess.mfaVerifiedAt).getTime() : 0,
    sess.createdAt ? new Date(sess.createdAt).getTime() : 0
  );
  return refTime > 0 && Date.now() - refTime <= RECENT_AUTH_WINDOW_MS;
}

export type SessionStatus = "active" | "expired" | "revoked" | "invalid";

export function classifySessionStatus(s: any, nowMs = Date.now()): SessionStatus {
  if (!s) return "invalid";
  if (s.revokedAt) return "revoked";
  if (!s.expiresAt) return "invalid";
  const expMs = new Date(s.expiresAt).getTime();
  if (!Number.isFinite(expMs)) return "invalid";
  return expMs <= nowMs ? "expired" : "active";
}

export async function handleListOwnerSessions(c: Context) {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  const userFilter = { $or: buildUserIdFilters(owner.userId) };
  const rawPage = Number(c.req.query("page") || "1");
  const rawLimit = Number(c.req.query("limit") || "100");
  const page = Number.isFinite(rawPage) && rawPage >= 1 ? Math.floor(rawPage) : 1;
  const limit = Number.isFinite(rawLimit) && rawLimit >= 1 ? Math.min(Math.floor(rawLimit), 100) : 100;
  const skip = (page - 1) * limit;
  const now = new Date();
  const [docs, totalCount, activeCount] = await Promise.all([
    database.collection("session").find(userFilter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    database.collection("session").countDocuments(userFilter),
    database.collection("session").countDocuments({
      $and: [userFilter, { revokedAt: null, expiresAt: { $gt: now, $type: "date" } }],
    }),
  ]);

  const nowMs = now.getTime();
  const sessions = docs.map((s: any) => {
    const id = String(s._id || s.id);
    const createdMs = s.createdAt ? new Date(s.createdAt).getTime() : NaN;
    const lastActiveMs = s.lastActiveAt ? new Date(s.lastActiveAt).getTime() : NaN;
    const expiresMs = s.expiresAt ? new Date(s.expiresAt).getTime() : NaN;
    return {
      sessionId: id,
      current: id === owner.sessionId,
      label: typeof s.userAgent === "string" && s.userAgent.trim() ? s.userAgent.slice(0, 128) : "Browser session",
      createdAt: Number.isFinite(createdMs) ? new Date(createdMs).toISOString() : null,
      // Only expose explicit lastActiveAt metadata; never mislabel routine updatedAt as user activity.
      lastActiveAt: Number.isFinite(lastActiveMs) ? new Date(lastActiveMs).toISOString() : null,
      expiresAt: Number.isFinite(expiresMs) ? new Date(expiresMs).toISOString() : null,
      status: classifySessionStatus(s, nowMs),
    };
  });

  return c.json({ sessions, activeCount, totalCount, page, limit, totalPages: Math.max(1, Math.ceil(totalCount / limit)) }, 200);
}

/**
 * Genuine in-place step-up authentication for the active authenticated session.
 * Verifies the account's current password and stamps mfaVerifiedAt without
 * signing out or replacing unrelated sessions.
 */
export async function handleConfirmRecentAuth(c: Context) {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  const body = await c.req.json().catch(() => null);
  const password = typeof body?.password === "string" ? body.password : "";
  if (!password) {
    return c.json({ error: "invalid_request", message: "Current password is required" }, 400);
  }

  const uFilters = buildUserIdFilters(owner.userId);
  const cred = await database.collection("account").findOne({
    $or: uFilters,
    providerId: "credential",
  });
  if (!cred?.password) {
    return c.json({ error: "password_unavailable", message: "Password verification is not available for this account" }, 400);
  }

  const ctx = await authProvider.$context;
  const valid = await ctx.password.verify({ hash: cred.password, password }).catch(() => false);
  if (!valid) {
    return c.json({ error: "invalid_password", message: "Incorrect password. Please try again." }, 401);
  }

  const confirmedAt = new Date();
  const idFilters: any[] = [{ id: owner.sessionId }];
  if (ObjectId.isValid(owner.sessionId) && owner.sessionId.length === 24) {
    idFilters.push({ _id: new ObjectId(owner.sessionId) });
  }
  const updated = await database.collection("session").findOneAndUpdate(
    { $and: [{ $or: idFilters }, { $or: uFilters }, { $or: [{ revokedAt: null }, { revokedAt: { $exists: false } }] }] },
    { $set: { mfaVerifiedAt: confirmedAt } },
    { returnDocument: "after" }
  );
  const sessDoc = updated && (updated.value !== undefined ? updated.value : updated);
  if (!sessDoc) {
    return c.json({ error: "session_not_found", message: "Active session is no longer available" }, 401);
  }

  return c.json({ ok: true, confirmedAt: confirmedAt.toISOString() }, 200);
}

export async function handleRevokeOwnerSession(c: Context) {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  if (!(await requireRecentAuth(database, owner.sessionId))) {
    return c.json({ error: "recent_auth_required", message: "Recent authentication required" }, 403);
  }

  const targetId = c.req.param("sessionId")?.trim() || "";
  if (!targetId) return c.json({ error: "invalid_session_id" }, 400);

  const idFilters: any[] = [{ id: targetId }];
  if (ObjectId.isValid(targetId) && targetId.length === 24) {
    idFilters.push({ _id: new ObjectId(targetId) });
  }

  // Ownership check: only delete if owned by owner.userId
  const existing = await database.collection("session").findOne({ $or: idFilters });
  if (existing && String(existing.userId) !== owner.userId) {
    return c.json({ error: "not_found", message: "Session not found" }, 404);
  }

  const now = new Date();
  const uFilters = buildUserIdFilters(owner.userId);
  const runRevocation = async (dbSession?: any) => {
    const opt = dbSession ? { session: dbSession } : {};
    await database.collection("session").deleteMany(
      { $and: [{ $or: idFilters }, { $or: uFilters }] },
      opt
    );
    await database.collection("browser_session_sets").updateMany(
      { entries: { $elemMatch: { userId: owner.userId, sessionId: targetId, status: "active" } } },
      {
        $set: {
          "entries.$[elem].status": "signed_out",
          "entries.$[elem].sessionId": null,
          "entries.$[elem].signedOutAt": now,
        },
        $inc: { version: 1 },
      },
      { ...opt, arrayFilters: [{ "elem.userId": owner.userId, "elem.sessionId": targetId, "elem.status": "active" }] }
    );
    await database.collection("identity_contexts").updateMany(
      { userId: owner.userId, sessionId: targetId, revokedAt: null },
      { $set: { revokedAt: now } },
      opt
    );
    await database.collection("oauth_transactions").updateMany(
      { selectedUserId: owner.userId, selectedSessionId: targetId, status: { $ne: "consumed" }, revokedAt: { $exists: false } },
      { $set: { revokedAt: now, revokedReason: "session_revoked" } },
      opt
    );
    // Revoke only refresh families explicitly bound to this exact sessionId.
    await database.collection("oauth_token_families").updateMany(
      { $and: [{ $or: uFilters }, { sessionId: targetId }, { status: { $ne: "revoked" } }] },
      { $set: { status: "revoked", revokedAt: now, revokedReason: "session_revoked" } },
      opt
    );
  };

  const mongoSession = client.startSession();
  try {
    await mongoSession.withTransaction(async () => {
      await runRevocation(mongoSession);
    });
  } finally {
    await mongoSession.endSession();
  }

  await recordAuthEvent({
    eventType: "session_revoked",
    outcome: "success",
    userId: owner.userId,
    sessionId: targetId,
    reason: targetId === owner.sessionId ? "owner_revoked_current_session" : "owner_revoked_session",
  }).catch(() => {});

  return c.json({ ok: true, revoked: true, sessionId: targetId, currentSessionRevoked: targetId === owner.sessionId }, 200);
}

export async function handleListOwnerApps(c: Context) {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  const uFilters = buildUserIdFilters(owner.userId);
  const [consents, families] = await Promise.all([
    database.collection("oauthConsent").find({ $or: uFilters }).toArray(),
    database.collection("oauth_token_families").find({ $or: uFilters, status: { $ne: "revoked" } }).toArray(),
  ]);

  const byClient = new Map<string, { clientId: string; scopes: string[]; status: string }>();
  for (const f of families) {
    if (f.clientId && !byClient.has(f.clientId)) {
      byClient.set(f.clientId, { clientId: f.clientId, scopes: [], status: "connected" });
    }
  }
  for (const con of consents) {
    if (!con.clientId) continue;
    const scopes = Array.isArray(con.scopes) ? con.scopes : typeof con.scopes === "string" ? con.scopes.split(" ").filter(Boolean) : [];
    byClient.set(con.clientId, { clientId: con.clientId, scopes, status: "connected" });
  }

  const clientIds = [...byClient.keys()];
  const clients = clientIds.length
    ? await database.collection("oauthClient").find({ clientId: { $in: clientIds } }).toArray()
    : [];
  const nameMap = new Map(clients.map((cl: any) => [cl.clientId, cl.name || cl.clientId]));

  const apps = [...byClient.values()].map((item) => ({
    clientId: item.clientId,
    name: nameMap.get(item.clientId) || item.clientId,
    scopes: item.scopes,
    status: item.status,
  }));

  return c.json({ apps }, 200);
}

export async function handleDisconnectOwnerApp(c: Context) {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  if (!(await requireRecentAuth(database, owner.sessionId))) {
    return c.json({ error: "recent_auth_required", message: "Recent authentication required" }, 403);
  }

  const clientId = c.req.param("clientId")?.trim() || "";
  if (!clientId) return c.json({ error: "invalid_client_id" }, 400);

  const uFilters = buildUserIdFilters(owner.userId);
  const now = new Date();
  // Revoke owner's consent and OAuth credentials; preserve administrator-managed user_app_registrations.
  await Promise.all([
    database.collection("oauthConsent").deleteMany({ $and: [{ clientId }, { $or: uFilters }] }),
    database.collection("oauthRefreshToken").deleteMany({ $and: [{ clientId }, { $or: uFilters }] }),
    database.collection("oauthAccessToken").deleteMany({ $and: [{ clientId }, { $or: uFilters }] }),
    database.collection("oauth_token_families").updateMany(
      { $and: [{ clientId }, { $or: uFilters }, { status: { $ne: "revoked" } }] },
      { $set: { status: "revoked", revokedAt: now } }
    ),
  ]);

  return c.json({ ok: true, disconnected: true, clientId }, 200);
}

const ALLOWED_PROFILE_FIELDS = new Set(["name", "username"]);

export function createOwnerProfileHandlers(deps: OwnerProfileRouteDeps = {}) {
  return {
    getOwnerMe: (c: Context) => runGetOwnerMe(c, deps),
    patchOwnerMe: (c: Context) => runPatchOwnerMe(c, deps),
  };
}

export async function handleGetOwnerMe(c: Context) {
  return runGetOwnerMe(c, {});
}

export async function handlePatchOwnerMe(c: Context) {
  return runPatchOwnerMe(c, {});
}

async function runGetOwnerMe(c: Context, deps: OwnerProfileRouteDeps) {
  const database = await (deps.getDb ?? getDb)();
  const owner = await (deps.resolveOwner ?? resolveOwner)(c, database);
  if (!owner.ok) return owner.response;

  const user = await database.collection("user").findOne({ _id: new ObjectId(owner.userId) });
  if (!user) return c.json({ error: "not_found" }, 404);

  const runtimeProtected = resolveRuntimeProtectedDeps(database, deps);
  let name = user.name ?? "";
  let email = user.email ?? "";
  if (runtimeProtected.protectedProfileStore && runtimeProtected.accountKeyProvider) {
    try {
      const resolved = await readProtectedProfile({
        store: runtimeProtected.protectedProfileStore,
        provider: runtimeProtected.accountKeyProvider,
        accountId: owner.userId,
        migrationMode: deps.migrationMode ?? "compat",
        legacyUserDoc: user,
      });
      name = resolved.name;
      email = resolved.email;
    } catch (err) {
      const mapped = mapProtectedErrorStatus(err);
      if (mapped) return c.json({ error: mapped.code, message: mapped.message }, mapped.status as any);
      throw err;
    }
  } else {
    try {
      await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, owner.userId);
    } catch (err) {
      const mapped = mapProtectedErrorStatus(err);
      if (mapped) return c.json({ error: mapped.code, message: mapped.message }, mapped.status as any);
      throw err;
    }
  }

  return c.json({
    userId: owner.userId,
    username: user.username ?? null,
    name,
    email,
    emailVerified: Boolean(user.emailVerified),
  }, 200);
}

async function runPatchOwnerMe(c: Context, deps: OwnerProfileRouteDeps) {
  const database = await (deps.getDb ?? getDb)();
  const owner = await (deps.resolveOwner ?? resolveOwner)(c, database);
  if (!owner.ok) return owner.response;

  const body = await c.req.json().catch(() => null);
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return c.json({ error: "invalid_body", message: "JSON object required" }, 400);
  }
  for (const key of Object.keys(body)) {
    if (!ALLOWED_PROFILE_FIELDS.has(key)) {
      return c.json({ error: "forbidden_field", message: `Field '${key}' cannot be modified here` }, 400);
    }
  }

  const updates: Record<string, any> = { updatedAt: new Date() };
  let nextUsernameLookup: string | null = null;

  if ("name" in body) {
    if (typeof body.name !== "string" || body.name.trim().length < 1 || body.name.trim().length > 80) {
      return c.json({ error: "invalid_name", message: "Display name must be 1 to 80 characters" }, 400);
    }
    updates.name = body.name.trim();
  }

  if ("username" in body) {
    const parsed = normalizeUsername(body.username);
    if (!parsed) {
      return c.json({ error: "invalid_username", message: "Invalid username" }, 400);
    }
    updates.username = parsed.display;
    updates.usernameNormalized = parsed.normalized;
    nextUsernameLookup = computeUsernameLookup(parsed.normalized);
  }

  const userObjectId = new ObjectId(owner.userId);
  const mongoSession = (deps.startSession ?? (() => client.startSession()))();
  let protectedWritten: { name: string; email: string } | null = null;
  try {
    await mongoSession.withTransaction(async () => {
      if (nextUsernameLookup) {
        const dupUser = await database.collection("user").findOne(
          {
            _id: { $ne: userObjectId },
            $or: [{ usernameNormalized: updates.usernameNormalized }, { username: updates.username }],
          },
          { session: mongoSession }
        );
        const dupLookup = await database.collection("identity_lookup").findOne(
          { kind: "username", keyVersion: 1, keyedLookup: nextUsernameLookup, userId: { $ne: owner.userId } },
          { session: mongoSession }
        );
        if (dupUser || dupLookup) {
          throw Object.assign(new Error("Username is already taken"), { status: 409, code: "username_taken" });
        }
        await database.collection("identity_lookup").updateOne(
          { kind: "username", userId: owner.userId },
          { $set: { kind: "username", userId: owner.userId, keyVersion: 1, keyedLookup: nextUsernameLookup, updatedAt: updates.updatedAt } },
          { upsert: true, session: mongoSession }
        );
      }
      const existingUser = await database.collection("user").findOne({ _id: userObjectId }, { session: mongoSession });
      // Legacy engine plaintext user.name/user.email remain until P6b write fencing and backfill.
      await database.collection("user").updateOne({ _id: userObjectId }, { $set: updates }, { session: mongoSession });
      const runtimeProtected = resolveRuntimeProtectedDeps(database, deps);
      if (runtimeProtected.protectedProfileStore && runtimeProtected.accountKeyProvider && "name" in updates) {
        const doc = await writeProtectedProfileFields({
          store: runtimeProtected.protectedProfileStore,
          provider: runtimeProtected.accountKeyProvider,
          accountId: owner.userId,
          name: updates.name,
          fallbackEmail: String(existingUser?.email || ""),
          session: mongoSession,
        });
        void doc;
        protectedWritten = { name: updates.name, email: String(existingUser?.email || "") };
      } else if (!runtimeProtected.accountKeyProvider) {
        await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, owner.userId);
      }
    });
  } catch (err: any) {
    const mapped = mapProtectedErrorStatus(err);
    if (mapped) {
      return c.json({ error: mapped.code, message: mapped.message }, mapped.status as any);
    }
    if (err?.status === 409 || err?.code === 11000) {
      return c.json({ error: err?.code === 11000 ? "username_taken" : err.code || "username_taken", message: "Username is already taken" }, 409);
    }
    throw err;
  } finally {
    await mongoSession.endSession();
  }

  const updated = await database.collection("user").findOne({ _id: userObjectId });
  const writtenProfile = protectedWritten as { name: string; email: string } | null;
  return c.json({
    userId: owner.userId,
    username: updated?.username ?? null,
    name: writtenProfile ? writtenProfile.name : updated?.name ?? "",
    email: writtenProfile ? writtenProfile.email : updated?.email ?? "",
    emailVerified: Boolean(updated?.emailVerified),
  }, 200);
}

export async function handleGetOwnerPrivacy(c: any): Promise<Response> {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  const userDoc = await database.collection("user").findOne({ _id: new ObjectId(owner.userId) });
  if (!userDoc) {
    return c.json({ error: "not_found", message: "Account not found" }, 404);
  }

  return c.json({
    userId: owner.userId,
    privacyVersion: typeof userDoc.privacyVersion === "number" ? userDoc.privacyVersion : 1,
    shareEmail: userDoc.shareEmail !== false,
    shareProfile: userDoc.shareProfile !== false,
  }, 200);
}

export async function handlePatchOwnerPrivacy(c: any): Promise<Response> {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  let body: any = {};
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: "invalid_request", message: "Invalid JSON body" }, 400);
  }

  const updates: Record<string, any> = {
    privacyVersion: 1,
    updatedAt: new Date(),
  };
  if (body.shareEmail !== undefined) {
    if (typeof body.shareEmail !== "boolean") {
      return c.json({ error: "invalid_request", message: "shareEmail must be a boolean" }, 400);
    }
    updates.shareEmail = body.shareEmail;
  }
  if (body.shareProfile !== undefined) {
    if (typeof body.shareProfile !== "boolean") {
      return c.json({ error: "invalid_request", message: "shareProfile must be a boolean" }, 400);
    }
    updates.shareProfile = body.shareProfile;
  }

  const userObjectId = new ObjectId(owner.userId);
  await database.collection("user").updateOne({ _id: userObjectId }, { $set: updates });
  const updated = await database.collection("user").findOne({ _id: userObjectId });

  return c.json({
    userId: owner.userId,
    privacyVersion: typeof updated?.privacyVersion === "number" ? updated.privacyVersion : 1,
    shareEmail: updated?.shareEmail !== false,
    shareProfile: updated?.shareProfile !== false,
  }, 200);
}
