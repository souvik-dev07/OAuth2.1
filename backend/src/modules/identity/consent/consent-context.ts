import crypto from "node:crypto";
import type { Context } from "hono";
import { getCookie } from "hono/cookie";
import { ObjectId } from "mongodb";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import { getOAuthTransaction } from "../../../infrastructure/database/state";
import { getHeaders, resolveOAuthClient, toApprovedDisplayLabel } from "../../../security/validation/security";
import { resolveRuntimeProtectedDeps } from "../accounts/key-provider-factory";
import { readProtectedProfile } from "../profile/protected-profile-store";
import { getBrowserSessionCookieName } from "../sessions/browser-session-registry";
import { resolveVerifiedBrowserEntry } from "../sessions/session-adapter";

function getReqId(c: Context): string {
  return (c.get("requestId" as never) as string) || crypto.randomUUID();
}

function buildInitials(displayName: string, email?: string | null): string {
  const source = (displayName || email || "U").trim();
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

function buildSwitchAccountUrl(tx: any): string {
  const params = new URLSearchParams({
    client_id: tx.clientId,
    redirect_uri: tx.redirectUri,
    response_type: "code",
    scope: tx.scope || "openid profile email",
    state: tx.state,
    code_challenge_method: tx.codeChallengeMethod || "S256",
    prompt: "select_account",
  });
  if (tx.codeChallenge) params.set("code_challenge", tx.codeChallenge);
  if (tx.nonce) params.set("nonce", tx.nonce);
  return `/api/auth/oauth2/authorize?${params.toString()}`;
}

/**
 * Returns the verified account, requesting client, redirect destination, and scopes
 * bound strictly to the requested OAuth transaction. Never falls back to an unrelated
 * ambient browser session when a transaction carries a selected account binding.
 */
export async function handleGetConsentContext(c: Context): Promise<Response> {
  const requestId = getReqId(c);
  const rawTxId = c.req.query("transaction_id")?.trim() || "";
  if (!rawTxId || rawTxId.length > 128 || rawTxId.startsWith("$")) {
    return c.json({ error: "invalid_request", code: "ERR_TX_REQUIRED", requestId }, 400);
  }

  const tx = await getOAuthTransaction({ transactionId: rawTxId });
  if (!tx) {
    return c.json(
      { error: "invalid_grant", code: "ERR_TX_INVALID_OR_REVOKED", message: "OAuth transaction is missing, expired, or revoked", requestId },
      401
    );
  }

  const database = await getDb();
  const rawBrowserProof = getCookie(c, getBrowserSessionCookieName());
  let boundUserId: string | null = null;
  let boundLabel = "";

  if (tx.selectedEntryId && tx.browserSetId) {
    try {
      const verified = await resolveVerifiedBrowserEntry(authProvider as any, database, rawBrowserProof, tx.selectedEntryId);
      if (verified.userId !== tx.selectedUserId || verified.sessionId !== tx.selectedSessionId) {
        return c.json({ error: "unauthorized", code: "ERR_SELECTION_MISMATCH", requestId }, 401);
      }
      boundUserId = verified.userId;
      boundLabel = verified.label;
    } catch {
      return c.json(
        { error: "unauthorized", code: "ERR_SESSION_REVOKED", message: "Selected session is no longer active", requestId },
        401
      );
    }
  } else {
    try {
      const sessionResult = await authProvider.api.getSession({ headers: getHeaders(c) });
      if (!sessionResult?.user) {
        return c.json({ error: "unauthorized", code: "ERR_AUTH_REQUIRED", requestId }, 401);
      }
      const sessUserId = String(sessionResult.user.id || (sessionResult.user as any)._id);
      if (tx.userId && tx.userId !== sessUserId) {
        return c.json({ error: "unauthorized", code: "ERR_SELECTION_MISMATCH", requestId }, 401);
      }
      boundUserId = sessUserId;
    } catch {
      return c.json({ error: "unauthorized", code: "ERR_AUTH_REQUIRED", requestId }, 401);
    }
  }

  const userFilters: Record<string, unknown>[] = [{ id: boundUserId }];
  if (ObjectId.isValid(boundUserId) && boundUserId.length === 24) {
    userFilters.push({ _id: new ObjectId(boundUserId) });
  }
  const [clientDoc, userDoc] = await Promise.all([
    resolveOAuthClient(database, tx.clientId),
    database.collection("user").findOne(
      { $or: userFilters },
      { projection: { id: 1, name: 1, email: 1, username: 1, emailVerified: 1 } }
    ),
  ]);
  if (!clientDoc || clientDoc.disabled || clientDoc.isAmbiguous) {
    return c.json({ error: "invalid_client", code: "ERR_INVALID_CLIENT", requestId }, 400);
  }
  if (!userDoc) {
    return c.json({ error: "unauthorized", code: "ERR_ACCOUNT_INVALID", requestId }, 401);
  }

  let displayName = typeof userDoc.name === "string" && userDoc.name.trim() ? userDoc.name.trim() : "";
  let email: string | null = typeof userDoc.email === "string" && userDoc.email.includes("@") ? userDoc.email.trim() : null;

  try {
    const runtimeProtected = resolveRuntimeProtectedDeps(database);
    if (runtimeProtected.accountKeyProvider && runtimeProtected.protectedProfileStore) {
      const profile = await readProtectedProfile({
        store: runtimeProtected.protectedProfileStore,
        provider: runtimeProtected.accountKeyProvider,
        accountId: boundUserId,
        migrationMode: "compat",
        legacyUserDoc: userDoc as { name?: unknown; email?: unknown },
        fields: ["name", "email"],
      });
      if (profile.name?.trim()) displayName = profile.name.trim();
      if (profile.email?.includes("@")) email = profile.email.trim();
    }
  } catch {
    // Owner consent still identifies the account safely using approved display label if decryption is unavailable.
  }

  if (!displayName) {
    displayName = boundLabel || toApprovedDisplayLabel(email ?? undefined, userDoc.username);
  }

  let redirectHost = "";
  try {
    redirectHost = new URL(tx.redirectUri).host;
  } catch {}

  const scopes = (tx.scope || "openid profile email").split(/\s+/).filter(Boolean);
  return c.json({
    transactionId: tx.transactionId,
    selectionRevision: tx.selectionRevision ?? 0,
    clientId: clientDoc.clientId,
    clientName: clientDoc.client_name || clientDoc.name || clientDoc.clientId,
    redirectUri: tx.redirectUri,
    redirectHost,
    scopes,
    account: {
      displayName,
      email,
      initials: buildInitials(displayName, email),
    },
    switchAccountUrl: buildSwitchAccountUrl(tx),
    canSwitchAccount: true,
    requestId,
  });
}
