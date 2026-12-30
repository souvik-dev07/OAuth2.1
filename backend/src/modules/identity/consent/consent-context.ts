import crypto from "node:crypto";
import type { Context } from "hono";
import { getCookie } from "hono/cookie";
import { ObjectId, type Db } from "mongodb";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import { getOAuthTransaction } from "../../../infrastructure/database/state";
import { getHeaders, resolveOAuthClient, toApprovedDisplayLabel } from "../../../security/validation/security";
import { resolveRuntimeProtectedDeps } from "../accounts/key-provider-factory";
import { readProtectedProfile } from "../profile/protected-profile-store";
import { findActiveBrowserSet, getBrowserSessionCookieName } from "../sessions/browser-session-registry";
import { resolveVerifiedBrowserEntryForDispatch, type VerifiedBrowserEntry } from "../sessions/session-adapter";

function getReqId(c: Context): string {
  return (c.get("requestId" as never) as string) || crypto.randomUUID();
}

export type TransactionBindingKind = "unbound" | "partial" | "bound";

function isNonEmptyString(val: unknown): val is string {
  return typeof val === "string" && val.trim().length > 0;
}

/**
 * Classifies whether an OAuth transaction is completely unbound (ambient SSO),
 * completely bound to a browser-set selection, or partially/corruptly bound.
 * Partial bindings must fail closed and never fall back to an ambient session.
 */
export function classifyTransactionBinding(tx: any): TransactionBindingKind {
  if (!tx) return "unbound";
  const hasSet = isNonEmptyString(tx.browserSetId);
  const hasEntry = isNonEmptyString(tx.selectedEntryId);
  const hasUser = isNonEmptyString(tx.selectedUserId);
  const hasSession = isNonEmptyString(tx.selectedSessionId);
  const hasAnyNullOrSetField =
    tx.browserSetId !== undefined && tx.browserSetId !== null ||
    tx.selectedEntryId !== undefined && tx.selectedEntryId !== null ||
    tx.selectedUserId !== undefined && tx.selectedUserId !== null ||
    tx.selectedSessionId !== undefined && tx.selectedSessionId !== null;
  const rev = tx.selectionRevision;
  const validRev = typeof rev === "number" && Number.isInteger(rev) && rev >= 0;
  const revPositive = validRev && rev >= 1;

  if (!hasAnyNullOrSetField && (!validRev ? rev === undefined || rev === null : rev === 0)) {
    return "unbound";
  }
  if (hasSet && hasEntry && hasUser && hasSession && revPositive) {
    return "bound";
  }
  return "partial";
}

export function parseExpectedRevision(raw: unknown): { provided: false } | { provided: true; valid: true; value: number } | { provided: true; valid: false } {
  if (raw === undefined || raw === null || raw === "") {
    return { provided: false };
  }
  if (typeof raw === "number") {
    if (!Number.isInteger(raw) || raw < 0) return { provided: true, valid: false };
    return { provided: true, valid: true, value: raw };
  }
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    const value = Number(raw.trim());
    if (!Number.isSafeInteger(value) || value < 0) return { provided: true, valid: false };
    return { provided: true, valid: true, value };
  }
  return { provided: true, valid: false };
}

export type BoundTransactionCheckResult =
  | { ok: true; verified: VerifiedBrowserEntry; userDoc: any; setId: string; expectedRevision: number }
  | { ok: false; status: 400 | 401 | 409; code: string; message: string; currentRevision?: number };

export async function validateBoundConsentTransaction(params: {
  database: Db;
  rawBrowserProof: string | undefined;
  tx: any;
  expectedRevision?: number;
}): Promise<BoundTransactionCheckResult> {
  const { database, rawBrowserProof, tx, expectedRevision } = params;
  const kind = classifyTransactionBinding(tx);
  if (kind !== "bound") {
    return { ok: false, status: 401, code: "ERR_TX_PARTIAL_BINDING", message: "OAuth transaction binding is incomplete or invalid" };
  }
  if (expectedRevision !== undefined && expectedRevision !== tx.selectionRevision) {
    return {
      ok: false,
      status: 409,
      code: "ERR_REVISION_CONFLICT",
      message: "Selected account changed. Review the updated account before continuing.",
      currentRevision: tx.selectionRevision,
    };
  }
  const setDoc = await findActiveBrowserSet(database, rawBrowserProof);
  if (!setDoc) {
    return { ok: false, status: 401, code: "ERR_SESSION_REVOKED", message: "Selected browser session set is missing, expired, or revoked" };
  }
  if (setDoc.setId !== tx.browserSetId) {
    return { ok: false, status: 401, code: "ERR_BROWSER_SET_MISMATCH", message: "Browser session set does not match the OAuth transaction" };
  }
  let resolved;
  try {
    resolved = await resolveVerifiedBrowserEntryForDispatch(authProvider as any, database, rawBrowserProof, tx.selectedEntryId, {
      preloadedSetDoc: setDoc,
    });
  } catch {
    return { ok: false, status: 401, code: "ERR_SESSION_REVOKED", message: "Selected session is no longer active" };
  }
  const { entry: verified, userDoc } = resolved;
  if (
    verified.entryId !== tx.selectedEntryId ||
    verified.userId !== tx.selectedUserId ||
    verified.sessionId !== tx.selectedSessionId ||
    (typeof tx.sessionVersion === "number" && tx.sessionVersion !== verified.tokenVersion) ||
    (typeof tx.tokenVersion === "number" && tx.tokenVersion !== verified.tokenVersion)
  ) {
    return { ok: false, status: 401, code: "ERR_SELECTION_MISMATCH", message: "Selected account binding does not match the active session" };
  }
  return {
    ok: true,
    verified,
    userDoc,
    setId: setDoc.setId,
    expectedRevision: expectedRevision ?? tx.selectionRevision,
  };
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
 * bound strictly to the requested OAuth transaction. Rejects partial bindings and
 * never falls back to an unrelated ambient browser session.
 */
export async function handleGetConsentContext(c: Context): Promise<Response> {
  const requestId = getReqId(c);
  const rawTxId = c.req.query("transaction_id")?.trim() || "";
  if (!rawTxId || rawTxId.length > 128 || rawTxId.startsWith("$")) {
    return c.json({ error: "invalid_request", code: "ERR_TX_REQUIRED", requestId }, 400);
  }

  const parsedRev = parseExpectedRevision(c.req.query("expected_revision") ?? c.req.query("selection_revision"));
  if (parsedRev.provided && !parsedRev.valid) {
    return c.json({ error: "invalid_request", code: "ERR_INVALID_REVISION", requestId }, 400);
  }
  const expectedRevision = parsedRev.provided && parsedRev.valid ? parsedRev.value : undefined;

  const tx = await getOAuthTransaction({ transactionId: rawTxId });
  if (!tx) {
    return c.json(
      { error: "invalid_grant", code: "ERR_TX_INVALID_OR_REVOKED", message: "OAuth transaction is missing, expired, or revoked", requestId },
      401
    );
  }

  const database = await getDb();
  const rawBrowserProof = getCookie(c, getBrowserSessionCookieName());
  const bindingKind = classifyTransactionBinding(tx);
  let boundUserId: string | null = null;
  let boundLabel = "";
  let preloadedUserDoc: any = null;

  if (bindingKind === "partial") {
    return c.json(
      { error: "unauthorized", code: "ERR_TX_PARTIAL_BINDING", message: "OAuth transaction binding is incomplete or invalid", requestId },
      401
    );
  }

  if (bindingKind === "bound") {
    const check = await validateBoundConsentTransaction({ database, rawBrowserProof, tx, expectedRevision });
    if (!check.ok) {
      return c.json(
        {
          error: check.status === 409 ? "conflict" : "unauthorized",
          code: check.code,
          message: check.message,
          ...(check.currentRevision !== undefined ? { currentRevision: check.currentRevision } : {}),
          requestId,
        },
        check.status
      );
    }
    boundUserId = check.verified.userId;
    boundLabel = check.verified.label;
    preloadedUserDoc = check.userDoc;
  } else {
    if (expectedRevision !== undefined && expectedRevision !== 0) {
      return c.json({ error: "conflict", code: "ERR_REVISION_CONFLICT", currentRevision: 0, requestId }, 409);
    }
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
    preloadedUserDoc
      ? Promise.resolve(preloadedUserDoc)
      : database.collection("user").findOne(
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
