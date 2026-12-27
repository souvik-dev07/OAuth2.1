import { ObjectId, type Db } from "mongodb";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { config } from "../../../config";
import { checkAccountEligibilityWithLedger } from "../../../security/policies/account-eligibility";
import { checkUserHasAppAccess, resolveOAuthClient } from "../../../security/validation/security";
import { bindOAuthTransactionSelection, getOAuthTransaction, type OAuthTransactionDoc } from "../../oauth/authorization/oauth-transactions";
import { findActiveBrowserSet, getBrowserSessionCookieName, listBrowserSetEntriesWithLiveStatus } from "./browser-session-registry";
import { resolveVerifiedBrowserEntry, resolveVerifiedBrowserEntryForDispatch } from "./session-adapter";
import { finalizeAuthorizeCodeWithFence, purgeAuthorizationCodeOnCommitFailure } from "../../oauth/tokens/token-linearize";

export async function evaluateAuthorizeChooserRedirect(params: {
  database: Db;
  rawBrowserProof: string | undefined;
  transactionId: string;
  client: any;
  redirectUri: string;
  state: string;
  promptTokens: string[];
  query: Record<string, string | undefined>;
  hasAmbientSession: boolean;
}): Promise<string | null> {
  const { database, rawBrowserProof, transactionId, client, redirectUri, state, promptTokens, query, hasAmbientSession } = params;
  if (promptTokens.includes("none")) {
    if (promptTokens.length > 1) {
      const u = new URL(redirectUri);
      u.searchParams.set("error", "invalid_request");
      u.searchParams.set("error_description", "prompt=none cannot be combined with other prompt values");
      u.searchParams.set("state", state);
      return u.toString();
    }
    const set = await listBrowserSetEntriesWithLiveStatus(database, rawBrowserProof);
    const activeCount = set?.accounts.filter((a) => a.status === "active").length ?? 0;
    if (activeCount > 1) {
      const u = new URL(redirectUri);
      u.searchParams.set("error", "account_selection_required");
      u.searchParams.set("state", state);
      return u.toString();
    }
    if (activeCount === 0 && !hasAmbientSession) {
      const u = new URL(redirectUri);
      u.searchParams.set("error", "login_required");
      u.searchParams.set("state", state);
      return u.toString();
    }
    return null;
  }

  if (promptTokens.includes("select_account")) {
    const u = new URL(`${config.frontendUrl}/auth`);
    for (const k of ["client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method", "nonce", "prompt"]) {
      if (query[k]) u.searchParams.set(k, query[k]!);
    }
    u.searchParams.set("transaction_id", transactionId);
    u.searchParams.set("selection_revision", "0");
    if (!client.isPublic) u.searchParams.set("is_public", "false");
    return u.toString();
  }

  const set = await listBrowserSetEntriesWithLiveStatus(database, rawBrowserProof);
  const activeCount = set?.accounts.filter((a) => a.status === "active").length ?? 0;
  if (activeCount >= 2 && !promptTokens.includes("login")) {
    const u = new URL(`${config.frontendUrl}/auth`);
    for (const k of ["client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method", "nonce", "prompt"]) {
      if (query[k]) u.searchParams.set(k, query[k]!);
    }
    u.searchParams.set("transaction_id", transactionId);
    u.searchParams.set("selection_revision", "0");
    if (!client.isPublic) u.searchParams.set("is_public", "false");
    return u.toString();
  }
  return null;
}

export async function verifySelectedTransactionStillActive(database: Db, rawBrowserProof: string | undefined, tx: OAuthTransactionDoc): Promise<boolean> {
  if (!tx.browserSetId || !tx.selectedEntryId || !tx.selectedUserId || !tx.selectedSessionId) return false;
  const setDoc = await findActiveBrowserSet(database, rawBrowserProof);
  if (!setDoc || setDoc.setId !== tx.browserSetId) return false;
  try {
    const resolved = await resolveVerifiedBrowserEntry(authProvider as any, database, rawBrowserProof, tx.selectedEntryId);
    return resolved.userId === tx.selectedUserId && resolved.sessionId === tx.selectedSessionId;
  } catch {
    return false;
  }
}

export async function selectAccountForOAuthTransaction(params: {
  database: Db;
  rawBrowserProof: string | undefined;
  transactionId: string;
  entryId: string;
  expectedRevision: number;
  requestId: string;
}) {
  const { database, rawBrowserProof, transactionId, entryId, expectedRevision, requestId } = params;
  const setDoc = await findActiveBrowserSet(database, rawBrowserProof);
  if (!setDoc) {
    return { status: 401, body: { error: "unauthorized", code: "ERR_BROWSER_PROOF_INVALID", requestId } };
  }

  let verified;
  let dispatchAuthorizedRequest: (request: Request) => Promise<Response>;
  try {
    const resolved = await resolveVerifiedBrowserEntryForDispatch(authProvider as any, database, rawBrowserProof, entryId);
    verified = resolved.entry;
    dispatchAuthorizedRequest = resolved.dispatch;
  } catch (err: any) {
    return { status: 401, body: { error: "unauthorized", code: err?.code || "ERR_SESSION_INVALID", requestId } };
  }

  const tx = await getOAuthTransaction({ transactionId });
  if (!tx) {
    return { status: 404, body: { error: "not_found", code: "ERR_TX_NOT_FOUND", requestId } };
  }
  if ((tx.selectionRevision ?? 0) !== expectedRevision) {
    return { status: 409, body: { error: "conflict", code: "ERR_REVISION_CONFLICT", currentRevision: tx.selectionRevision ?? 0, requestId } };
  }

  const clientDoc = await resolveOAuthClient(database, tx.clientId);
  if (!clientDoc || clientDoc.disabled || clientDoc.isAmbiguous) {
    return { status: 400, body: { error: "invalid_client", code: "ERR_INVALID_CLIENT", requestId } };
  }

  const authTimeSec = verified.authTime;
  const mfaTimeSec = verified.mfaTime;

  const promptTokens = (tx.prompt || "").split(/\s+/).filter(Boolean);
  if (tx.maxAge != null) {
    if (authTimeSec == null || Math.floor(Date.now() / 1000) - authTimeSec > tx.maxAge) {
      return { status: 403, body: { error: "login_required", code: "ERR_MAX_AGE_EXCEEDED", requiresReauth: true, requestId } };
    }
  }
  if (promptTokens.includes("login")) {
    if (authTimeSec == null || authTimeSec * 1000 < new Date(tx.createdAt).getTime()) {
      return { status: 403, body: { error: "login_required", code: "ERR_PROMPT_LOGIN_REQUIRED", requiresReauth: true, requestId } };
    }
  }

  // Authoritative identity lookup strictly by userId (never by mutable username/label).
  const userFilters: Record<string, unknown>[] = [{ id: verified.userId }];
  if (ObjectId.isValid(verified.userId) && verified.userId.length === 24) {
    userFilters.push({ _id: new ObjectId(verified.userId) });
  }
  const userDoc = await database.collection("user").findOne({ $or: userFilters }).catch(() => null);

  if (userDoc) {
    const elig = await checkAccountEligibilityWithLedger(database, userDoc, {
      tokenIssuedAtMs: authTimeSec != null ? authTimeSec * 1000 : undefined,
      tokenIssuedAtSec: authTimeSec != null ? authTimeSec : undefined,
      tokenVersion: typeof userDoc.tokenVersion === "number" ? userDoc.tokenVersion : verified.tokenVersion,
    });
    if (!elig.eligible) {
      return { status: 403, body: { error: "access_denied", code: "ERR_ACCOUNT_INELIGIBLE", requestId } };
    }
  }

  const isPrivate = clientDoc.accessPolicy === "private" || (clientDoc.accessPolicy !== "open" && clientDoc.isPublic === false);
  if (isPrivate) {
    const hasAccess = await checkUserHasAppAccess(database, { id: verified.userId, _id: verified.userId, role: verified.role }, clientDoc.clientId);
    if (!hasAccess) {
      return { status: 403, body: { error: "access_denied", code: "ERR_PRIVATE_APP_ACCESS_DENIED", requestId } };
    }
  }

  const bound = await bindOAuthTransactionSelection({
    transactionId: tx.transactionId,
    expectedRevision,
    browserSetId: setDoc.setId,
    entryId: verified.entryId,
    userId: verified.userId,
    sessionId: verified.sessionId,
    sessionVersion: verified.tokenVersion,
    tokenVersion: typeof userDoc?.tokenVersion === "number" ? userDoc.tokenVersion : verified.tokenVersion,
    authTime: authTimeSec,
    mfaTime: mfaTimeSec,
  });
  if (!bound) {
    return { status: 409, body: { error: "conflict", code: "ERR_REVISION_CONFLICT", requestId } };
  }

  const authQuery = new URLSearchParams({
    client_id: tx.clientId,
    redirect_uri: tx.redirectUri,
    response_type: "code",
    scope: tx.scope || "openid profile email",
    state: tx.state,
    code_challenge_method: tx.codeChallengeMethod || "S256",
  });
  if (tx.codeChallenge) authQuery.set("code_challenge", tx.codeChallenge);
  if (tx.nonce) authQuery.set("nonce", tx.nonce);
  if (promptTokens.includes("consent")) authQuery.set("prompt", "consent");

  const authRes = await dispatchAuthorizedRequest(
    new Request(`${config.auth.baseURL}/api/auth/oauth2/authorize?${authQuery.toString()}`, {
      headers: { origin: config.frontendUrl },
    })
  );

  let location = authRes.headers.get("location");
  if (!location && authRes.status === 200) {
    const j = await authRes.clone().json().catch(() => null);
    if (j?.redirect === true && typeof j.url === "string") location = j.url;
  }
  if (!location) {
    return { status: 500, body: { error: "server_error", code: "ERR_AUTHORIZE_DISPATCH_FAILED", requestId } };
  }

  const locUrl = new URL(location, config.auth.baseURL);
  if (locUrl.pathname.includes("/consent")) {
    const signedOauthQuery = locUrl.search.slice(1);
    locUrl.searchParams.set("oauth_query", signedOauthQuery);
    locUrl.searchParams.set("transaction_id", bound.transactionId);
    locUrl.searchParams.set("selection_revision", String(bound.selectionRevision));
    return {
      status: 200,
      body: { selected: true, requiresConsent: true, redirectTo: `${locUrl.pathname}${locUrl.search}`, selectionRevision: bound.selectionRevision, requestId },
    };
  }

  const code = locUrl.searchParams.get("code");
  if (code) {
    const fenced = await finalizeAuthorizeCodeWithFence(database, {
      clientId: clientDoc.clientId,
      expectedClientType: clientDoc.clientType,
      expectedCredentialVersion: typeof clientDoc.credentialVersion === "number" ? clientDoc.credentialVersion : 1,
    }, {
      code, clientId: clientDoc.clientId, redirectUri: tx.redirectUri, codeChallenge: tx.codeChallenge,
      codeChallengeMethod: tx.codeChallengeMethod || "S256", userId: verified.userId,
      tokenVersion: typeof userDoc?.tokenVersion === "number" ? userDoc.tokenVersion : verified.tokenVersion,
      transactionId: bound.transactionId,
      sessionId: verified.sessionId,
    }, {
      transactionId: bound.transactionId,
      expectedSelectionRevision: bound.selectionRevision,
      expectedSessionId: verified.sessionId,
      expectedEntryId: verified.entryId,
      expectedBrowserSetId: setDoc.setId,
      expectedUserId: verified.userId,
    });
    if (!fenced) {
      await purgeAuthorizationCodeOnCommitFailure(database, code).catch(() => {});
      return { status: 401, body: { error: "unauthorized", code: "ERR_SESSION_REVOKED", requestId } };
    }
  }

  return {
    status: 200,
    body: { selected: true, requiresConsent: false, redirectTo: location, selectionRevision: bound.selectionRevision, requestId },
  };
}
