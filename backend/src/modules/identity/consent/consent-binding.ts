import type { Db } from "mongodb";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { findActiveBrowserSet } from "../sessions/browser-session-registry";
import { resolveVerifiedBrowserEntryForDispatch, type VerifiedBrowserEntry } from "../sessions/session-adapter";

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
    (tx.browserSetId !== undefined && tx.browserSetId !== null) ||
    (tx.selectedEntryId !== undefined && tx.selectedEntryId !== null) ||
    (tx.selectedUserId !== undefined && tx.selectedUserId !== null) ||
    (tx.selectedSessionId !== undefined && tx.selectedSessionId !== null);
  const rev = tx.selectionRevision;
  const validRev = typeof rev === "number" && Number.isSafeInteger(rev) && rev >= 0;
  const revPositive = validRev && rev >= 1;

  if (!hasAnyNullOrSetField && (!validRev ? rev === undefined || rev === null : rev === 0)) {
    return "unbound";
  }
  if (hasSet && hasEntry && hasUser && hasSession && revPositive) {
    return "bound";
  }
  return "partial";
}

export function parseExpectedRevision(
  raw: unknown
): { provided: false } | { provided: true; valid: true; value: number } | { provided: true; valid: false } {
  if (raw === undefined || raw === null || raw === "") {
    return { provided: false };
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) return { provided: true, valid: false };
    return { provided: true, valid: true, value: raw === 0 ? 0 : raw };
  }
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    const value = Number(raw.trim());
    if (!Number.isSafeInteger(value) || value < 0) return { provided: true, valid: false };
    return { provided: true, valid: true, value: value === 0 ? 0 : value };
  }
  return { provided: true, valid: false };
}

export type BoundTransactionCheckResult =
  | { ok: true; verified: VerifiedBrowserEntry; userDoc: any; setId: string; expectedRevision: number | undefined }
  | { ok: false; status: 400 | 401 | 409; code: string; message: string; currentRevision?: number };

export async function validateBoundConsentTransaction(params: {
  database: Db;
  rawBrowserProof: string | undefined;
  tx: any;
  expectedRevision?: number;
  requireExpectedRevision?: boolean;
}): Promise<BoundTransactionCheckResult> {
  const { database, rawBrowserProof, tx, expectedRevision, requireExpectedRevision = false } = params;
  const kind = classifyTransactionBinding(tx);
  if (kind !== "bound") {
    return { ok: false, status: 401, code: "ERR_TX_PARTIAL_BINDING", message: "OAuth transaction binding is incomplete or invalid" };
  }
  if (requireExpectedRevision && expectedRevision === undefined) {
    return {
      ok: false,
      status: 400,
      code: "ERR_REVISION_REQUIRED",
      message: "Explicit expectedRevision is required for account-bound consent or continuation",
    };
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
    expectedRevision,
  };
}

/**
 * Verifies that an unbound ambient SSO consent submission matches the user and session
 * previously displayed for this transaction (and any client-echoed expectedUserId).
 */
export function checkAmbientConsentConsistency(params: {
  tx: any;
  ambientUserId: string;
  ambientSessionId?: string;
  expectedUserId?: string;
}): { ok: true } | { ok: false; status: 409; code: string; message: string } {
  const { tx, ambientUserId, ambientSessionId, expectedUserId } = params;
  if (tx?.userId && tx.userId !== ambientUserId) {
    return { ok: false, status: 409, code: "ERR_IDENTITY_CHANGED", message: "Signed-in account changed. Restart sign-in from the application." };
  }
  if (tx?.ambientConsentUserId) {
    if (tx.ambientConsentUserId !== ambientUserId) {
      return { ok: false, status: 409, code: "ERR_IDENTITY_CHANGED", message: "Signed-in account changed since consent was displayed." };
    }
    if (tx.ambientConsentSessionId && ambientSessionId && tx.ambientConsentSessionId !== ambientSessionId) {
      return { ok: false, status: 409, code: "ERR_IDENTITY_CHANGED", message: "Signed-in session changed since consent was displayed." };
    }
    if (tx.ambientConsentSessionId && !ambientSessionId) {
      return { ok: false, status: 409, code: "ERR_IDENTITY_CHANGED", message: "Active session could not be matched to the displayed consent session." };
    }
  }
  if (expectedUserId && expectedUserId !== ambientUserId) {
    return { ok: false, status: 409, code: "ERR_IDENTITY_CHANGED", message: "Signed-in account no longer matches the account displayed for consent." };
  }
  return { ok: true };
}
