import { createMiddleware } from "hono/factory";
import crypto from "node:crypto";
import { isAnyAdmin } from "./admin-roles";
import { getAuthenticatedUser } from "./admin-user";

/**
 * Authoritative Administrative MFA Policy Enforcement (Slice 3).
 *
 * Rules:
 * 1. Both super-admin and app-admin roles MUST have enrolled TOTP (twoFactorEnabled === true).
 * 2. Unenrolled administrators receive setup-only authority (can only access setup/recovery routes).
 * 3. Enrolled administrators must have completed MFA in the current session/token.
 * 4. Enrollment flags alone do not prove completed MFA.
 */
export function checkAdminMfa(c: any, user: any, session: any, reqId: string): Response | null {
  if (!isAnyAdmin(user)) return null;

  const path = c.req.path || "";
  const isSetupRoute =
    path.startsWith("/api/auth/two-factor") ||
    path.startsWith("/api/admin/two-factor") ||
    path === "/api/admin/me" ||
    path === "/api/auth/sign-out";

  // 1. Mandatory Enrollment Check
  if (user.twoFactorEnabled !== true) {
    if (!isSetupRoute) {
      return c.json(
        {
          error: "mfa_required",
          code: "ERR_MFA_ENROLLMENT_REQUIRED",
          message: "MFA enrollment is required for administrative accounts. Access is restricted to setup operations until TOTP is enrolled.",
          requestId: reqId,
        },
        403
      );
    }
  } else {
    // 2. Completed Verification Check for Current Session
    const isMfaCompleted = Boolean(session?.twoFactorVerified === true);
    if (!isMfaCompleted) {
      if (!isSetupRoute) {
        return c.json(
          {
            error: "mfa_required",
            code: "ERR_MFA_REQUIRED",
            message: "Two-factor authentication must be completed before accessing administrative operations.",
            requestId: reqId,
          },
          403
        );
      }
    }
  }

  return null;
}

export const requireRecentMfa = createMiddleware(async (c, next) => {
  const reqId = c.get("requestId") || c.req.header("x-request-id") || crypto.randomUUID();
  let user = c.get("user");
  let session = c.get("session");
  if (!session || !user) {
    const auth = await getAuthenticatedUser(c);
    user = auth?.user;
    session = auth?.session;
  }

  const resolvedUserId = user ? String(user.id || user._id || "") : "";
  const resolvedSessionId = session ? String(session.id || session._id || "") : "";
  const expectedUserId = (c.req.header("x-expected-admin-user-id") || "").trim();
  const expectedSessionId = (c.req.header("x-expected-admin-session-id") || "").trim();
  if (
    (expectedUserId && expectedUserId !== resolvedUserId) ||
    (expectedSessionId && expectedSessionId !== resolvedSessionId)
  ) {
    return c.json(
      {
        error: "session_actor_mismatch",
        code: "ERR_SESSION_ACTOR_MISMATCH",
        message: "Authenticated account or session changed before this operation could complete.",
        requestId: reqId,
      },
      403
    );
  }

  const rawMfa = session?.mfaVerifiedAt;
  const mfaVerifiedAt =
    rawMfa instanceof Date
      ? rawMfa.getTime()
      : typeof rawMfa === "string" || typeof rawMfa === "number"
        ? new Date(rawMfa).getTime()
        : NaN;
  const now = Date.now();
  const MAX_MFA_AGE_MS = 5 * 60 * 1000; // 5 minutes

  if (
    !Number.isFinite(mfaVerifiedAt) ||
    mfaVerifiedAt <= 0 ||
    mfaVerifiedAt > now ||
    now - mfaVerifiedAt > MAX_MFA_AGE_MS
  ) {
    return c.json(
      {
        error: "mfa_step_up_required",
        code: "ERR_MFA_STEP_UP_REQUIRED",
        message: "Recent two-factor authentication (< 5 minutes) is required for sensitive administrative operations.",
        userId: resolvedUserId || undefined,
        sessionId: resolvedSessionId || undefined,
        requestId: reqId,
      },
      403
    );
  }
  return next();
});
