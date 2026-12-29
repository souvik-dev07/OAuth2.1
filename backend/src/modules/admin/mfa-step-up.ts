import crypto from "node:crypto";
import type { Context } from "hono";
import { ObjectId } from "mongodb";
import { authProvider } from "../../infrastructure/better-auth/auth";
import { getDb } from "../../infrastructure/database/mongo";
import { recordAuthEvent } from "../../infrastructure/database/state";
import { config } from "../../config";
import { getTrustedClientIp, hasDangerousMongoKeys } from "../../security/validation/security";
import { claimMatchedTotpStep, releaseTotpTimeStep, TotpReplayError } from "../authentication/mfa/totp-replay-guard";
import { digestToken } from "../authentication/registration/registration-crypto";

function idFilters(field: string, value: string): any[] {
  const filters: any[] = [{ [field]: value }];
  if (ObjectId.isValid(value) && value.length === 24) {
    filters.push({ [field]: new ObjectId(value) });
  }
  return filters;
}

export async function handleAdminMfaStepUp(c: Context): Promise<Response> {
  const requestId = (c.get as any)("requestId") || c.req.header("x-request-id") || crypto.randomUUID();
  const user = (c.get as any)("user");
  const session = (c.get as any)("session");
  const authMethod = (c.get as any)("authMethod");

  if (!user || !session || authMethod === "bearer") {
    return c.json(
      {
        error: "forbidden",
        code: "ERR_INTERACTIVE_SESSION_REQUIRED",
        message: "Interactive administrator cookie session is required for MFA step-up.",
        requestId,
      },
      403
    );
  }

  const body = await c.req.raw.clone().json().catch(() => null);
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  if (!body || typeof body !== "object" || hasDangerousMongoKeys(body) || !/^\d{6}$/.test(code)) {
    return c.json(
      {
        error: "invalid_request",
        code: "ERR_INVALID_INPUT",
        message: "Enter a valid 6-digit authenticator code.",
        requestId,
      },
      400
    );
  }

  const userId = String(user.id || user._id || "");
  const sessionId = String(session.id || session._id || "");
  const expectedUserId = (c.req.header("x-expected-admin-user-id") || "").trim();
  const expectedSessionId = (c.req.header("x-expected-admin-session-id") || "").trim();
  if (
    (expectedUserId && expectedUserId !== userId) ||
    (expectedSessionId && expectedSessionId !== sessionId)
  ) {
    return c.json(
      {
        error: "session_actor_mismatch",
        code: "ERR_SESSION_ACTOR_MISMATCH",
        message: "Authenticated account or session changed before verification could complete.",
        requestId,
      },
      403
    );
  }

  if (!userId || !sessionId || user.twoFactorEnabled !== true || session.twoFactorVerified !== true) {
    return c.json(
      {
        error: "mfa_required",
        code: "ERR_MFA_REQUIRED",
        message: "Two-factor authentication must be enrolled and active on this session.",
        requestId,
      },
      403
    );
  }

  const database = await getDb();
  const rlKey = `rl:admin:mfa-step-up:${digestToken(`admin-stepup-v1:${userId}`)}`;
  const now = new Date();
  const windowStart = new Date(now.getTime() - 15 * 60 * 1000);
  const rlDoc = await database.collection("rate_limits").findOneAndUpdate(
    { _id: rlKey as any },
    [
      {
        $set: {
          count: {
            $cond: [
              { $or: [{ $eq: [{ $ifNull: ["$windowStart", new Date(0)] }, new Date(0)] }, { $lt: ["$windowStart", windowStart] }] },
              1,
              { $add: [{ $ifNull: ["$count", 0] }, 1] },
            ],
          },
          windowStart: {
            $cond: [
              { $or: [{ $eq: [{ $ifNull: ["$windowStart", new Date(0)] }, new Date(0)] }, { $lt: ["$windowStart", windowStart] }] },
              now,
              "$windowStart",
            ],
          },
        },
      },
    ],
    { upsert: true, returnDocument: "after" }
  );
  const attempts = (rlDoc as any)?.count ?? (rlDoc as any)?.value?.count ?? 1;
  if (attempts > 10) {
    return c.json(
      {
        error: "too_many_requests",
        code: "ERR_RATE_LIMITED",
        message: "Too many verification attempts. Please wait before trying again.",
        requestId,
      },
      429
    );
  }

  const twoFactorDoc = await database.collection("twoFactor").findOne({
    $or: idFilters("userId", userId),
  });
  if (!twoFactorDoc?.secret || twoFactorDoc.verified === false) {
    return c.json(
      {
        error: "mfa_required",
        code: "ERR_MFA_ENROLLMENT_REQUIRED",
        message: "TOTP enrollment is required before step-up verification.",
        requestId,
      },
      403
    );
  }

  const rawIp = getTrustedClientIp(c, config.trustedProxyCidrs);
  const safeIp = rawIp && rawIp !== "unknown" ? rawIp : null;
  const userAgent = c.req.header("user-agent");
  const safeUserAgent = userAgent ? userAgent.slice(0, 128) : null;

  let claimedStep: number | null = null;
  try {
    const ctx = await authProvider.$context;
    claimedStep = await claimMatchedTotpStep({
      database,
      userId,
      code,
      encryptedSecret: twoFactorDoc.secret,
      engineSecret: (ctx as any).secretConfig || ctx.secret,
    });
  } catch (err) {
    if (err instanceof TotpReplayError) {
      return c.json(
        {
          error: "conflict",
          code: err.code,
          message: err.message,
          requestId,
        },
        409
      );
    }
    throw err;
  }

  if (claimedStep === null) {
    await recordAuthEvent({
      eventType: "two_factor_verify",
      outcome: "failure",
      sessionId: session.id ? String(session.id) : null,
      userId,
      ipAddress: safeIp,
      userAgent: safeUserAgent,
      reason: "invalid_step_up_totp_code",
      details: { method: "totp", purpose: "admin_step_up" },
    });
    return c.json(
      {
        error: "unauthorized",
        code: "INVALID_TWO_FACTOR_CODE",
        message: "Invalid 6-digit authenticator code.",
        requestId,
      },
      401
    );
  }

  const verifiedAt = new Date();
  const sessionFilter: any = session.token
    ? { token: session.token }
    : { $or: [...idFilters("id", String(session.id || "")), ...idFilters("_id", String(session.id || ""))] };
  const updated = await database.collection("session").updateOne(
    {
      ...sessionFilter,
      $and: [
        { $or: idFilters("userId", userId) },
        { twoFactorVerified: true },
        { expiresAt: { $gt: verifiedAt } },
        { revokedAt: null },
        { revoked: { $ne: true } },
      ],
    },
    { $set: { mfaVerifiedAt: verifiedAt } }
  );

  if (updated.matchedCount !== 1) {
    await releaseTotpTimeStep(database, userId, claimedStep, twoFactorDoc.secret);
    return c.json(
      {
        error: "unauthorized",
        code: "ERR_SESSION_INVALID",
        message: "Session is no longer active. Please sign in again.",
        requestId,
      },
      401
    );
  }

  await recordAuthEvent({
    eventType: "two_factor_verify",
    outcome: "success",
    sessionId: session.id ? String(session.id) : null,
    userId,
    ipAddress: safeIp,
    userAgent: safeUserAgent,
    reason: null,
    details: { method: "totp", purpose: "admin_step_up" },
  });

  return c.json({
    verified: true,
    userId,
    sessionId,
    mfaVerifiedAt: verifiedAt.toISOString(),
    requestId,
  });
}
