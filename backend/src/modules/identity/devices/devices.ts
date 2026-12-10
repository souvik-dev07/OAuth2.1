import crypto from "node:crypto";
import type { Context } from "hono";
import { getCookie } from "hono/cookie";
import { ObjectId } from "mongodb";
import { getDb } from "../../../infrastructure/database/mongo";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { config } from "../../../config";
import { getBrowserSessionCookieName } from "../sessions/browser-session-registry";
import { attachOrdinaryBrowserSessionToResponse } from "../sessions/session-adapter";
import { IdentityContextError, resolveOwnerDashboardContext } from "../contexts/owner-contexts";
import { claimMatchedTotpStep, TotpReplayError } from "../../authentication/mfa/totp-replay-guard";
import { recordAuthEvent } from "../../../infrastructure/database/state";
import { getTrustedClientIp } from "../../../security/validation/security";
import { isAccountDeniedInLedger } from "../../../security/policies/account-eligibility";
import {
  listTrustedDevices,
  revokeTrustedDevice,
  revokeWebAuthnCredential,
  registerTrustedDevice,
} from "../../../security/device/trusted-devices";
import {
  issueWebAuthnChallenge,
  verifyWebAuthnRegistration,
  verifyWebAuthnAssertion,
} from "../../../security/device/webauthn";
import { DEVICE_BINDING_COOKIE, extractCoarseDeviceSignals } from "../../../security/device/device-risk";

const RECENT_AUTH_MS = 5 * 60 * 1000;

async function resolveOwner(c: Context, database: any) {
  try {
    const { verified } = await resolveOwnerDashboardContext({
      database,
      engine: authProvider,
      rawBrowserProof: getCookie(c, getBrowserSessionCookieName()),
      rawContextHandle: c.req.header("x-identity-context"),
      requiredPurpose: "owner_dashboard",
    });
    return { ok: true as const, userId: verified.userId, sessionId: verified.sessionId, label: verified.label };
  } catch (err) {
    if (err instanceof IdentityContextError) {
      return { ok: false as const, response: c.json({ error: err.code, message: err.message }, err.status as any) };
    }
    throw err;
  }
}

export async function handleListDevices(c: Context): Promise<Response> {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  const [devices, credentials] = await Promise.all([
    listTrustedDevices(database, owner.userId),
    database
      .collection("webauthn_credentials")
      .find(
        { userId: owner.userId },
        { projection: { _id: 0, credentialId: 1, deviceName: 1, isSyncedPasskey: 1, status: 1, createdAt: 1, lastUsedAt: 1, revokedAt: 1 } }
      )
      .toArray(),
  ]);
  return c.json({ devices, webauthnCredentials: credentials });
}

export async function handleRevokeDevice(c: Context): Promise<Response> {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  const deviceId = c.req.param("deviceId") || "";
  if (!deviceId) return c.json({ error: "invalid_request" }, 400);
  const revoked = await revokeTrustedDevice(database, owner.userId, deviceId);
  if (!revoked) return c.json({ error: "not_found" }, 404);
  return c.json({ revoked: true, deviceId });
}

function resolveWebAuthnOriginAndRpId(c: Context): { ok: true; origin: string; rpId: string } | { ok: false; response: Response } {
  const rawOrigin = c.req.header("origin") || config.frontendUrl;
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    return { ok: false, response: c.json({ error: "invalid_origin", message: "Invalid request origin" }, 403) };
  }
  const origin = parsed.origin;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1";
  const allowed = config.webauthn.allowedOrigins.includes(origin) || (config.env !== "production" && isLoopback);
  if (!allowed) {
    return { ok: false, response: c.json({ error: "origin_not_allowed", message: "WebAuthn origin is not allowlisted" }, 403) };
  }
  const explicitRpId = (process.env.WEBAUTHN_RP_ID || "").trim().toLowerCase();
  const rpId = explicitRpId || (config.env !== "production" ? host : config.webauthn.rpId.toLowerCase());
  if (host !== rpId && !host.endsWith(`.${rpId}`)) {
    return { ok: false, response: c.json({ error: "rp_id_mismatch", message: "WebAuthn origin does not match configured RP ID" }, 403) };
  }
  return { ok: true, origin, rpId };
}

export async function handleRevokeCredential(c: Context): Promise<Response> {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;
  const credentialId = c.req.param("credentialId") || "";
  if (!credentialId) return c.json({ error: "invalid_request" }, 400);
  const revoked = await revokeWebAuthnCredential(database, owner.userId, credentialId);
  if (!revoked) return c.json({ error: "not_found" }, 404);
  return c.json({ revoked: true, credentialId });
}

export async function handleWebAuthnRegisterOptions(c: Context): Promise<Response> {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  // Require recent authentication (< 5 min) for credential enrollment
  const sessFilters: any[] = [{ id: owner.sessionId }];
  if (ObjectId.isValid(owner.sessionId) && owner.sessionId.length === 24) {
    sessFilters.push({ _id: new ObjectId(owner.sessionId) });
  }
  const sess = await database.collection("session").findOne({ $or: sessFilters });
  const authTime = sess?.createdAt ? new Date(sess.createdAt).getTime() : (sess?.updatedAt ? new Date(sess.updatedAt).getTime() : 0);
  if (!authTime || Date.now() - authTime > RECENT_AUTH_MS) {
    return c.json({ error: "recent_auth_required", message: "Re-authenticate before enrolling a device" }, 403);
  }

  const resolved = resolveWebAuthnOriginAndRpId(c);
  if (!resolved.ok) return resolved.response;
  const { origin, rpId } = resolved;
  const issued = await issueWebAuthnChallenge(database, {
    userId: owner.userId,
    purpose: "register",
    rpId,
    origin,
  });
  return c.json({
    ...issued,
    rpId,
    user: {
      id: Buffer.from(owner.userId, "utf8").toString("base64url"),
      name: owner.label || owner.userId,
      displayName: owner.label || "SWYRA Account",
    },
  });
}

export async function handleWebAuthnRegisterVerify(c: Context): Promise<Response> {
  const database = await getDb();
  const owner = await resolveOwner(c, database);
  if (!owner.ok) return owner.response;

  const body = await c.req.json().catch(() => null);
  if (!body?.challengeId || !body?.clientDataJSON || !body?.attestationObject) {
    return c.json({ error: "invalid_request" }, 400);
  }

  try {
    const reg = await verifyWebAuthnRegistration(database, {
      userId: owner.userId,
      challengeId: String(body.challengeId),
      clientDataJSON: String(body.clientDataJSON),
      attestationObject: String(body.attestationObject),
      deviceName: typeof body.deviceName === "string" ? body.deviceName : undefined,
      requireUserVerification: true,
    });
    const rawDev = getCookie(c, DEVICE_BINDING_COOKIE) || crypto.randomBytes(24).toString("base64url");
    const signals = extractCoarseDeviceSignals(c.req.raw.headers, rawDev);
    if (signals.deviceKeyDigest) {
      await registerTrustedDevice(database, {
        userId: owner.userId,
        deviceKeyDigest: signals.deviceKeyDigest,
        uaFamily: signals.uaFamily,
        ipPrefix: signals.ipPrefix,
        credentialId: reg.credentialId,
        label: typeof body.deviceName === "string" ? body.deviceName : undefined,
      }).catch(() => {});
    }
    return c.json(reg, 201);
  } catch (err: any) {
    return c.json({ error: "webauthn_verification_failed", message: err?.message || "Invalid attestation" }, 400);
  }
}

export async function handleWebAuthnAssertOptions(c: Context): Promise<Response> {
  const database = await getDb();
  const body = await c.req.json().catch(() => null);
  let userId = typeof body?.userId === "string" ? body.userId : "";
  let purpose: "authenticate" | "step_up" = body?.purpose === "step_up" ? "step_up" : "authenticate";

  let parentStepUpChallengeId: string | undefined;
  if (!userId && typeof body?.stepUpChallengeId === "string" && body.stepUpChallengeId) {
    const stepUp = await database.collection("device_step_up_challenges").findOne({
      challengeId: body.stepUpChallengeId,
      status: "pending",
      expiresAt: { $gt: new Date() },
    });
    if (!stepUp) return c.json({ error: "invalid_or_expired_challenge" }, 404);
    userId = String(stepUp.userId);
    purpose = "step_up";
    parentStepUpChallengeId = String(stepUp.challengeId);
  }
  if (!userId) return c.json({ error: "invalid_request" }, 400);

  const resolved = resolveWebAuthnOriginAndRpId(c);
  if (!resolved.ok) return resolved.response;
  const { origin, rpId } = resolved;
  const [issued, creds] = await Promise.all([
    issueWebAuthnChallenge(database, {
      userId,
      purpose,
      rpId,
      origin,
      parentStepUpChallengeId,
    }),
    database
      .collection("webauthn_credentials")
      .find({ userId, status: "active" }, { projection: { _id: 0, credentialId: 1 } })
      .toArray(),
  ]);
  return c.json({
    ...issued,
    rpId,
    allowCredentials: creds.map((cr: any) => ({ id: cr.credentialId, type: "public-key" })),
  });
}

export async function handleWebAuthnAssertVerify(c: Context): Promise<Response> {
  const database = await getDb();
  const body = await c.req.json().catch(() => null);
  if (!body?.userId || !body?.challengeId || !body?.credentialId || !body?.clientDataJSON || !body?.authenticatorData || !body?.signature) {
    return c.json({ error: "invalid_request" }, 400);
  }
  try {
    const res = await verifyWebAuthnAssertion(database, {
      userId: String(body.userId),
      challengeId: String(body.challengeId),
      purpose: body.purpose === "step_up" ? "step_up" : "authenticate",
      credentialId: String(body.credentialId),
      clientDataJSON: String(body.clientDataJSON),
      authenticatorData: String(body.authenticatorData),
      signature: String(body.signature),
    });
    return c.json({ verified: true, ...res });
  } catch (err: any) {
    return c.json({ error: "webauthn_assertion_failed", message: err?.message || "Invalid assertion" }, 401);
  }
}

export async function handleVerifyLoginStepUp(c: Context): Promise<Response> {
  const database = await getDb();
  const body = await c.req.json().catch(() => null);
  const challengeId = typeof body?.challengeId === "string" ? body.challengeId.trim() : "";
  if (!challengeId) {
    return c.json({ error: "invalid_request", message: "challengeId is required" }, 400);
  }

  const challenge = await database.collection("device_step_up_challenges").findOne({ challengeId });
  if (!challenge) {
    return c.json({ error: "invalid_challenge", message: "Step-up challenge not found" }, 404);
  }
  if (challenge.status !== "pending") {
    return c.json({ error: "challenge_already_used", message: "Step-up challenge already consumed" }, 409);
  }
  if (new Date(challenge.expiresAt).getTime() <= Date.now()) {
    return c.json({ error: "challenge_expired", message: "Step-up challenge expired" }, 401);
  }

  const incomingDev = getCookie(c, DEVICE_BINDING_COOKIE);
  const signals = extractCoarseDeviceSignals(c.req.raw.headers, incomingDev);
  if (challenge.uaFamily && signals.uaFamily !== challenge.uaFamily) {
    return c.json({ error: "context_mismatch", message: "Browser context mismatch for step-up challenge" }, 403);
  }
  if (challenge.deviceKeyDigest && signals.deviceKeyDigest !== challenge.deviceKeyDigest) {
    return c.json({ error: "context_mismatch", message: "Device binding mismatch for step-up challenge" }, 403);
  }

  let verifiedCredentialId: string | undefined;
  let factorUsed: "webauthn" | "totp" | null = null;

  if (body?.webauthn && typeof body.webauthn === "object") {
    const w = body.webauthn;
    if (!w.challengeId || !w.credentialId || !w.clientDataJSON || !w.authenticatorData || !w.signature) {
      return c.json({ error: "invalid_request", message: "Incomplete WebAuthn assertion payload" }, 400);
    }
    try {
      const res = await verifyWebAuthnAssertion(database, {
        userId: String(challenge.userId),
        challengeId: String(w.challengeId),
        purpose: "step_up",
        expectedParentStepUpChallengeId: challengeId,
        credentialId: String(w.credentialId),
        clientDataJSON: String(w.clientDataJSON),
        authenticatorData: String(w.authenticatorData),
        signature: String(w.signature),
        requireUserVerification: true,
      });
      verifiedCredentialId = res.credentialId;
      factorUsed = "webauthn";
    } catch (err: any) {
      return c.json({ error: "webauthn_assertion_failed", message: err?.message || "Invalid passkey assertion" }, 401);
    }
  } else if (typeof body?.totpCode === "string" && body.totpCode.trim()) {
    const uFilters: any[] = [{ userId: challenge.userId }];
    if (ObjectId.isValid(challenge.userId) && challenge.userId.length === 24) {
      uFilters.push({ userId: new ObjectId(challenge.userId) });
    }
    const twoFactorDoc = await database.collection("twoFactor").findOne({ $or: uFilters });
    if (!twoFactorDoc?.secret || twoFactorDoc.verified === false) {
      return c.json({ error: "mfa_not_enrolled", message: "TOTP MFA is not enrolled on this account" }, 401);
    }
    try {
      const ctx = await (authProvider as any).$context;
      const matched = await claimMatchedTotpStep({
        database,
        userId: String(challenge.userId),
        code: body.totpCode.trim(),
        encryptedSecret: twoFactorDoc.secret,
        engineSecret: ctx.secretConfig || ctx.secret,
      });
      if (matched === null) {
        return c.json({ error: "invalid_totp_code", message: "Invalid verification code" }, 401);
      }
      factorUsed = "totp";
    } catch (err: any) {
      if (err instanceof TotpReplayError) {
        return c.json({ error: "conflict", code: err.code, message: err.message }, 409);
      }
      throw err;
    }
  } else {
    return c.json({ error: "verification_factor_required", message: "Provide a WebAuthn assertion or TOTP code" }, 400);
  }

  const now = new Date();
  const consumed = await database.collection("device_step_up_challenges").findOneAndUpdate(
    { challengeId, userId: challenge.userId, status: "pending", expiresAt: { $gt: now } },
    { $set: { status: "consumed", consumedAt: now, factorUsed } },
    { returnDocument: "after" }
  );
  const consumedDoc = (consumed as any)?.value ?? consumed;
  if (!consumedDoc || consumedDoc.status !== "consumed") {
    return c.json({ error: "challenge_already_used", message: "Step-up challenge already consumed" }, 409);
  }

  const userFilters: any[] = [{ id: challenge.userId }];
  if (ObjectId.isValid(challenge.userId) && challenge.userId.length === 24) {
    userFilters.push({ _id: new ObjectId(challenge.userId) });
  }
  const userDoc = await database.collection("user").findOne({ $or: userFilters });
  if (
    !userDoc ||
    userDoc.banned ||
    userDoc.disabled === true ||
    userDoc.isActive === false ||
    userDoc.status === "deleting" ||
    userDoc.status === "deleted" ||
    Boolean(userDoc.deletedAt) ||
    userDoc.compromisedCredential === true ||
    (await isAccountDeniedInLedger(database, String(challenge.userId)))
  ) {
    return c.json({ error: "account_unavailable" }, 403);
  }
  const currentTokenVersion = typeof userDoc.tokenVersion === "number" ? userDoc.tokenVersion : 1;
  if (typeof challenge.tokenVersion === "number" && challenge.tokenVersion !== currentTokenVersion) {
    return c.json({ error: "challenge_stale", message: "Credentials or security state changed; sign in again" }, 401);
  }
  if (challenge.deviceKeyDigest) {
    const devStatus = await database.collection("trusted_devices").findOne({
      userId: String(challenge.userId),
      deviceKeyDigest: challenge.deviceKeyDigest,
      status: "revoked",
    });
    if (devStatus) {
      return c.json({ error: "device_revoked", message: "This device has been revoked" }, 403);
    }
  }

  const rawIp = getTrustedClientIp(c.req.raw.headers, config.trustedProxyCidrs);
  const safeIp = rawIp && rawIp !== "unknown" ? rawIp : null;
  const ua = c.req.header("user-agent");
  const safeUa = ua ? ua.slice(0, 128) : null;

  const ctx = await (authProvider as any).$context;
  const createdSession = await ctx.internalAdapter.createSession(
    String(challenge.userId),
    undefined,
    false,
    { ipAddress: safeIp, userAgent: safeUa }
  );

  const sig = crypto.createHmac("sha256", ctx.secret).update(createdSession.token).digest("base64");
  const cookieName =
    ctx.authCookies?.sessionToken?.name ||
    (config.env === "production" ? "__Secure-better-auth.session_token" : "better-auth.session_token");
  const signedCookie = encodeURIComponent(`${createdSession.token}.${sig}`);
  const secureFlag = config.env === "production" ? "; Secure" : "";
  const sameSite = config.env === "production" ? "None" : "Lax";

  const rotatedDev = crypto.randomBytes(24).toString("base64url");
  const nextSignals = extractCoarseDeviceSignals(c.req.raw.headers, rotatedDev);

  const initialRes = new Response(
    JSON.stringify({
      status: true,
      verified: true,
      factorUsed,
      user: {
        id: String(challenge.userId),
        email: userDoc.email,
        name: userDoc.name,
        username: userDoc.username ?? null,
        role: userDoc.role ?? "user",
      },
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Set-Cookie": `${cookieName}=${signedCookie}; Path=/; HttpOnly; SameSite=${sameSite}${secureFlag}`,
      },
    }
  );

  const attached = await attachOrdinaryBrowserSessionToResponse({
    database,
    res: initialRes,
    rawBrowserProof: getCookie(c, getBrowserSessionCookieName()),
    userDoc: { ...userDoc, id: String(challenge.userId) },
  });

  const finalHeaders = new Headers(attached.response.headers);
  finalHeaders.append("Set-Cookie", `${DEVICE_BINDING_COOKIE}=${rotatedDev}; Path=/; HttpOnly; SameSite=Lax${secureFlag}`);

  const sessionId = attached.sessionId || (createdSession.id ? String(createdSession.id) : null);
  try {
    if (!sessionId || !ObjectId.isValid(sessionId)) {
      throw new Error("Missing valid created sessionId");
    }
    const upd = await database.collection("session").updateOne(
      { _id: new ObjectId(sessionId) },
      { $set: { deviceBinding: nextSignals, twoFactorVerified: true, mfaVerifiedAt: now } }
    );
    if (upd.matchedCount !== 1) {
      throw new Error("Failed to bind security metadata to created session");
    }
  } catch (err) {
    let cleanedUp = false;
    try {
      const d1 = await database.collection("session").deleteOne({ token: createdSession.token });
      cleanedUp = d1.deletedCount > 0;
      if (sessionId && ObjectId.isValid(sessionId)) {
        const d2 = await database.collection("session").deleteOne({ _id: new ObjectId(sessionId) });
        cleanedUp = cleanedUp || d2.deletedCount > 0;
      }
    } catch {
      cleanedUp = false;
    }
    if (!cleanedUp) {
      // Fail closed if compensating session deletion also failed: invalidate via monotonic tokenVersion bump
      const uFilters: any[] = [{ id: String(challenge.userId) }];
      if (ObjectId.isValid(String(challenge.userId)) && String(challenge.userId).length === 24) {
        uFilters.push({ _id: new ObjectId(String(challenge.userId)) });
      }
      await database.collection("user").updateOne(
        { $or: uFilters },
        { $set: { tokensRevokedBefore: new Date(), updatedAt: new Date() }, $inc: { tokenVersion: 1 } }
      ).catch(() => {});
    }
    return c.json({ error: "session_binding_failed", message: "Unable to finalize authenticated session" }, 500);
  }

  if (body?.trustDevice !== false && nextSignals.deviceKeyDigest) {
    await registerTrustedDevice(database, {
      userId: String(challenge.userId),
      deviceKeyDigest: nextSignals.deviceKeyDigest,
      uaFamily: nextSignals.uaFamily,
      ipPrefix: nextSignals.ipPrefix,
      credentialId: verifiedCredentialId,
      trustLevel: factorUsed === "webauthn" ? "cryptographic" : "mfa_verified",
      now,
    });
  }

  await recordAuthEvent({
    eventType: "sign_in",
    outcome: "success",
    sessionId,
    userId: String(challenge.userId),
    ipAddress: safeIp,
    userAgent: safeUa,
    details: { stepUpVerified: true, factorUsed },
  });

  return new Response(attached.response.body, {
    status: attached.response.status,
    statusText: attached.response.statusText,
    headers: finalHeaders,
  });
}
