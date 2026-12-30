import crypto from "node:crypto";
import { getCookie } from "hono/cookie";
import { ObjectId } from "mongodb";
import { DEVICE_BINDING_COOKIE, extractCoarseDeviceSignals } from "../../../security/device/device-risk";
import {
  evaluatePreIssuanceLoginRisk,
  recordAuthoritativeLoginFailure,
  recordObservedDevice,
} from "../../../security/device/trusted-devices";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import {
    getOAuthTransaction,
    recordAuthEvent,
} from "../../../infrastructure/database/state";
import {
    getTrustedClientIp,
    resolveOAuthClient,
    checkUserAppRegistration,
    checkUserHasAppAccess,
    hasDangerousMongoKeys,
} from "../../../security/validation/security";
import { config } from "../../../config";
import { extractClientContext, executeDummyHash } from "../../oauth/clients/client-context";
import { enforceTargetRateLimit } from "./rate-limit";
import { getBrowserSessionCookieName } from "../../identity/sessions/browser-session-registry";
import { attachOrdinaryBrowserSessionToResponse } from "../../identity/sessions/session-adapter";
import { isAccountDeniedInLedger } from "../../../security/policies/account-eligibility";
import {
    checkCompromisedPassword,
    handleCompromisedAccountLockdown,
} from "./compromised-password";

/**
 * Handle password sign-in (/sign-in/email).
 * Enforces rate limiting, dummy timing equalization, private application membership checks,
 * MFA challenge interception, and public application registration.
 */
export async function handleSignInEmail(c: any): Promise<Response> {
    const body = await c.req.raw.clone().json().catch(() => null);

    // Defense against NoSQL operator injection and prototype pollution
    if (body && hasDangerousMongoKeys(body)) {
        return c.json(
            {
                status: false,
                error: "invalid_input",
                message: "Invalid input: operator injection and prototype modification rejected",
            },
            400
        );
    }

    if (body && (body.email !== undefined && typeof body.email !== "string")) {
        return c.json(
            {
                status: false,
                error: "invalid_input",
                message: "Email must be a primitive string",
            },
            400
        );
    }

    const clientCtx = await extractClientContext(c, body);
    const clientId = clientCtx.clientId;
    const database = await getDb();

    const rawIp = getTrustedClientIp(c, config.trustedProxyCidrs);
    const safeIp = rawIp && rawIp !== "unknown" ? rawIp : null;
    const safeUserAgent = c.req.header("user-agent") ? c.req.header("user-agent")!.slice(0, 128) : null;
    const targetIdentifier = typeof body?.email === "string" ? body.email.toLowerCase().trim().slice(0, 256) : null;

    // STRICT FAIL-CLOSED: Validate client identifier FIRST whenever provided
    let clientDoc: any = null;
    let canonicalClientId: string | null = null;
    if (clientId) {
        clientDoc = await resolveOAuthClient(database, clientId);
        if (!clientDoc || clientDoc.disabled || clientDoc.isAmbiguous) {
            await recordAuthEvent({
                eventType: "sign_in",
                outcome: "denied",
                clientId,
                targetIdentifier,
                ipAddress: safeIp,
                userAgent: safeUserAgent,
                reason: clientDoc?.disabled ? "client_disabled" : (clientDoc?.isAmbiguous ? "client_ambiguous" : "invalid_client"),
            });
            return c.json(
                {
                    status: false,
                    error: "invalid_client",
                    message: "Client application not found, disabled, or ambiguous",
                },
                400
            );
        }
        canonicalClientId = clientDoc.clientId;
    }

    const boundClientId = (clientCtx.isBoundOAuthFlow && canonicalClientId) ? canonicalClientId : null;
    const boundClientName = (clientCtx.isBoundOAuthFlow && clientDoc) ? (clientDoc.client_name || clientDoc.name || null) : null;
    let lookedUpUser: any = null;

    if (body?.email && typeof body.email === "string") {
        const normalizedEmail = body.email.toLowerCase().trim();

        const rateLimitResult = await enforceTargetRateLimit(normalizedEmail, {
            targetIdentifier,
            clientId: boundClientId,
            clientName: boundClientName,
            ipAddress: safeIp,
            userAgent: safeUserAgent,
        });

        if (!rateLimitResult.allowed && rateLimitResult.errorResponse) {
            return c.json(
                {
                    error: rateLimitResult.errorResponse.error,
                    message: rateLimitResult.errorResponse.message,
                },
                rateLimitResult.errorResponse.status
            );
        }

        const user = await database.collection("user").findOne({ email: normalizedEmail });
        lookedUpUser = user;
        if (!user) {
            // Equalize CPU timing with real password verification
            await executeDummyHash();
        } else if (user.disabled === true || user.isActive === false || user.banned === true || user.status === "deleting" || user.status === "deleted" || Boolean(user.deletedAt) || (await isAccountDeniedInLedger(database, String(user.id || user._id)))) {
            await executeDummyHash();
            await recordAuthEvent({
                eventType: "sign_in",
                outcome: "denied",
                userId: String(user.id || user._id),
                targetIdentifier,
                clientId: boundClientId,
                clientName: boundClientName,
                ipAddress: safeIp,
                userAgent: safeUserAgent,
                reason: "account_disabled",
            });
            return c.json(
                {
                    status: false,
                    error: "access_denied",
                    message: "This account has been deactivated or disabled",
                },
                401
            );
        } else if (clientDoc && (clientDoc.accessPolicy === "private" || (clientDoc.accessPolicy !== "open" && clientDoc.isPublic === false)) && canonicalClientId && clientCtx.isBoundOAuthFlow) {
            // Private application: verify authorization boundary before proceeding
            const hasAccess = await checkUserHasAppAccess(database, user, canonicalClientId);

            if (!hasAccess) {
                await recordAuthEvent({
                    eventType: "sign_in",
                    outcome: "denied",
                    userId: String(user.id || user._id),
                    targetIdentifier,
                    clientId: canonicalClientId,
                    clientName: clientDoc.client_name || clientDoc.name || null,
                    ipAddress: safeIp,
                    userAgent: safeUserAgent,
                    reason: "private_app_unauthorized",
                });
                return c.json(
                    {
                        status: false,
                        error: "access_denied",
                        message: "Access restricted: This application is in private mode and your account has not been authorized. Please contact an administrator.",
                    },
                    403
                );
            }
        }
        // Pre-issuance suspicious-login risk gate BEFORE Better Auth creates any session
        const incomingDev = getCookie(c, DEVICE_BINDING_COOKIE);
        const preSignals = extractCoarseDeviceSignals(c, incomingDev);
        if (user && typeof body.password === "string") {
            const preRisk = await evaluatePreIssuanceLoginRisk(database, { user, signals: preSignals });
            const requiresCustomStepUp = preRisk.blockLogin || (preRisk.requireStepUp && !user.twoFactorEnabled);
            if (requiresCustomStepUp) {
                const preUserId = String(user.id || user._id);
                const preUserFilters: any[] = [{ userId: preUserId }];
                if (ObjectId.isValid(preUserId) && preUserId.length === 24) {
                    preUserFilters.push({ userId: new ObjectId(preUserId) });
                }
                const credAcc = await database.collection("account").findOne({
                    $or: preUserFilters,
                    providerId: "credential",
                });
                let passwordValid = false;
                if (credAcc && typeof credAcc.password === "string") {
                    const ctx = await (authProvider as any).$context;
                    passwordValid = await ctx.password.verify({
                        hash: credAcc.password,
                        password: body.password,
                    });
                } else {
                    await executeDummyHash();
                }

                if (!passwordValid) {
                    await recordAuthoritativeLoginFailure(database, preUserId);
                    await recordAuthEvent({
                        eventType: "sign_in",
                        outcome: "failure",
                        userId: preUserId,
                        targetIdentifier,
                        clientId: boundClientId,
                        clientName: boundClientName,
                        ipAddress: safeIp,
                        userAgent: safeUserAgent,
                        reason: "invalid_credentials",
                    });
                    return c.json(
                        { status: false, error: "INVALID_EMAIL_OR_PASSWORD", message: "Invalid email or password" },
                        401
                    );
                }

                const challengeId = `stepup_${crypto.randomBytes(12).toString("hex")}`;
                await database.collection("device_step_up_challenges").insertOne({
                    challengeId,
                    userId: preUserId,
                    tokenVersion: typeof user.tokenVersion === "number" ? user.tokenVersion : 1,
                    deviceKeyDigest: preSignals.deviceKeyDigest,
                    uaFamily: preSignals.uaFamily,
                    ipPrefix: preSignals.ipPrefix,
                    reasons: preRisk.reasons,
                    status: "pending",
                    createdAt: new Date(),
                    expiresAt: new Date(Date.now() + 5 * 60 * 1000),
                });
                await recordAuthEvent({
                    eventType: "suspicious_login_challenge",
                    outcome: "denied",
                    userId: preUserId,
                    targetIdentifier,
                    clientId: boundClientId,
                    clientName: boundClientName,
                    ipAddress: safeIp,
                    userAgent: safeUserAgent,
                    reason: preRisk.reasons.join(",") || "suspicious_login",
                });
                return c.json(
                    {
                        status: false,
                        error: "step_up_required",
                        challengeId,
                        reasons: preRisk.reasons,
                        message: "Additional verification required before releasing session",
                    },
                    403
                );
            }
        }
    }

    // Forward authentication request to Better Auth
    let res = await authProvider.handler(c.req.raw);

    // CRITICAL SECURITY INVARIANT: Application membership MUST NEVER mutate before successful authentication
    if (res.status >= 200 && res.status < 300) {
        let authUserId: string | null = null;
        let authUserDoc: any = lookedUpUser;
        if (authUserDoc) {
            authUserId = String(authUserDoc.id || authUserDoc._id);
        } else if (body?.email) {
            try {
                const normalizedEmail = body.email.toLowerCase().trim();
                authUserDoc = await database.collection("user").findOne({ email: normalizedEmail });
                if (authUserDoc) authUserId = String(authUserDoc.id || authUserDoc._id);
            } catch (err) {
                console.error("[SIGNIN] Failed to find user for audit:", err);
            }
        }

        const resClone = res.clone();
        const resJson = await resClone.json().catch(() => null);
        const isTwoFactorRequired = Boolean(resJson?.twoFactorRedirect);

        if (
            authUserId &&
            typeof body?.password === "string" &&
            body.password.length > 0 &&
            (config.identity.passwordScreeningProvider === "offline_dataset" ||
                config.identity.passwordScreeningProvider === "self_hosted_prefix")
        ) {
            const loginScreen = await checkCompromisedPassword(body.password);
            if (loginScreen.compromised) {
                await handleCompromisedAccountLockdown(database, {
                    userId: authUserId,
                    reason: "login_compromised_password",
                    ipAddress: safeIp,
                    userAgent: safeUserAgent,
                });
                return c.json(
                    {
                        status: false,
                        error: "compromised_credential_lockdown",
                        message: "This password has appeared in a known data breach. Please reset your password to continue.",
                    },
                    403
                );
            }
            if (loginScreen.policyResult === "unscreened_fail_closed") {
                return c.json(
                    {
                        status: false,
                        error: "password_screening_unavailable",
                        message: "Password safety screening is temporarily unavailable. Please try again shortly.",
                    },
                    503
                );
            }
        }

        if (isTwoFactorRequired) {
            if (clientCtx.isBoundOAuthFlow && authUserId) {
                const txIdCookie = getCookie(c, "oauth_transaction_id");
                const txIdQuery = c.req.query("transaction_id");
                const state = c.req.query("state");
                const candidateTxId = txIdCookie || txIdQuery;
                if (candidateTxId || state) {
                    try {
                        const tx = await getOAuthTransaction({ transactionId: candidateTxId || undefined, state: state || undefined });
                        if (tx && tx.status === "pending") {
                            await database.collection("oauth_transactions").updateOne(
                                { transactionId: tx.transactionId, status: "pending" },
                                { $set: { userId: authUserId } }
                            );
                        }
                    } catch {}
                }
            }

            await recordAuthEvent({
                eventType: "two_factor_challenge",
                outcome: "success",
                userId: authUserId,
                targetIdentifier,
                clientId: boundClientId,
                clientName: boundClientName,
                ipAddress: safeIp,
                userAgent: safeUserAgent,
                reason: "two_factor_required",
                details: { stage: "two_factor_challenge" },
            });
            return res;
        }

        const attached = await attachOrdinaryBrowserSessionToResponse({
            database,
            res,
            rawBrowserProof: getCookie(c, getBrowserSessionCookieName()),
            userDoc: authUserDoc,
        });
        const sessionId = attached.sessionId;
        res = attached.response;
        if (sessionId && ObjectId.isValid(sessionId)) {
            const existingDev = getCookie(c, DEVICE_BINDING_COOKIE);
            const rawDev = existingDev && existingDev.length >= 16 ? existingDev : crypto.randomBytes(24).toString("base64url");
            if (!existingDev || existingDev.length < 16) {
                const cloned = new Response(res.body, { status: res.status, statusText: res.statusText, headers: new Headers(res.headers) });
                cloned.headers.append("Set-Cookie", `${DEVICE_BINDING_COOKIE}=${rawDev}; Path=/; HttpOnly; SameSite=Lax${config.env === "production" ? "; Secure" : ""}`);
                res = cloned;
            }
            const deviceBinding = extractCoarseDeviceSignals(c, rawDev);
            await Promise.all([
                database.collection("session").updateOne(
                    { _id: new ObjectId(sessionId) },
                    { $set: { deviceBinding, ...(safeIp ? { ipAddress: safeIp } : {}) } }
                ).catch(() => {}),
                authUserId && deviceBinding.deviceKeyDigest
                    ? recordObservedDevice(database, {
                        userId: authUserId,
                        deviceKeyDigest: deviceBinding.deviceKeyDigest,
                        uaFamily: deviceBinding.uaFamily,
                        ipPrefix: deviceBinding.ipPrefix,
                    }).catch(() => {})
                    : Promise.resolve(),
            ]);
        }
        if (attached.capacityExceeded) {
            await recordAuthEvent({
                eventType: "sign_in", outcome: "denied", userId: authUserId, targetIdentifier,
                clientId: boundClientId, clientName: boundClientName, ipAddress: safeIp,
                userAgent: safeUserAgent, reason: "session_set_full",
            });
            return res;
        }

        const isOpen = clientDoc?.accessPolicy === "open" || clientDoc?.isPublic === true;
        if (authUserId && clientDoc && isOpen && canonicalClientId && !config.openAppMembershipBypassEnabled) {
            try {
                const isRegistered = await checkUserAppRegistration(database, authUserId, canonicalClientId);
                if (!isRegistered) {
                    await database.collection("user_app_registrations").insertOne({
                        userId: authUserId,
                        clientId: canonicalClientId,
                        registeredAt: new Date(),
                    }).catch((err: any) => {
                        if (err?.code === 11000) return;
                        throw err;
                    });
                }
            } catch (err) {
                console.error("[SIGNIN] Failed to record public app registration:", err);
            }
        }

        await recordAuthEvent({
            eventType: "sign_in",
            outcome: "success",
            sessionId,
            userId: authUserId,
            targetIdentifier,
            clientId: boundClientId,
            clientName: boundClientName,
            ipAddress: safeIp,
            userAgent: safeUserAgent,
        });
    } else {
        if (lookedUpUser) {
            await recordAuthoritativeLoginFailure(database, String(lookedUpUser.id || lookedUpUser._id));
        }
        await recordAuthEvent({
            eventType: "sign_in",
            outcome: "failure",
            userId: lookedUpUser ? String(lookedUpUser.id || lookedUpUser._id) : null,
            targetIdentifier,
            clientId: boundClientId,
            clientName: boundClientName,
            ipAddress: safeIp,
            userAgent: safeUserAgent,
            reason: "invalid_credentials",
        });
    }

    return res;
}
