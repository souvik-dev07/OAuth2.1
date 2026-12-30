import type { Context } from "hono";
import { getCookie } from "hono/cookie";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import { getOAuthTransaction } from "../../../infrastructure/database/state";
import { getHeaders, resolveOAuthClient, checkUserHasAppAccess } from "../../../security/validation/security";
import { config } from "../../../config";
import { finalizeAuthorizeCodeWithFence, purgeAuthorizationCodeOnCommitFailure } from "../tokens/token-linearize";
import { getBrowserSessionCookieName } from "../../identity/sessions/browser-session-registry";
import { dispatchRequestWithBrowserEntry } from "../../identity/sessions/session-adapter";
import { verifySelectedTransactionStillActive } from "../../identity/sessions/oauth-selection";
import {
    checkAmbientConsentConsistency,
    classifyTransactionBinding,
    parseExpectedRevision,
    validateBoundConsentTransaction,
} from "../../identity/consent/consent-binding";

function readRequestRevision(c: Context, body: any, oauthQueryRev: string | null) {
    return parseExpectedRevision(
        body?.expectedRevision ?? body?.selectionRevision ?? c.req.query("selection_revision") ?? oauthQueryRev
    );
}

/**
 * Handle OAuth 2.1 user consent endpoint (/oauth2/consent).
 * Enforces session authentication, complete transaction binding, explicit revision matching
 * for bound transactions, ambient identity consistency, and private application membership.
 */
async function resolveConsentOrContinueSession(
    c: Context,
    database: any,
    tx: any,
    rawBrowserProof: string | undefined,
    expectedRevision?: number,
    expectedUserId?: string
): Promise<{ sessionUser: any; ambientSessionId?: string; useSelectedAdapter: boolean; expectedRevision?: number; errorRes?: Response }> {
    const bindingKind = classifyTransactionBinding(tx);
    if (bindingKind === "partial") {
        return {
            sessionUser: null,
            useSelectedAdapter: true,
            errorRes: c.json({ error: "unauthorized", code: "ERR_TX_PARTIAL_BINDING", error_description: "OAuth transaction binding is incomplete or invalid" }, 401),
        };
    }
    if (bindingKind === "bound") {
        const check = await validateBoundConsentTransaction({
            database,
            rawBrowserProof,
            tx,
            expectedRevision,
            requireExpectedRevision: true,
        });
        if (!check.ok) {
            return {
                sessionUser: null,
                useSelectedAdapter: true,
                errorRes: c.json(
                    {
                        error: check.status === 409 ? "conflict" : check.status === 400 ? "invalid_request" : "unauthorized",
                        code: check.code,
                        error_description: check.message,
                        ...(check.currentRevision !== undefined ? { currentRevision: check.currentRevision } : {}),
                    },
                    check.status
                ),
            };
        }
        return {
            sessionUser: { id: check.verified.userId, role: check.verified.role, ...(check.userDoc || {}) },
            ambientSessionId: check.verified.sessionId,
            useSelectedAdapter: true,
            expectedRevision: check.expectedRevision,
        };
    }
    if (expectedRevision !== undefined && expectedRevision !== 0) {
        return {
            sessionUser: null,
            useSelectedAdapter: false,
            errorRes: c.json({ error: "conflict", code: "ERR_REVISION_CONFLICT", currentRevision: 0 }, 409),
        };
    }
    try {
        const sessionResult = await authProvider.api.getSession({ headers: getHeaders(c) });
        if (sessionResult?.user) {
            const ambientUserId = String(sessionResult.user.id || (sessionResult.user as any)._id);
            const ambientSessionId = sessionResult?.session?.id ? String(sessionResult.session.id) : undefined;
            const consistency = checkAmbientConsentConsistency({
                tx,
                ambientUserId,
                ambientSessionId,
                expectedUserId,
            });
            if (!consistency.ok) {
                return {
                    sessionUser: null,
                    useSelectedAdapter: false,
                    errorRes: c.json({ error: "conflict", code: consistency.code, error_description: consistency.message }, consistency.status),
                };
            }
            const userDoc = await database.collection("user").findOne({
                $or: [{ id: sessionResult.user.id }, { _id: (sessionResult.user as any)._id }, { email: sessionResult.user.email }],
            });
            return { sessionUser: { ...sessionResult.user, ...userDoc }, ambientSessionId, useSelectedAdapter: false };
        }
    } catch {}
    return { sessionUser: null, useSelectedAdapter: false };
}

async function resolveBindingFailureResponse(
    c: Context,
    database: any,
    tx: any,
    expectedRevision: number | undefined,
    fallbackDescription: string
): Promise<Response> {
    if (tx?.transactionId && expectedRevision !== undefined) {
        const latest = await database.collection("oauth_transactions").findOne({
            transactionId: tx.transactionId,
            status: "pending",
            expiresAt: { $gt: new Date() },
            $or: [{ revokedAt: null }, { revokedAt: { $exists: false } }],
        }).catch(() => null);
        if (latest && typeof latest.selectionRevision === "number" && latest.selectionRevision !== expectedRevision) {
            return c.json(
                {
                    error: "conflict",
                    code: "ERR_REVISION_CONFLICT",
                    currentRevision: latest.selectionRevision,
                    error_description: "Selected account changed during consent. Review the current account and retry.",
                },
                409
            );
        }
    }
    return c.json({ error: "unauthorized", code: "ERR_SESSION_REVOKED", error_description: fallbackDescription }, 401);
}

export async function handleOAuthConsent(c: Context) {
    const body = await c.req.raw.clone().json().catch(() => null);
    let clientId: string | null = null;
    let state: string | null = null;
    let oauthQueryRev: string | null = null;
    if (body?.oauth_query && typeof body.oauth_query === "string") {
        try {
            const queryParams = new URLSearchParams(body.oauth_query);
            clientId = queryParams.get("client_id");
            state = queryParams.get("state");
            oauthQueryRev = queryParams.get("selection_revision");
        } catch {}
    }
    if (!state) state = c.req.query("state") || null;

    const parsedRev = readRequestRevision(c, body, oauthQueryRev);
    if (parsedRev.provided && !parsedRev.valid) {
        return c.json({ error: "invalid_request", code: "ERR_INVALID_REVISION", error_description: "selectionRevision must be a non-negative safe integer" }, 400);
    }
    const requestedRevision = parsedRev.provided && parsedRev.valid ? parsedRev.value : undefined;
    const expectedUserId = typeof body?.expectedUserId === "string" && body.expectedUserId.trim() ? body.expectedUserId.trim() : undefined;

    const txIdParam = (typeof body?.transaction_id === "string" && body.transaction_id.trim()) || c.req.query("transaction_id") || getCookie(c, "oauth_transaction_id");
    const tx = await getOAuthTransaction({ transactionId: txIdParam || undefined, state: state || undefined });
    if (txIdParam && !tx) {
        return c.json(
            { error: "invalid_grant", code: "ERR_TX_INVALID_OR_REVOKED", error_description: "OAuth transaction is missing, expired, or revoked" },
            401
        );
    }

    const rawBrowserProof = getCookie(c, getBrowserSessionCookieName());
    const database = await getDb();
    const { sessionUser, ambientSessionId, useSelectedAdapter, expectedRevision, errorRes } = await resolveConsentOrContinueSession(
        c, database, tx, rawBrowserProof, requestedRevision, expectedUserId
    );
    if (errorRes) return errorRes;

    if (!sessionUser) {
        return c.json({ error: "unauthorized", message: "Authentication required" }, 401);
    }

    if (tx) {
        if (clientId && clientId !== tx.clientId) {
            return c.json({ error: "invalid_request", error_description: "Client ID does not match OAuth transaction" }, 400);
        }
        clientId = tx.clientId;
    }
    if (!clientId && (body?.client_id || body?.clientId)) {
        clientId = body.client_id || body.clientId;
    }
    if (!clientId) {
        clientId = c.req.query("client_id") || getCookie(c, "current_client_id") || null;
    }

    let resolvedClientDoc: any = null;
    if (clientId) {
        const database = await getDb();
        const clientDoc = await resolveOAuthClient(database, clientId);
        resolvedClientDoc = clientDoc;
        if (!clientDoc || clientDoc.disabled || clientDoc.isAmbiguous) {
            return c.json({ error: "invalid_client", error_description: "Client application not found, disabled, or ambiguous" }, 400);
        }

        const isPrivateConsent = clientDoc.accessPolicy === "private" || (clientDoc.accessPolicy !== "open" && clientDoc.isPublic === false);
        if (isPrivateConsent) {
            const canonicalClientId = clientDoc.clientId;
            const hasAccess = await checkUserHasAppAccess(database, sessionUser, canonicalClientId);

            if (!hasAccess) {
                return c.json({
                    error: "access_denied",
                    error_description: "Access restricted: Your account is not authorized for this private application"
                }, 403);
            }
        } else if (!config.openAppMembershipBypassEnabled) {
            const userId = String(sessionUser.id || (sessionUser as any)._id);
            await database.collection("user_app_registrations").updateOne(
                { userId, clientId: clientDoc.clientId },
                { $setOnInsert: { userId, clientId: clientDoc.clientId, registeredAt: new Date() } },
                { upsert: true }
            ).catch(() => {});
        }
    }

    const res = useSelectedAdapter && tx?.selectedEntryId
        ? await dispatchRequestWithBrowserEntry(authProvider as any, database, rawBrowserProof, tx.selectedEntryId, c.req.raw)
        : await authProvider.handler(c.req.raw);
    if (useSelectedAdapter && tx) {
        const stillValid = await verifySelectedTransactionStillActive(database, rawBrowserProof, tx);
        if (!stillValid) {
            let redirectTarget: string | null = res.headers.get("location");
            if (!redirectTarget && res.status === 200) {
                const j = await res.clone().json().catch(() => null);
                redirectTarget = j?.redirect_uri || j?.url || null;
            }
            const code = redirectTarget ? new URL(redirectTarget, config.auth.baseURL).searchParams.get("code") : null;
            if (code) await purgeAuthorizationCodeOnCommitFailure(database, code).catch(() => {});
            return resolveBindingFailureResponse(c, database, tx, expectedRevision, "Selected session is no longer active");
        }
    }
    const committed = await captureAndBindCode(res, tx, sessionUser, clientId, resolvedClientDoc, ambientSessionId, expectedRevision);
    if (!committed) {
        return resolveBindingFailureResponse(
            c,
            database,
            tx,
            expectedRevision,
            "Selected session revoked, reselected, or client transitioned during consent"
        );
    }
    return res;
}

/**
 * Handle OAuth 2.1 continuation endpoint (/oauth2/continue).
 * Enforces private application membership verification on continuation flows.
 */
export async function handleOAuthContinue(c: Context) {
    const body = await c.req.raw.clone().json().catch(() => null);
    let clientId: string | null = null;
    let state: string | null = null;
    let oauthQueryRev: string | null = null;
    if (body?.oauth_query && typeof body.oauth_query === "string") {
        try {
            const queryParams = new URLSearchParams(body.oauth_query);
            clientId = queryParams.get("client_id");
            state = queryParams.get("state");
            oauthQueryRev = queryParams.get("selection_revision");
        } catch {}
    }
    if (!state) state = c.req.query("state") || null;

    const parsedRev = readRequestRevision(c, body, oauthQueryRev);
    if (parsedRev.provided && !parsedRev.valid) {
        return c.json({ error: "invalid_request", code: "ERR_INVALID_REVISION", error_description: "selectionRevision must be a non-negative safe integer" }, 400);
    }
    const requestedRevision = parsedRev.provided && parsedRev.valid ? parsedRev.value : undefined;
    const expectedUserId = typeof body?.expectedUserId === "string" && body.expectedUserId.trim() ? body.expectedUserId.trim() : undefined;

    const txIdParam = (typeof body?.transaction_id === "string" && body.transaction_id.trim()) || c.req.query("transaction_id") || getCookie(c, "oauth_transaction_id");
    const tx = await getOAuthTransaction({ transactionId: txIdParam || undefined, state: state || undefined });
    if (txIdParam && !tx) {
        return c.json(
            { error: "invalid_grant", code: "ERR_TX_INVALID_OR_REVOKED", error_description: "OAuth transaction is missing, expired, or revoked" },
            401
        );
    }

    const rawBrowserProof = getCookie(c, getBrowserSessionCookieName());
    const database = await getDb();
    const { sessionUser, ambientSessionId, useSelectedAdapter, expectedRevision, errorRes } = await resolveConsentOrContinueSession(
        c, database, tx, rawBrowserProof, requestedRevision, expectedUserId
    );
    if (errorRes) return errorRes;

    let resolvedClientDoc: any = null;
    if (sessionUser) {
        if (tx) {
            if (clientId && clientId !== tx.clientId) {
                return c.json({ error: "invalid_request", error_description: "Client ID does not match OAuth transaction" }, 400);
            }
            clientId = tx.clientId;
        }
        if (!clientId && (body?.client_id || body?.clientId)) {
            clientId = body.client_id || body.clientId;
        }
        if (!clientId) {
            clientId = c.req.query("client_id") || getCookie(c, "current_client_id") || null;
        }

        if (clientId) {
            const clientDoc = await resolveOAuthClient(database, clientId);
            resolvedClientDoc = clientDoc;
            if (!clientDoc || clientDoc.disabled || clientDoc.isAmbiguous) {
                return c.json({ error: "invalid_client", error_description: "Client application not found, disabled, or ambiguous" }, 400);
            }
            const isPrivateContinue = clientDoc.accessPolicy === "private" || (clientDoc.accessPolicy !== "open" && clientDoc.isPublic === false);
            if (isPrivateContinue) {
                const canonicalClientId = clientDoc.clientId;
                const hasAccess = await checkUserHasAppAccess(database, sessionUser, canonicalClientId);

                if (!hasAccess) {
                    return c.json({
                        error: "access_denied",
                        error_description: "Access restricted: Your account is not authorized for this private application"
                    }, 403);
                }
            } else if (!config.openAppMembershipBypassEnabled) {
                const userId = String(sessionUser.id || (sessionUser as any)._id);
                await database.collection("user_app_registrations").updateOne(
                    { userId, clientId: clientDoc.clientId },
                    { $setOnInsert: { userId, clientId: clientDoc.clientId, registeredAt: new Date() } },
                    { upsert: true }
                ).catch(() => {});
            }
        }
    }

    const res = useSelectedAdapter && tx?.selectedEntryId
        ? await dispatchRequestWithBrowserEntry(authProvider as any, database, rawBrowserProof, tx.selectedEntryId, c.req.raw)
        : await authProvider.handler(c.req.raw);
    if (useSelectedAdapter && tx) {
        const stillValid = await verifySelectedTransactionStillActive(database, rawBrowserProof, tx);
        if (!stillValid) {
            let redirectTarget: string | null = res.headers.get("location");
            if (!redirectTarget && res.status === 200) {
                const j = await res.clone().json().catch(() => null);
                redirectTarget = j?.redirect_uri || j?.url || null;
            }
            const code = redirectTarget ? new URL(redirectTarget, config.auth.baseURL).searchParams.get("code") : null;
            if (code) await purgeAuthorizationCodeOnCommitFailure(database, code).catch(() => {});
            return resolveBindingFailureResponse(c, database, tx, expectedRevision, "Selected session is no longer active");
        }
    }
    const committed = await captureAndBindCode(res, tx, sessionUser, clientId, resolvedClientDoc, ambientSessionId, expectedRevision);
    if (!committed) {
        if (useSelectedAdapter) {
            return resolveBindingFailureResponse(
                c,
                database,
                tx,
                expectedRevision,
                "Selected session revoked, reselected, or client transitioned during continuation"
            );
        }
        return c.json(
            { error: "invalid_client", error_description: "Client credentials transitioned during continuation" },
            401
        );
    }
    return res;
}

async function captureAndBindCode(
    res: Response,
    tx: any,
    sessionUser: any,
    clientId: string | null,
    clientDoc: any,
    ambientSessionId?: string,
    expectedRevision?: number
): Promise<boolean> {
    try {
        let redirectTarget: string | null = res.headers.get("location");
        if (!redirectTarget && res.status === 200) {
            const clone = res.clone();
            const json = await clone.json().catch(() => null);
            if (json && typeof json.redirect_uri === "string") {
                redirectTarget = json.redirect_uri;
            } else if (json && typeof json.url === "string") {
                redirectTarget = json.url;
            }
        }
        if (redirectTarget) {
            const parsed = new URL(redirectTarget, config.auth.baseURL);
            const code = parsed.searchParams.get("code");
            if (code && sessionUser) {
                const sessionUserId = String(sessionUser.id || sessionUser._id);
                const currentVersion = typeof sessionUser.tokenVersion === "number" ? sessionUser.tokenVersion : 1;
                const database = await getDb();
                const targetCid = clientDoc?.clientId || tx?.clientId || clientId || "";
                if (targetCid) {
                    const isBoundTx = Boolean(tx?.selectedSessionId && tx?.selectedEntryId);
                    if (isBoundTx && typeof expectedRevision !== "number") {
                        await purgeAuthorizationCodeOnCommitFailure(database, code).catch(() => {});
                        return false;
                    }
                    const sessionFence = isBoundTx ? {
                        transactionId: tx.transactionId,
                        expectedSelectionRevision: expectedRevision as number,
                        expectedSessionId: tx.selectedSessionId,
                        expectedEntryId: tx.selectedEntryId,
                        expectedBrowserSetId: tx.browserSetId || undefined,
                        expectedUserId: tx.selectedUserId || sessionUserId,
                    } : undefined;
                    return finalizeAuthorizeCodeWithFence(database, {
                        clientId: targetCid,
                        expectedClientType: clientDoc?.clientType,
                        expectedCredentialVersion: typeof clientDoc?.credentialVersion === "number" ? clientDoc.credentialVersion : 1,
                    }, {
                        code,
                        clientId: targetCid,
                        redirectUri: tx?.redirectUri || (parsed.origin + parsed.pathname),
                        codeChallenge: tx?.codeChallenge,
                        codeChallengeMethod: tx?.codeChallengeMethod || "S256",
                        userId: sessionUserId,
                        tokenVersion: currentVersion,
                        transactionId: tx?.transactionId,
                        sessionId: tx?.selectedSessionId || ambientSessionId || undefined,
                    }, sessionFence);
                }
            }
        }
    } catch {
        // Fail closed: never return success if authorization-code fencing throws.
        return false;
    }
    return true;
}
