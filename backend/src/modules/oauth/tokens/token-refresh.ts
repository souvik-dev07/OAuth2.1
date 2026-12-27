import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import { hashToken } from "../../../security/validation/security";
import { verifyAndRotateTokenFamily } from "../../../infrastructure/database/state";
import {
    buildProtectedIdTokenClaimFilter,
    mapProtectedTokenError,
    mintJwtAccessToken,
    resignIdTokenWithNewAtHash,
    type ProtectedTokenClaimDeps,
    type TokenGrantDeps,
} from "../discovery/jwt";
import { getTokenBarrierHookForTesting } from "../discovery/keys";
import { claimRotationRights } from "./token-claim";
import { AuthenticatedClientContext } from "./token-auth";
import {
    resolveTokenSubjectUserId, commitTokenIssuanceLinearization,
    purgeTokensOnMintFailure, purgeTokensOnCommitFailure, buildClientIssuanceFence,
} from "./token-linearize";
import {
    validatePreRefreshEligibility,
    validatePostRefreshEligibility,
} from "./token-refresh-validate";
import {
    loadRefreshTokenMetadata,
    persistRefreshedTokens,
    preResolveRefreshProtectedClaims,
    releaseRotationLock,
    resolveRefreshClientSigningAlg,
    revokeRotatedFamilyOnMintFailure,
} from "./token-refresh-helpers";

export function buildRefreshIdTokenClaimFilter(
    scope: string | string[],
    userDoc: any,
    deps: ProtectedTokenClaimDeps = {}
) {
    return buildProtectedIdTokenClaimFilter(scope, userDoc, deps);
}

/**
 * Handle refresh_token grant exchange.
 * Enforces atomic rotation locks, replay detection, eligibility gates,
 * signed token minting, and conditional issuance linearization.
 */
export async function handleRefreshTokenGrant(
    c: any,
    clientContext: AuthenticatedClientContext,
    refreshToken: string,
    deps: TokenGrantDeps = {}
): Promise<Response> {
    const { canonicalClientId, clientDoc, reqToForward } = clientContext;
    const clientFence = buildClientIssuanceFence(canonicalClientId, clientDoc);
    const database = await (deps.getDb ?? getDb)();
    const incomingHash = hashToken(refreshToken, "hex");

    const claimResult = await claimRotationRights(c, database, canonicalClientId, clientDoc, incomingHash);
    if (!claimResult.claimed) {
        return claimResult.response;
    }
    const { existingFamily, leaseOwner } = claimResult;

    try {
        const tokenBarrierHook = getTokenBarrierHookForTesting();
        if (tokenBarrierHook) {
            await tokenBarrierHook("after_lease_claim", leaseOwner);
        }

        if (existingFamily?.sessionId) {
            const sid = String(existingFamily.sessionId);
            const { ObjectId } = await import("mongodb");
            const sessFilters: any[] = [{ id: sid }];
            if (ObjectId.isValid(sid) && sid.length === 24) sessFilters.push({ _id: new ObjectId(sid) });
            const sessDoc = await database.collection("session").findOne({
                $or: sessFilters,
                revokedAt: null,
                expiresAt: { $gt: new Date(), $type: "date" },
            });
            if (!sessDoc) {
                await database.collection("oauth_token_families").updateOne(
                    { familyId: existingFamily.familyId, clientId: canonicalClientId },
                    { $set: { status: "revoked", revokedAt: new Date(), revokedReason: "session_revoked", rotating: false } }
                );
                return c.json(
                    { error: "invalid_grant", error_description: "Bound session is missing, expired, or revoked" },
                    400
                );
            }
        }

        const {
            preRefreshIssuedAtSec,
            preRefreshIssuedAtMs,
            preRefreshTokenVersion,
            preRefreshUserId,
        } = await loadRefreshTokenMetadata(database, refreshToken, existingFamily);

        let preCheckUserDoc: any = null;
        const preflightScopes: string | string[] | undefined =
            clientContext.params?.get("scope") ||
            (Array.isArray(existingFamily?.scopes) && existingFamily.scopes.length > 0 ? existingFamily.scopes : undefined);

        if (preRefreshUserId) {
            const preCheck = await validatePreRefreshEligibility(
                database,
                canonicalClientId,
                clientDoc,
                preRefreshUserId,
                preRefreshIssuedAtMs,
                preRefreshIssuedAtSec,
                preRefreshTokenVersion
            );
            if (!preCheck.valid && preCheck.errorResponse) {
                await releaseRotationLock(database, incomingHash, canonicalClientId, leaseOwner);
                return c.json(
                    {
                        error: preCheck.errorResponse.error,
                        error_description: preCheck.errorResponse.error_description,
                    },
                    preCheck.errorResponse.status
                );
            }
            preCheckUserDoc = preCheck.userDoc;
        }

        const protectedRes = await preResolveRefreshProtectedClaims({
            c,
            database,
            deps,
            preRefreshUserId,
            preCheckUserDoc,
            preflightScopes,
            incomingHash,
            canonicalClientId,
            leaseOwner,
        });
        if (!protectedRes.ok) {
            return protectedRes.response;
        }
        const requestDeps = protectedRes.requestDeps;

        let res: Response;
        try {
            res = await (deps.authHandler ?? ((req: Request) => authProvider.handler(req)))(reqToForward);
        } catch (handlerErr) {
            await releaseRotationLock(database, incomingHash, canonicalClientId, leaseOwner);
            throw handlerErr;
        }

        if (res.status === 200) {
            const tokenData = await res.clone().json().catch(() => null);
            if (tokenData && tokenData.refresh_token) {
                const resolvedUserId = await resolveTokenSubjectUserId(database, tokenData, preRefreshUserId);
                let userDoc: any = null;

                if (resolvedUserId) {
                    const postCheck = await validatePostRefreshEligibility(
                        database,
                        canonicalClientId,
                        clientDoc,
                        resolvedUserId,
                        preRefreshIssuedAtMs,
                        preRefreshIssuedAtSec,
                        preRefreshTokenVersion
                    );
                    if (!postCheck.valid && postCheck.errorResponse) {
                        await releaseRotationLock(database, incomingHash, canonicalClientId, leaseOwner);
                        return c.json(
                            {
                                error: postCheck.errorResponse.error,
                                error_description: postCheck.errorResponse.error_description,
                            },
                            postCheck.errorResponse.status
                        );
                    }
                    userDoc = postCheck.userDoc;
                }

                const newHash = hashToken(tokenData.refresh_token, "hex");
                const rotationResult = await verifyAndRotateTokenFamily(
                    incomingHash,
                    newHash,
                    resolvedUserId,
                    Date.now(),
                    canonicalClientId,
                    preRefreshTokenVersion,
                    leaseOwner
                );

                if (rotationResult.replayed) {
                    return c.json({
                        error: "invalid_grant",
                        error_description: "Refresh token has been revoked due to replay detection",
                    }, 401);
                }

                if (!rotationResult.valid) {
                    await purgeTokensOnMintFailure(database, tokenData, null);
                    return c.json({
                        error: "invalid_grant",
                        error_description: "Refresh token was already consumed or is invalid",
                    }, 400);
                }

                if (tokenData && tokenData.access_token) {
                    if (!resolvedUserId) {
                        console.error("[TOKEN_MINTING] Missing resolvedUserId in refresh_token flow; failing closed without opaque fallback");
                        await revokeRotatedFamilyOnMintFailure(database, tokenData, rotationResult.familyId, newHash);
                        return c.json({
                            error: "server_error",
                            error_description: "Failed to resolve authenticated user identity for token minting",
                        }, 500);
                    }

                    const expectedRefreshTokenVersion = typeof preRefreshTokenVersion === "number"
                        ? preRefreshTokenVersion
                        : (typeof userDoc?.tokenVersion === "number" ? userDoc.tokenVersion : 1);
                    const currentFamilyId = rotationResult.familyId || existingFamily?.familyId;

                    const clientSigningAlg = resolveRefreshClientSigningAlg(clientDoc);
                    if (!clientSigningAlg) {
                        await revokeRotatedFamilyOnMintFailure(database, tokenData, rotationResult.familyId, newHash);
                        return c.json({ error: "invalid_client", error_description: "Unsupported client signing algorithm" }, 400);
                    }

                    const refreshScopes = tokenData.scope || (Array.isArray(claimResult.existingFamily?.scopes) && claimResult.existingFamily.scopes.length > 0 ? claimResult.existingFamily.scopes : "openid");
                    let jwtAt: string | null = null;
                    let resignedIdToken = tokenData.id_token;
                    try {
                        jwtAt = await mintJwtAccessToken({
                            userId: resolvedUserId,
                            clientId: canonicalClientId,
                            expiresInSeconds: tokenData.expires_in || 900,
                            scope: tokenData.scope,
                            tokenIssuedAtMs: preRefreshIssuedAtMs,
                            tokenIssuedAtSec: preRefreshIssuedAtSec,
                            tokenVersion: expectedRefreshTokenVersion,
                            familyId: currentFamilyId || undefined,
                            signingAlg: clientSigningAlg,
                        }, requestDeps);
                        if (jwtAt && tokenData.id_token) {
                            resignedIdToken = await resignIdTokenWithNewAtHash(
                                tokenData.id_token,
                                jwtAt,
                                buildRefreshIdTokenClaimFilter(refreshScopes, userDoc, requestDeps),
                                requestDeps.getSigningKey,
                                clientSigningAlg
                            );
                        }
                    } catch (mintErr) {
                        await revokeRotatedFamilyOnMintFailure(database, tokenData, rotationResult.familyId, newHash);
                        const mapped = mapProtectedTokenError(c, mintErr);
                        if (mapped) return mapped;
                        return c.json(
                            {
                                error: "server_error",
                                error_description: "Signing key unavailable for token issuance",
                            },
                            500
                        );
                    }

                    if (!jwtAt) {
                        console.error("[TOKEN_MINTING] Failed to mint access token in refresh_token flow; failing closed");
                        await revokeRotatedFamilyOnMintFailure(database, tokenData, rotationResult.familyId, newHash);
                        return c.json(
                            {
                                error: "server_error",
                                error_description: "Failed to mint signed access token",
                            },
                            500
                        );
                    }

                    await persistRefreshedTokens(database, {
                        jwtAt,
                        canonicalClientId,
                        resolvedUserId,
                        currentFamilyId,
                        tokenData,
                        existingScopes: claimResult.existingFamily?.scopes,
                        expectedRefreshTokenVersion,
                    });

                    const tokenBarrierHook = getTokenBarrierHookForTesting();
                    if (tokenBarrierHook && resolvedUserId) {
                        await tokenBarrierHook("before_issuance_commit", resolvedUserId);
                        await tokenBarrierHook("before_fence_refresh", resolvedUserId);
                    }

                    let commitSuccess = false;
                    try {
                        commitSuccess = await commitTokenIssuanceLinearization(
                            database,
                            resolvedUserId,
                            expectedRefreshTokenVersion,
                            preRefreshIssuedAtMs,
                            clientFence,
                            {
                                sessionId: existingFamily?.sessionId ? String(existingFamily.sessionId) : undefined,
                                familyId: currentFamilyId || undefined,
                            }
                        );
                    } catch (commitErr) {
                        await purgeTokensOnCommitFailure(
                            database,
                            canonicalClientId,
                            resolvedUserId,
                            jwtAt,
                            tokenData,
                            currentFamilyId,
                            true,
                            "targeted"
                        ).catch(() => {});
                        throw commitErr;
                    }

                    if (!commitSuccess) {
                        await purgeTokensOnCommitFailure(
                            database,
                            canonicalClientId,
                            resolvedUserId,
                            jwtAt,
                            tokenData,
                            currentFamilyId,
                            true,
                            "targeted"
                        );
                        return c.json({
                            error: "invalid_grant",
                            error_description: "User account was revoked or version transitioned, or client policy changed, during token refresh",
                        }, 401);
                    }

                    if (tokenBarrierHook && resolvedUserId) {
                        await tokenBarrierHook("after_issuance_commit", resolvedUserId);
                    }

                    tokenData.access_token = jwtAt;
                    if (tokenData.id_token) {
                        tokenData.id_token = resignedIdToken;
                    }
                    return c.json(tokenData, 200);
                }
            }
        }

        await releaseRotationLock(database, incomingHash, canonicalClientId, leaseOwner);
        return res;
    } catch (err) {
        await releaseRotationLock(database, incomingHash, canonicalClientId, leaseOwner);
        throw err;
    }
}
