import crypto from "crypto";
import { ObjectId } from "mongodb";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import { hashToken, checkUserHasAppAccess } from "../../../security/validation/security";
import { checkAccountEligibilityWithLedger } from "../../../security/policies/account-eligibility";
import { registerTokenFamily } from "../../../infrastructure/database/state";
import { verifyAndConsumeAuthorizationCode } from "../../../security/validation/pkce";
import {
    buildProtectedIdTokenClaimFilter,
    mapProtectedTokenError,
    mintJwtAccessToken,
    resignIdTokenWithNewAtHash,
    type ProtectedTokenClaimDeps,
    type TokenGrantDeps,
} from "../discovery/jwt";
import { isSupportedSigningAlgorithm, type SupportedSigningAlgorithm } from "../../../security/crypto/signing-key-envelope";
import { resolveRuntimeProtectedDeps } from "../../identity/accounts/key-provider-factory";
import {
    assertNoProtectedProfileWithoutProvider,
    resolveAuthorizedProtectedUserInfoClaims,
} from "../../identity/profile/protected-profile-store";

export function buildCodeIdTokenClaimFilter(
    scope: string | string[],
    userDoc: any,
    deps: ProtectedTokenClaimDeps = {}
) {
    return buildProtectedIdTokenClaimFilter(scope, userDoc, deps);
}
import { getTokenBarrierHookForTesting } from "../discovery/keys";
import { AuthenticatedClientContext, verifyConfidentialClientCredentials } from "./token-auth";
import {
    resolveTokenSubjectUserId,
    commitTokenIssuanceLinearization,
    purgeTokensOnMintFailure,
    purgeTokensOnCommitFailure,
    isArtifactInvalidatedByClientTransition,
    buildClientIssuanceFence,
} from "./token-linearize";

/**
 * Handle authorization_code grant exchange.
 * Enforces pre-code user eligibility, registers token family, mints RS256 JWT,
 * and performs atomic conditional issuance linearization.
 */
export async function handleAuthorizationCodeGrant(
    c: any,
    clientContext: AuthenticatedClientContext,
    deps: TokenGrantDeps = {}
): Promise<Response> {
    const { canonicalClientId, reqToForward, params } = clientContext;
    const database = await (deps.getDb ?? getDb)();
    const incomingCode = params.get("code");
    if (!incomingCode) {
        return c.json({ error: "invalid_request", error_description: "code is required" }, 400);
    }

    // Authenticate confidential clients through the installed engine before code mutation
    const clientDoc = clientContext.clientDoc;
    const clientFence = buildClientIssuanceFence(canonicalClientId, clientDoc);
    const isPublicClient = clientDoc?.clientType === "public" ||
        (clientDoc?.isPublic === true && !clientDoc?.clientSecret && !clientDoc?.client_secret);

    if (!isPublicClient) {
        const authProbe = await verifyConfidentialClientCredentials(c, clientContext);
        if (!authProbe.success) {
            return authProbe.response;
        }
    }

    const codeVerifier = params.get("code_verifier");
    const consumption = await verifyAndConsumeAuthorizationCode(database, {
        code: incomingCode,
        clientId: canonicalClientId,
        redirectUri: params.get("redirect_uri"),
        codeVerifier,
    });

    if (!consumption.success) {
        return c.json(
            { error: consumption.error, error_description: consumption.description },
            consumption.status
        );
    }

    let preCodeUserId: string | undefined;
    let codeIssuedAtSec: number | undefined;
    let codeIssuedAtMs: number | undefined;
    let codeTokenVersion: number | undefined;

    const codeDoc = consumption.codeDoc;
    if (codeDoc) {
        if (isArtifactInvalidatedByClientTransition(clientDoc, codeDoc)) {
            return c.json({ error: "invalid_grant", error_description: "Client credentials transitioned since authorization code was issued" }, 400);
        }
        if (codeDoc.userId) {
            preCodeUserId = String(codeDoc.userId);
        }
        if (codeDoc.createdAt) {
            codeIssuedAtMs = new Date(codeDoc.createdAt).getTime();
            codeIssuedAtSec = Math.floor(codeIssuedAtMs / 1000);
        }
        if (codeDoc.tokenVersion !== undefined) {
            codeTokenVersion = codeDoc.tokenVersion;
        }
        const sid = codeDoc.sessionId ? String(codeDoc.sessionId) : null;
        const sessFilters: any[] = sid ? [{ id: sid }] : [];
        if (sid && ObjectId.isValid(sid) && sid.length === 24) sessFilters.push({ _id: new ObjectId(sid) });

        // Run independent pre-code revocation and user lookups in parallel.
        const [txDoc, sessDoc, preUserDoc] = await Promise.all([
            codeDoc.transactionId
                ? database.collection("oauth_transactions").findOne({
                    transactionId: String(codeDoc.transactionId),
                    revokedAt: { $exists: true, $ne: null },
                })
                : Promise.resolve(null),
            sid
                ? database.collection("session").findOne({
                    $or: sessFilters,
                    revokedAt: null,
                    expiresAt: { $gt: new Date(), $type: "date" },
                })
                : Promise.resolve(true),
            preCodeUserId
                ? database.collection("user").findOne({
                    $or: [
                        { id: preCodeUserId },
                        ...(ObjectId.isValid(preCodeUserId) && preCodeUserId.length === 24 ? [{ _id: new ObjectId(preCodeUserId) }] : []),
                    ],
                })
                : Promise.resolve(null),
        ]);
        if (txDoc) {
            return c.json({ error: "invalid_grant", error_description: "OAuth transaction has been revoked" }, 400);
        }
        if (sid && !sessDoc) {
            return c.json({ error: "invalid_grant", error_description: "Bound session is missing, expired, or revoked" }, 400);
        }
        if (preCodeUserId) {
            const eligibility = await checkAccountEligibilityWithLedger(database, preUserDoc, {
                tokenIssuedAtMs: codeIssuedAtMs,
                tokenIssuedAtSec: codeIssuedAtSec ?? Math.floor(Date.now() / 1000),
                tokenVersion: codeTokenVersion,
            });
            if (!eligibility.eligible) {
                return c.json({
                    error: "invalid_grant",
                    error_description: `User account is not eligible for token exchange: ${eligibility.reason}`,
                }, 400);
            }

            const isPrivate = clientContext.clientDoc?.accessPolicy === "private" ||
                (clientContext.clientDoc?.accessPolicy !== "open" && clientContext.clientDoc?.isPublic === false);
            if (isPrivate) {
                const hasAccess = await checkUserHasAppAccess(database, preUserDoc, canonicalClientId);
                if (!hasAccess) {
                    return c.json({
                        error: "invalid_grant",
                        error_description: "User is not an authorized member of this private application",
                    }, 400);
                }
            }
        }
    }

    const res = await (deps.authHandler ?? ((req: Request) => authProvider.handler(req)))(reqToForward);

    if (res.status === 200) {
        try {
            const tokenData = await res.clone().json().catch(() => null);

            let resolvedUserId: string | undefined = await resolveTokenSubjectUserId(database, tokenData, preCodeUserId);
            let userDoc: any = null;

            if (resolvedUserId) {
                userDoc = await database.collection("user").findOne({
                    $or: [
                        { id: resolvedUserId },
                        ...(ObjectId.isValid(resolvedUserId) && resolvedUserId.length === 24 ? [{ _id: new ObjectId(resolvedUserId) }] : []),
                    ],
                });
                const eligibility = await checkAccountEligibilityWithLedger(database, userDoc, {
                    tokenIssuedAtMs: codeIssuedAtMs,
                    tokenIssuedAtSec: codeIssuedAtSec ?? Math.floor(Date.now() / 1000),
                    tokenVersion: codeTokenVersion,
                });
                if (!eligibility.eligible) {
                    if (tokenData?.refresh_token) {
                        await database.collection("oauthRefreshToken").deleteMany({ token: tokenData.refresh_token }).catch(() => {});
                    }
                    if (tokenData?.access_token) {
                        await database.collection("oauthAccessToken").deleteMany({ token: tokenData.access_token }).catch(() => {});
                    }
                    return c.json({
                        error: "invalid_grant",
                        error_description: `User account is not eligible for token exchange: ${eligibility.reason}`,
                    }, 400);
                }
            }

            const expectedTokenVersion = typeof codeTokenVersion === "number"
                ? codeTokenVersion
                : (typeof userDoc?.tokenVersion === "number" ? userDoc.tokenVersion : 1);

            let familyId: string | null = null;
            if (tokenData && tokenData.refresh_token) {
                const initialHash = hashToken(tokenData.refresh_token, "hex");
                familyId = crypto.randomUUID();

                try {
                    await registerTokenFamily(
                        familyId,
                        canonicalClientId,
                        resolvedUserId,
                        initialHash,
                        expectedTokenVersion,
                        codeDoc?.sessionId ? String(codeDoc.sessionId) : undefined
                    );
                } catch (regErr) {
                    console.error("[TOKEN_FAMILY] Critical failure registering initial family; failing closed:", regErr);
                    await database.collection("oauthRefreshToken").deleteMany({ token: tokenData.refresh_token }).catch(() => {});
                    if (tokenData.access_token) {
                        await database.collection("oauthAccessToken").deleteMany({ token: tokenData.access_token }).catch(() => {});
                    }
                    return c.json(
                        {
                            error: "server_error",
                            error_description: "Failed to establish secure token family state",
                        },
                        500
                    );
                }
            }

            if (tokenData && tokenData.access_token) {
                if (!resolvedUserId) {
                    console.error("[TOKEN_MINTING] Missing resolvedUserId in authorization_code flow; failing closed without opaque fallback");
                    if (tokenData.refresh_token) {
                        await database.collection("oauthRefreshToken").deleteMany({ token: tokenData.refresh_token }).catch(() => {});
                        if (familyId) {
                            await database.collection("oauth_token_families").deleteMany({ familyId }).catch(() => {});
                        }
                    }
                    await database.collection("oauthAccessToken").deleteMany({ token: tokenData.access_token }).catch(() => {});
                    return c.json(
                        {
                            error: "server_error",
                            error_description: "Failed to resolve authenticated user identity for token minting",
                        },
                        500
                    );
                }

                const rawClientAlg = clientDoc?.signingAlg;
                if (rawClientAlg !== undefined && rawClientAlg !== null && !isSupportedSigningAlgorithm(rawClientAlg)) {
                    await purgeTokensOnMintFailure(database, tokenData, familyId);
                    return c.json({ error: "invalid_client", error_description: "Unsupported client signing algorithm" }, 400);
                }
                const clientSigningAlg: SupportedSigningAlgorithm = isSupportedSigningAlgorithm(rawClientAlg)
                    ? rawClientAlg
                    : "RS256";

                // Resolve authorized protected claims once and reuse for both access token and ID token.
                let requestDeps = {
                    ...deps,
                    preResolvedUserDoc: userDoc,
                    preResolvedEligibilityChecked: true,
                };
                try {
                    const runtimeProtected = resolveRuntimeProtectedDeps(database, deps);
                    if (deps.preResolvedProtectedClaims) {
                        requestDeps = { ...requestDeps, preResolvedProtectedClaims: deps.preResolvedProtectedClaims };
                    } else if (runtimeProtected.accountKeyProvider && runtimeProtected.protectedProfileStore) {
                        const preResolvedProtectedClaims = await resolveAuthorizedProtectedUserInfoClaims({
                            store: runtimeProtected.protectedProfileStore,
                            provider: runtimeProtected.accountKeyProvider,
                            accountId: resolvedUserId,
                            migrationMode: deps.migrationMode ?? "compat",
                            userDoc,
                            scopes: tokenData.scope || "openid",
                            claims: {},
                        });
                        requestDeps = { ...requestDeps, preResolvedProtectedClaims };
                    } else {
                        await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, resolvedUserId);
                    }
                } catch (preflightErr) {
                    await purgeTokensOnMintFailure(database, tokenData, familyId);
                    const mapped = mapProtectedTokenError(c, preflightErr);
                    if (mapped) return mapped;
                    throw preflightErr;
                }

                let jwtAt: string | null = null;
                let resignedIdToken = tokenData.id_token;
                try {
                    jwtAt = await mintJwtAccessToken({
                        userId: resolvedUserId,
                        clientId: canonicalClientId,
                        expiresInSeconds: tokenData.expires_in || 900,
                        scope: tokenData.scope,
                        tokenIssuedAtMs: codeIssuedAtMs,
                        tokenIssuedAtSec: codeIssuedAtSec,
                        tokenVersion: expectedTokenVersion,
                        familyId: familyId || undefined,
                        signingAlg: clientSigningAlg,
                    }, requestDeps);
                    if (jwtAt && tokenData.id_token) {
                        resignedIdToken = await resignIdTokenWithNewAtHash(
                            tokenData.id_token,
                            jwtAt,
                            buildCodeIdTokenClaimFilter(tokenData.scope || "openid", userDoc, requestDeps),
                            requestDeps.getSigningKey,
                            clientSigningAlg
                        );
                    }
                } catch (mintErr) {
                    await purgeTokensOnMintFailure(database, tokenData, familyId);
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
                    console.error("[TOKEN_MINTING] Failed to mint access token in authorization_code flow; failing closed");
                    await purgeTokensOnMintFailure(database, tokenData, familyId);
                    return c.json(
                        {
                            error: "server_error",
                            error_description: "Failed to mint signed access token",
                        },
                        500
                    );
                }

                await Promise.all([
                    database.collection("oauthAccessToken").insertOne({
                        token: jwtAt,
                        clientId: canonicalClientId,
                        userId: resolvedUserId,
                        familyId: familyId || undefined,
                        expiresAt: new Date(Date.now() + (tokenData.expires_in || 900) * 1000),
                        createdAt: new Date(),
                        scopes: tokenData.scope ? tokenData.scope.split(/\s+/).filter(Boolean) : ["openid"],
                        tokenVersion: expectedTokenVersion,
                    }).catch(() => {}),
                    tokenData.refresh_token
                        ? database.collection("oauthRefreshToken").updateOne(
                            { token: tokenData.refresh_token },
                            { $set: { familyId: familyId || undefined, tokenVersion: expectedTokenVersion } }
                        ).catch(() => {})
                        : Promise.resolve(),
                ]);

                const tokenBarrierHook = getTokenBarrierHookForTesting();
                if (tokenBarrierHook && resolvedUserId) {
                    await tokenBarrierHook("before_issuance_commit", resolvedUserId);
                    await tokenBarrierHook("before_fence_code", resolvedUserId);
                }

                let commitSuccess = false;
                try {
                    commitSuccess = await commitTokenIssuanceLinearization(
                        database,
                        resolvedUserId,
                        expectedTokenVersion,
                        codeIssuedAtMs,
                        clientFence,
                        {
                            sessionId: codeDoc?.sessionId ? String(codeDoc.sessionId) : undefined,
                            transactionId: codeDoc?.transactionId ? String(codeDoc.transactionId) : undefined,
                        }
                    );
                } catch (commitErr) {
                    await purgeTokensOnCommitFailure(
                        database,
                        canonicalClientId,
                        resolvedUserId,
                        jwtAt,
                        tokenData,
                        familyId,
                        false,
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
                        familyId,
                        false,
                        "targeted"
                    );
                    return c.json({
                        error: "invalid_grant",
                        error_description: "User account was revoked or version transitioned during token exchange",
                    }, 400);
                }

                if (tokenBarrierHook && resolvedUserId) {
                    await tokenBarrierHook("after_issuance_commit", resolvedUserId);
                }

                if (familyId) {
                    await database.collection("oauthAuthorizationCode").updateOne(
                        { code: incomingCode },
                        { $set: { familyId } }
                    ).catch(() => {});
                }

                tokenData.access_token = jwtAt;
                if (tokenData.id_token) {
                    tokenData.id_token = resignedIdToken;
                }
                return c.json(tokenData, 200);
            }
        } catch (err) {
            console.error("[TOKEN_FAMILY] Error in token issuance interceptor:", err);
            return c.json(
                {
                    error: "server_error",
                    error_description: "Internal security failure during token generation",
                },
                500
            );
        }
    }

    return res;
}
