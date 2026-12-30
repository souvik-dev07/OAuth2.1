import { ObjectId } from "mongodb";
import { decodeProtectedHeader, jwtVerify, decodeJwt } from "jose";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import { config } from "../../../config";
import { getIdpPublicKeyWithAlg } from "../../../middleware/admin-keys";
import { isSupportedSigningAlgorithm } from "../../../security/crypto/signing-key-envelope";
import { checkAccountEligibilityWithLedger } from "../../../security/policies/account-eligibility";
import { createRateLimiter, enforceHierarchicalTokenBuckets } from "../../../middleware/rate-limit";
import { hashToken, resolveOAuthClient, checkPrivateAppTokenAccess } from "../../../security/validation/security";
import { resolveUserRoleForClient } from "../discovery/keys";
import { filterConsumerClaims } from "../../identity/privacy/claim-policy";
import { AccountKeyAccessError, type AccountKeyProvider } from "../../identity/accounts/account-key-provider";
import { resolveRuntimeProtectedDeps } from "../../identity/accounts/key-provider-factory";
import { ProtectedFieldError } from "../../identity/profile/protected-envelope";
import {
    assertNoProtectedProfileWithoutProvider,
    resolveAuthorizedProtectedUserInfoClaims,
    type ProtectedProfileCollection,
} from "../../identity/profile/protected-profile-store";

export interface UserInfoRouteDeps {
    getDb?: () => Promise<any>;
    authHandler?: (req: Request) => Promise<Response>;
    resolveClient?: (database: any, clientId: string) => Promise<any>;
    checkPrivateAccess?: (database: any, userDoc: any, clientDoc: any) => Promise<boolean>;
    resolveRole?: (database: any, userDoc: any, clientId: string) => Promise<{ role: string; scopedClientId: string | null }>;
    protectedProfileStore?: ProtectedProfileCollection;
    accountKeyProvider?: AccountKeyProvider;
    migrationMode?: "compat" | "strict";
}

function mapProtectedUserInfoError(c: any, err: unknown): Response | null {
    if (err instanceof AccountKeyAccessError) {
        const status = err.code === "provider_outage" ? 503 : 403;
        return c.json({ error: err.code, error_description: err.message }, status);
    }
    if (err instanceof ProtectedFieldError) {
        return c.json({ error: err.code, error_description: err.message }, err.code === "profile_not_found" ? 404 : 500);
    }
    return null;
}

export function createOAuthUserInfoHandler(deps: UserInfoRouteDeps = {}) {
    return (c: any) => runOAuthUserInfo(c, deps);
}

export async function handleOAuthUserInfo(c: any): Promise<Response> {
    return runOAuthUserInfo(c, {});
}

const PQC_USERINFO_ALGS = new Set(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
const pqcUserInfoRateLimit = createRateLimiter({
    windowMs: 60_000,
    limit: 60,
    prefix: "oauth_userinfo_pqc",
    limiterName: "userInfo",
    sensitivity: "auth",
});

async function runOAuthUserInfo(c: any, deps: UserInfoRouteDeps): Promise<Response> {
    try {
        const authHeader = c.req.header("authorization") || c.req.header("Authorization");
        const bearerToken = authHeader && authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : null;

        // Inspect only the unverified protected header for verifier routing (claims remain untrusted until jwtVerify).
        // PQC (ML-DSA-*) and SWYRA-issued at+jwt access tokens bypass Better Auth's opaque/JWKS lookup
        // while still enforcing distributed rate limiting and full cryptographic + DB revocation checks below.
        let routedHeaderAlg: string | undefined;
        let routedKid: string | undefined;
        let skipBetterAuth = false;
        if (!deps.authHandler && bearerToken && bearerToken.includes(".")) {
            try {
                const header = decodeProtectedHeader(bearerToken);
                routedHeaderAlg = header.alg;
                routedKid = header.kid;
                const isDirectJwt =
                    (typeof routedHeaderAlg === "string" && PQC_USERINFO_ALGS.has(routedHeaderAlg)) ||
                    (typeof header.typ === "string" && header.typ.toLowerCase() === "at+jwt" && typeof routedKid === "string");
                if (isDirectJwt) {
                    skipBetterAuth = true;
                    let rateLimitPassed = false;
                    const rlRes = await pqcUserInfoRateLimit(c, async () => {
                        rateLimitPassed = true;
                    });
                    if (!rateLimitPassed && rlRes) {
                        return rlRes;
                    }
                }
            } catch {}
        }

        let res: Response = skipBetterAuth
            ? new Response(null, { status: 401 })
            : await (deps.authHandler ?? ((req: Request) => authProvider.handler(req)))(c.req.raw);

        // Fallback for signed JWT access tokens if Better Auth expects opaque tokens
        if (res.status !== 200 && bearerToken && bearerToken.includes(".")) {
            try {
                let kid: string | undefined = routedKid;
                let headerAlg: string | undefined = routedHeaderAlg;
                if (!kid && !headerAlg) {
                    try {
                        const header = decodeProtectedHeader(bearerToken);
                        kid = header.kid;
                        headerAlg = header.alg;
                    } catch {}
                }
                if (!kid) {
                    return c.json(
                        { error: "invalid_token", error_description: "Token header is missing required kid" },
                        401,
                        { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token header is missing required kid"' }
                    );
                }
                const resolvedKey = await getIdpPublicKeyWithAlg(kid);
                if (resolvedKey && (!headerAlg || headerAlg === resolvedKey.alg)) {
                    const { payload, protectedHeader } = await jwtVerify(bearerToken, resolvedKey.key, {
                        algorithms: [resolvedKey.alg],
                        issuer: config.auth.baseURL,
                        requiredClaims: ["exp", "iat", "sub"],
                        clockTolerance: 30,
                    });
                    const nowSec = Math.floor(Date.now() / 1000);
                    const typ = typeof protectedHeader.typ === "string" ? protectedHeader.typ.toLowerCase() : "";
                    const isInvalidPurpose =
                        typ === "id+jwt" ||
                        payload.token_use === "id" ||
                        (payload.token_use && payload.token_use !== "access") ||
                        Boolean((payload as any).at_hash) ||
                        Boolean(payload.nonce);
                    const isInvalidTime =
                        typeof payload.exp !== "number" ||
                        !Number.isFinite(payload.exp) ||
                        typeof payload.iat !== "number" ||
                        !Number.isFinite(payload.iat) ||
                        payload.iat > nowSec + 30;
                    if (isInvalidPurpose || isInvalidTime) {
                        return c.json(
                            { error: "invalid_token", error_description: "Token purpose or time claims are invalid for userinfo" },
                            401,
                            { "WWW-Authenticate": 'Bearer error="invalid_token"' }
                        );
                    }
                    if (payload && payload.sub) {
                        const tbDenied = await enforceHierarchicalTokenBuckets(c, {
                            userId: String(payload.sub),
                            clientId: (payload.client_id as string) || (payload.azp as string) || null,
                        });
                        if (tbDenied) {
                            return tbDenied;
                        }
                        const database = await (deps.getDb ?? getDb)();
                        const userId = String(payload.sub);
                        const targetClientId = (payload.client_id || payload.azp || (typeof payload.aud === "string" ? payload.aud : payload.aud?.[0]) || "") as string;

                        const queryClientId = c.req.query("client_id");
                        if (queryClientId && queryClientId !== targetClientId) {
                            return c.json(
                                { error: "invalid_request", error_description: "Query client_id does not match authenticated token client" },
                                400
                            );
                        }

                        if (!targetClientId) {
                            return c.json(
                                { error: "invalid_token", error_description: "Token is missing required client audience" },
                                401,
                                { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token is missing required client audience"' }
                            );
                        }

                        const [userDoc, clientDoc] = await Promise.all([
                            database.collection("user").findOne({
                                $or: [
                                    { id: userId },
                                    ...(ObjectId.isValid(userId) && userId.length === 24 ? [{ _id: new ObjectId(userId) }] : [])
                                ]
                            }),
                            (deps.resolveClient ?? resolveOAuthClient)(database, targetClientId),
                        ]);

                        // Authoritative Account Eligibility Check
                        const tokenIssuedAtMs = typeof payload.iat_ms === "number"
                            ? payload.iat_ms
                            : (typeof payload.iat === "number" ? payload.iat * 1000 : undefined);
                        const tokenVersion = typeof payload.token_version === "number" ? payload.token_version : undefined;
                        const eligibility = await checkAccountEligibilityWithLedger(database, userDoc, {
                            tokenIssuedAtMs,
                            tokenIssuedAtSec: payload.iat,
                            tokenVersion,
                        });
                        if (!eligibility.eligible) {
                            return c.json(
                                { error: "invalid_token", error_description: `User account is ineligible or revoked: ${eligibility.reason}` },
                                401,
                                { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="User account is ineligible or revoked"' }
                            );
                        }

                        if (!clientDoc || clientDoc.disabled || clientDoc.isAmbiguous) {
                            return c.json(
                                { error: "invalid_client", error_description: "Target client is disabled, ambiguous, or not found" },
                                401
                            );
                        }
                        if (
                            clientDoc.signingAlg !== undefined &&
                            clientDoc.signingAlg !== null &&
                            !isSupportedSigningAlgorithm(clientDoc.signingAlg)
                        ) {
                            return c.json(
                                { error: "invalid_client", error_description: "Target client signing algorithm policy is unsupported" },
                                401
                            );
                        }
                        const expectedClientAlg = clientDoc.signingAlg ?? "RS256";
                        if (resolvedKey.alg !== expectedClientAlg) {
                            return c.json(
                                { error: "invalid_token", error_description: "Token signing algorithm does not match client policy" },
                                401,
                                { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token signing algorithm mismatch"' }
                            );
                        }

                        const hasAccess = await (deps.checkPrivateAccess ?? checkPrivateAppTokenAccess)(database, userDoc, clientDoc);
                        if (!hasAccess) {
                            return c.json(
                                { error: "forbidden", error_description: "User is not an authorized member of this private application" },
                                403
                            );
                        }

                        const familyId = payload && (payload as any).family_id ? String((payload as any).family_id) : null;
                        const [familyDoc, resolved] = await Promise.all([
                            familyId
                                ? database.collection("oauth_token_families").findOne({
                                      familyId,
                                      ...(targetClientId ? { clientId: targetClientId } : {}),
                                  })
                                : Promise.resolve(null),
                            (deps.resolveRole ?? resolveUserRoleForClient)(database, userDoc, targetClientId),
                        ]);
                        if (familyId && (!familyDoc || familyDoc.status === "revoked")) {
                            return c.json(
                                { error: "invalid_token", error_description: "Token family has been revoked" },
                                401,
                                { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token family has been revoked"' }
                            );
                        }

                        // Scope and Privacy Enforcement (Slice 2)
                        const scopes = ((payload.scope as string) || "openid").split(" ").map(s => s.trim().toLowerCase());
                        const scopeSet = new Set(scopes);
                        let responsePayload: Record<string, any> = {
                            sub: userId,
                            role: resolved.role,
                            scoped_client_id: resolved.scopedClientId,
                        };

                        if (scopeSet.has("email") && (userDoc?.email || payload.email)) {
                            responsePayload.email = userDoc?.email || payload.email;
                            responsePayload.email_verified = userDoc?.emailVerified ?? false;
                        }

                        if (scopeSet.has("profile")) {
                            responsePayload.name = userDoc?.name || payload.name || (userDoc?.email ? userDoc.email.split("@")[0] : userId);
                        }

                        const runtimeProtected = resolveRuntimeProtectedDeps(database, deps);
                        if (runtimeProtected.protectedProfileStore && runtimeProtected.accountKeyProvider) {
                            try {
                                responsePayload = await resolveAuthorizedProtectedUserInfoClaims({
                                    store: runtimeProtected.protectedProfileStore,
                                    provider: runtimeProtected.accountKeyProvider,
                                    accountId: userId,
                                    migrationMode: deps.migrationMode ?? "compat",
                                    userDoc,
                                    scopes,
                                    claims: responsePayload,
                                });
                            } catch (err) {
                                const mapped = mapProtectedUserInfoError(c, err);
                                if (mapped) return mapped;
                                throw err;
                            }
                        } else {
                            try {
                                await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, userId);
                            } catch (err) {
                                const mapped = mapProtectedUserInfoError(c, err);
                                if (mapped) return mapped;
                                throw err;
                            }
                        }

                        return c.json(filterConsumerClaims(responsePayload, scopes, userDoc), 200);
                    }
                }
            } catch {
                // fall through to error handling
            }
        }
        if (res.status >= 500) {
            return c.json(
                { error: "invalid_token", error_description: "Invalid or unsupported access token" },
                401,
                { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Invalid or unsupported access token"' }
            );
        }
        if (res.status === 200) {
            try {
                let data: any = null;
                try {
                    const text = await res.text();
                    data = JSON.parse(text);
                } catch {
                    return c.json(
                        { error: "invalid_token", error_description: "Invalid response from authorization server" },
                        401,
                        { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Invalid response from authorization server"' }
                    );
                }

                if (!data || (!data.sub && !data.id)) {
                    return c.json(
                        { error: "invalid_token", error_description: "Invalid or unsupported access token" },
                        401,
                        { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Invalid or unsupported access token"' }
                    );
                }

                const database = await (deps.getDb ?? getDb)();
                const userId = String(data.sub || data.id);
                const orConditions: any[] = [{ id: userId }];
                if (ObjectId.isValid(userId) && userId.length === 24) {
                    orConditions.push({ _id: new ObjectId(userId) });
                }
                const userDoc = await database.collection("user").findOne({
                    $or: orConditions
                });

                let accDoc: any = null;
                let tokenIssuedAtSec: number | undefined;
                let tokenIssuedAtMs: number | undefined;
                let tokenVersion: number | undefined;
                if (bearerToken) {
                    try {
                        accDoc = await database.collection("oauthAccessToken").findOne({
                            $or: [
                                { token: bearerToken },
                                { token: hashToken(bearerToken, "base64url") },
                                { token: hashToken(bearerToken, "hex") },
                            ],
                        });
                        if (accDoc?.createdAt) {
                            tokenIssuedAtMs = new Date(accDoc.createdAt).getTime();
                            tokenIssuedAtSec = Math.floor(tokenIssuedAtMs / 1000);
                        }
                        if (accDoc?.tokenVersion !== undefined) {
                            tokenVersion = accDoc.tokenVersion;
                        }
                    } catch {}
                }

                // Authoritative Account Eligibility Check
                const eligibility = await checkAccountEligibilityWithLedger(database, userDoc, {
                    tokenIssuedAtMs,
                    tokenIssuedAtSec: tokenIssuedAtSec ?? Math.floor(Date.now() / 1000),
                    tokenVersion,
                });
                if (!eligibility.eligible) {
                    return c.json(
                        { error: "invalid_token", error_description: `User account is ineligible or revoked: ${eligibility.reason}` },
                        401,
                        { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="User account is ineligible or revoked"' }
                    );
                }

                let targetClientId = (accDoc?.clientId || data.client_id || data.clientId || "") as string;
                if (!targetClientId && bearerToken) {
                    try {
                        const decoded: any = decodeJwt(bearerToken);
                        targetClientId = (decoded?.client_id || decoded?.azp || (typeof decoded?.aud === "string" ? decoded.aud : decoded?.aud?.[0]) || "") as string;
                    } catch {}
                }

                if (!targetClientId) {
                    return c.json(
                        { error: "invalid_token", error_description: "Token is missing required client audience" },
                        401,
                        { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token is missing required client audience"' }
                    );
                }

                const queryClientId = c.req.query("client_id");
                if (queryClientId && queryClientId !== targetClientId) {
                    return c.json(
                        { error: "invalid_request", error_description: "Query client_id does not match authenticated token client" },
                        400
                    );
                }

                const clientDoc = await (deps.resolveClient ?? resolveOAuthClient)(database, targetClientId);
                if (!clientDoc || clientDoc.disabled || clientDoc.isAmbiguous) {
                    return c.json(
                        { error: "invalid_client", error_description: "Target client is disabled, ambiguous, or not found" },
                        401
                    );
                }

                const hasAccess = await (deps.checkPrivateAccess ?? checkPrivateAppTokenAccess)(database, userDoc, clientDoc);
                if (!hasAccess) {
                    return c.json(
                        { error: "forbidden", error_description: "User is not an authorized member of this private application" },
                        403
                    );
                }

                if (accDoc?.familyId) {
                    const familyDoc = await database.collection("oauth_token_families").findOne({
                        familyId: String(accDoc.familyId),
                        ...(targetClientId ? { clientId: targetClientId } : {}),
                    });
                    if (!familyDoc || familyDoc.status === "revoked") {
                        return c.json(
                            { error: "invalid_token", error_description: "Token family has been revoked" },
                            401,
                            { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Token family has been revoked"' }
                        );
                    }
                }

                const resolved = await (deps.resolveRole ?? resolveUserRoleForClient)(database, userDoc, targetClientId);
                data.role = resolved.role;
                data.scoped_client_id = resolved.scopedClientId;
                const opaqueScopes = accDoc?.scopes || accDoc?.scope || "openid";
                const runtimeProtected = resolveRuntimeProtectedDeps(database, deps);
                if (runtimeProtected.protectedProfileStore && runtimeProtected.accountKeyProvider) {
                    try {
                        data = await resolveAuthorizedProtectedUserInfoClaims({
                            store: runtimeProtected.protectedProfileStore,
                            provider: runtimeProtected.accountKeyProvider,
                            accountId: userId,
                            migrationMode: deps.migrationMode ?? "compat",
                            userDoc,
                            scopes: opaqueScopes,
                            claims: data,
                        });
                    } catch (err) {
                        const mapped = mapProtectedUserInfoError(c, err);
                        if (mapped) return mapped;
                        throw err;
                    }
                } else {
                    try {
                        await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, userId);
                    } catch (err) {
                        const mapped = mapProtectedUserInfoError(c, err);
                        if (mapped) return mapped;
                        throw err;
                    }
                }
                return c.json(filterConsumerClaims(data, opaqueScopes, userDoc), 200);
            } catch (err) {
                console.error("[USERINFO_ERR]", err);
                return c.json(
                    { error: "invalid_token", error_description: "Failed to process userinfo request" },
                    401,
                    { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Failed to process userinfo request"' }
                );
            }
        }
        return res;
    } catch {
        return c.json(
            { error: "invalid_token", error_description: "Invalid or unsupported access token" },
            401,
            { "WWW-Authenticate": 'Bearer error="invalid_token", error_description="Invalid or unsupported access token"' }
        );
    }
}
