import crypto from "crypto";
import { ObjectId } from "mongodb";
import { SignJWT } from "jose";
import { getDb } from "../../../infrastructure/database/mongo";
import { config } from "../../../config";
import { toApprovedDisplayLabel, isEmailShaped } from "../../../security/validation/security";
import { checkAccountEligibilityWithLedger } from "../../../security/policies/account-eligibility";
import { getIdpSigningKey, resolveUserRoleForClient, type SupportedSigningAlgorithm } from "./keys";
import { isSupportedSigningAlgorithm } from "../../../security/crypto/signing-key-envelope";
import { AccountKeyAccessError, type AccountKeyProvider } from "../../identity/accounts/account-key-provider";
import { createConfiguredAccountKeyProvider, resolveRuntimeProtectedDeps } from "../../identity/accounts/key-provider-factory";
import { filterConsumerClaims } from "../../identity/privacy/claim-policy";
import { ProtectedFieldError } from "../../identity/profile/protected-envelope";
import {
    assertNoProtectedProfileWithoutProvider,
    resolveAuthorizedProtectedUserInfoClaims,
    type ProtectedProfileCollection,
} from "../../identity/profile/protected-profile-store";

export interface ProtectedTokenClaimDeps {
    protectedProfileStore?: ProtectedProfileCollection;
    accountKeyProvider?: AccountKeyProvider;
    migrationMode?: "compat" | "strict";
    preResolvedProtectedClaims?: Record<string, any>;
}

export interface MintJwtDeps extends ProtectedTokenClaimDeps {
    getDb?: () => Promise<any>;
    getSigningKey?: typeof getIdpSigningKey;
    resolveRole?: (database: any, userDoc: any, clientId: string) => Promise<{ role: string; scopedClientId: string | null }>;
    preResolvedUserDoc?: any;
    preResolvedEligibilityChecked?: boolean;
}

export interface TokenGrantDeps extends MintJwtDeps {
    authHandler?: (req: Request) => Promise<Response>;
}

export function mapProtectedTokenError(c: any, err: unknown): Response | null {
    if (err instanceof AccountKeyAccessError) {
        const status = err.code === "provider_outage" ? 503 : 403;
        return c.json({ error: err.code, error_description: err.message }, status);
    }
    if (err instanceof ProtectedFieldError) {
        return c.json({ error: err.code, error_description: err.message }, err.code === "profile_not_found" ? 404 : 500);
    }
    return null;
}

export function buildProtectedIdTokenClaimFilter(
    scopes: string | string[],
    userDoc: any,
    deps: ProtectedTokenClaimDeps = {}
): (payload: Record<string, any>) => Promise<Record<string, any>> {
    return async (payload: Record<string, any>) => {
        let next = { ...payload };
        if (deps.preResolvedProtectedClaims) {
            next = { ...next, ...deps.preResolvedProtectedClaims };
        } else {
            const runtimeProtected = deps.accountKeyProvider
                ? deps
                : resolveRuntimeProtectedDeps(await getDb(), deps);
            const accountId = String(userDoc?._id || userDoc?.id || payload.sub || "");
            if (runtimeProtected.accountKeyProvider && runtimeProtected.protectedProfileStore) {
                next = await resolveAuthorizedProtectedUserInfoClaims({
                    store: runtimeProtected.protectedProfileStore,
                    provider: runtimeProtected.accountKeyProvider,
                    accountId,
                    migrationMode: deps.migrationMode ?? "compat",
                    userDoc,
                    scopes,
                    claims: next,
                });
            } else if (runtimeProtected.protectedProfileStore && accountId) {
                await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, accountId);
            }
        }
        return filterConsumerClaims(next, scopes, userDoc);
    };
}

export async function mintJwtAccessToken(params: {
    userId: string;
    clientId: string;
    expiresInSeconds?: number;
    scope?: string;
    tokenIssuedAtSec?: number;
    tokenIssuedAtMs?: number;
    tokenVersion?: number;
    familyId?: string;
    signingAlg?: SupportedSigningAlgorithm;
}, deps: MintJwtDeps = {}): Promise<string | null> {
    try {
        const database = await (deps.getDb ?? getDb)();
        let targetAlg: SupportedSigningAlgorithm = "RS256";
        if (params.signingAlg !== undefined) {
            if (!isSupportedSigningAlgorithm(params.signingAlg)) {
                console.error(`[MINT_JWT_ACCESS_TOKEN] Unsupported signing algorithm: ${params.signingAlg}`);
                return null;
            }
            targetAlg = params.signingAlg;
        } else if (params.clientId && database) {
            const clientDoc = await database.collection("oauthClient").findOne(
                { clientId: params.clientId },
                { projection: { signingAlg: 1 } }
            );
            if (clientDoc?.signingAlg !== undefined && clientDoc.signingAlg !== null) {
                if (!isSupportedSigningAlgorithm(clientDoc.signingAlg)) {
                    console.error(`[MINT_JWT_ACCESS_TOKEN] Unsupported client signingAlg for ${params.clientId}`);
                    return null;
                }
                targetAlg = clientDoc.signingAlg;
            }
        }

        const signingKey = await (deps.getSigningKey ?? getIdpSigningKey)(targetAlg);
        if (!signingKey || signingKey.alg !== targetAlg) return null;
        const orConditions: any[] = [{ id: params.userId }];
        if (ObjectId.isValid(params.userId) && String(params.userId).length === 24) {
            orConditions.push({ _id: new ObjectId(params.userId) });
        }
        const userDoc = deps.preResolvedUserDoc ?? await database.collection("user").findOne({
            $or: orConditions
        });

        // Enforce Authoritative Account Eligibility
        const nowMs = Date.now();
        const tokenIssuedAtMs = params.tokenIssuedAtMs ?? (params.tokenIssuedAtSec ? params.tokenIssuedAtSec * 1000 : nowMs);
        const tokenIssuedAtSec = params.tokenIssuedAtSec ?? Math.floor(tokenIssuedAtMs / 1000);
        const tokenVersion = params.tokenVersion ?? (typeof userDoc?.tokenVersion === "number" ? userDoc.tokenVersion : 1);

        if (!deps.preResolvedEligibilityChecked) {
            const eligibility = await checkAccountEligibilityWithLedger(database, userDoc, {
                tokenIssuedAtMs,
                tokenIssuedAtSec,
                tokenVersion,
            });
            if (!eligibility.eligible) {
                console.warn(`[MINT_JWT_ACCESS_TOKEN] Denied token minting for ineligible account ${params.userId}: ${eligibility.reason}`);
                return null;
            }
        }

        const { role, scopedClientId } = await (deps.resolveRole ?? resolveUserRoleForClient)(database, userDoc, params.clientId);

        // Scope and Privacy Enforcement (Slice 2): Release claims only under granted scopes
        const scopes = (params.scope || "openid profile email")
            .split(" ")
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
        const scopeSet = new Set(scopes);

        const email = scopeSet.has("email") ? (userDoc?.email || undefined) : undefined;
        const emailVerified = scopeSet.has("email") ? (userDoc?.emailVerified ?? undefined) : undefined;
        const rawName = userDoc?.name || (userDoc?.email ? userDoc.email.split("@")[0] : undefined);
        const safeName = isEmailShaped(rawName) ? toApprovedDisplayLabel(rawName) : rawName;
        const name = scopeSet.has("profile") ? safeName : undefined;
        const ttl = params.expiresInSeconds || 900;

        const claims: Record<string, any> = {
            sub: params.userId,
            role,
            scoped_client_id: scopedClientId,
            client_id: params.clientId,
            azp: params.clientId,
            token_use: "access",
            scope: params.scope || "openid profile email",
            iat_ms: tokenIssuedAtMs,
            token_version: tokenVersion,
        };

        if (params.familyId) {
            claims.family_id = params.familyId;
        }

        if (email !== undefined) claims.email = email;
        if (emailVerified !== undefined) claims.email_verified = emailVerified;
        if (name !== undefined) claims.name = name;

        const runtimeProtected = resolveRuntimeProtectedDeps(database, deps);
        let finalClaims = claims;
        if (deps.preResolvedProtectedClaims) {
            finalClaims = filterConsumerClaims({ ...finalClaims, ...deps.preResolvedProtectedClaims }, scopes, userDoc);
        } else if (runtimeProtected.protectedProfileStore && runtimeProtected.accountKeyProvider) {
            finalClaims = await resolveAuthorizedProtectedUserInfoClaims({
                store: runtimeProtected.protectedProfileStore,
                provider: runtimeProtected.accountKeyProvider,
                accountId: params.userId,
                migrationMode: deps.migrationMode ?? "compat",
                userDoc,
                scopes,
                claims: finalClaims,
            });
            finalClaims = filterConsumerClaims(finalClaims, scopes, userDoc);
        } else if (!runtimeProtected.accountKeyProvider) {
            await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, params.userId);
        }

        const signingAlg = signingKey.alg ?? targetAlg ?? "RS256";
        const jwt = await new SignJWT(finalClaims)
            .setProtectedHeader({ alg: signingAlg, kid: signingKey.kid, typ: "at+jwt" })
            .setIssuedAt()
            .setIssuer(config.auth.baseURL)
            .setAudience(params.clientId)
            .setExpirationTime(`${ttl}s`)
            .setJti(crypto.randomUUID())
            .sign(signingKey.privateKey);

        return jwt;
    } catch (err) {
        if (err instanceof AccountKeyAccessError || err instanceof ProtectedFieldError) {
            throw err;
        }
        console.error("[MINT_JWT_ACCESS_TOKEN] Error minting JWT access token:", err);
        return null;
    }
}

export async function resignIdTokenWithNewAtHash(
    idToken: string,
    newAccessToken: string,
    claimFilter?: (payload: Record<string, any>) => Record<string, any> | Promise<Record<string, any>>,
    getSigningKeyFn: typeof getIdpSigningKey = getIdpSigningKey,
    signingAlg: SupportedSigningAlgorithm = "RS256"
): Promise<string> {
    if (!idToken || typeof idToken !== "string") {
        throw new Error("Invalid ID token provided for re-signing");
    }
    const parts = idToken.split(".");
    if (parts.length !== 3) {
        throw new Error("Malformed ID token structure");
    }
    let idPayload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
    if (claimFilter) {
        idPayload = await claimFilter(idPayload);
    }
    if (idPayload.at_hash) {
        const newAtHash = crypto
            .createHash("sha256")
            .update(newAccessToken)
            .digest()
            .subarray(0, 16)
            .toString("base64url");
        idPayload.at_hash = newAtHash;
    }
    if (!isSupportedSigningAlgorithm(signingAlg)) {
        throw new Error(`Unsupported ID token signing algorithm: ${String(signingAlg)}`);
    }
    const targetAlg: SupportedSigningAlgorithm = signingAlg;
    const signingKey = await getSigningKeyFn(targetAlg);
    if (!signingKey || (signingKey.alg && signingKey.alg !== targetAlg)) {
        throw new Error(`Signing key unavailable for algorithm ${targetAlg}`);
    }
    idPayload.token_use = "id";
    return await new SignJWT(idPayload)
        .setProtectedHeader({ alg: targetAlg, kid: signingKey.kid, typ: "id+jwt" })
        .sign(signingKey.privateKey);
}
