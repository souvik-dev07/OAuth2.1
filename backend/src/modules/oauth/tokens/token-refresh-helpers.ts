import { hashToken } from "../../../security/validation/security";
import { mapProtectedTokenError, type TokenGrantDeps } from "../discovery/jwt";
import { AccountKeyAccessError } from "../../identity/accounts/account-key-provider";
import { resolveRuntimeProtectedDeps } from "../../identity/accounts/key-provider-factory";
import {
    assertNoProtectedProfileWithoutProvider,
    resolveAuthorizedProtectedUserInfoClaims,
} from "../../identity/profile/protected-profile-store";
import { purgeTokensOnMintFailure } from "./token-linearize";

import { isSupportedSigningAlgorithm, type SupportedSigningAlgorithm } from "../../../security/crypto/signing-key-envelope";

export function resolveRefreshClientSigningAlg(clientDoc: any): SupportedSigningAlgorithm | null {
    const raw = clientDoc?.signingAlg;
    if (raw === undefined || raw === null) return "RS256";
    return isSupportedSigningAlgorithm(raw) ? raw : null;
}

export async function releaseRotationLock(
    database: any,
    activeTokenHash: string,
    clientId: string,
    leaseOwner?: string
): Promise<void> {
    const filter: Record<string, any> = { activeTokenHash, clientId, rotating: true };
    if (leaseOwner) filter.rotationOwner = leaseOwner;
    await database.collection("oauth_token_families").updateOne(
        filter,
        { $set: { rotating: false }, $unset: { rotationOwner: "" } }
    ).catch(() => {});
}

export async function loadRefreshTokenMetadata(
    database: any,
    refreshToken: string,
    existingFamily: any
): Promise<{
    preRefreshIssuedAtSec?: number;
    preRefreshIssuedAtMs?: number;
    preRefreshTokenVersion?: number;
    preRefreshUserId?: string;
}> {
    let preRefreshIssuedAtSec: number | undefined;
    let preRefreshIssuedAtMs: number | undefined;
    let preRefreshTokenVersion: number | undefined;
    let preRefreshUserId: string | undefined = existingFamily?.userId;

    if (existingFamily?.createdAt) {
        preRefreshIssuedAtMs = new Date(existingFamily.createdAt).getTime();
        preRefreshIssuedAtSec = Math.floor(preRefreshIssuedAtMs / 1000);
    }
    if (existingFamily?.tokenVersion !== undefined) {
        preRefreshTokenVersion = existingFamily.tokenVersion;
    }
    if (!preRefreshUserId || !preRefreshIssuedAtMs) {
        try {
            const oldDoc = await database.collection("oauthRefreshToken").findOne({
                $or: [
                    { token: refreshToken },
                    { token: hashToken(refreshToken, "base64url") },
                    { token: hashToken(refreshToken, "hex") },
                ],
            });
            if (oldDoc) {
                if (oldDoc.userId && !preRefreshUserId) {
                    preRefreshUserId = String(oldDoc.userId);
                }
                if (oldDoc.createdAt) {
                    preRefreshIssuedAtMs = new Date(oldDoc.createdAt).getTime();
                    preRefreshIssuedAtSec = Math.floor(preRefreshIssuedAtMs / 1000);
                }
                if (oldDoc.tokenVersion !== undefined) {
                    preRefreshTokenVersion = oldDoc.tokenVersion;
                }
            }
        } catch {}
    }

    return { preRefreshIssuedAtSec, preRefreshIssuedAtMs, preRefreshTokenVersion, preRefreshUserId };
}

export async function preResolveRefreshProtectedClaims(params: {
    c: any;
    database: any;
    deps: TokenGrantDeps;
    preRefreshUserId?: string;
    preCheckUserDoc: any;
    preflightScopes?: string | string[];
    incomingHash: string;
    canonicalClientId: string;
    leaseOwner?: string;
}): Promise<{ ok: true; requestDeps: TokenGrantDeps } | { ok: false; response: Response }> {
    const { deps, preRefreshUserId, preCheckUserDoc } = params;
    const runtimeProtected = resolveRuntimeProtectedDeps(params.database, deps);
    if (!preRefreshUserId || !preCheckUserDoc) {
        return { ok: true, requestDeps: deps };
    }
    try {
        if (!runtimeProtected.accountKeyProvider) {
            await assertNoProtectedProfileWithoutProvider(runtimeProtected.protectedProfileStore, preRefreshUserId);
            return { ok: true, requestDeps: deps };
        }
        const preResolvedProtectedClaims = await resolveAuthorizedProtectedUserInfoClaims({
            store: runtimeProtected.protectedProfileStore,
            provider: runtimeProtected.accountKeyProvider,
            accountId: preRefreshUserId,
            migrationMode: deps.migrationMode ?? "compat",
            userDoc: preCheckUserDoc,
            scopes: params.preflightScopes || "openid profile email",
            claims: {},
        });
        return { ok: true, requestDeps: { ...deps, preResolvedProtectedClaims } };
    } catch (preflightErr) {
        const isTransientOutage =
            preflightErr instanceof AccountKeyAccessError && preflightErr.code === "provider_outage";
        if (isTransientOutage) {
            await releaseRotationLock(params.database, params.incomingHash, params.canonicalClientId, params.leaseOwner);
        } else {
            const revokeRes = await params.database.collection("oauth_token_families").updateOne(
                { activeTokenHash: params.incomingHash, clientId: params.canonicalClientId, rotationOwner: params.leaseOwner },
                { $set: { status: "revoked", revokedAt: new Date(), rotating: false }, $unset: { rotationOwner: "" } }
            ).catch(() => ({ matchedCount: 0 }));
            if (!revokeRes?.matchedCount) {
                await releaseRotationLock(params.database, params.incomingHash, params.canonicalClientId, params.leaseOwner);
            }
        }
        const mapped = mapProtectedTokenError(params.c, preflightErr);
        if (mapped) return { ok: false, response: mapped };
        throw preflightErr;
    }
}

export async function persistRefreshedTokens(
    database: any,
    params: {
        jwtAt: string;
        canonicalClientId: string;
        resolvedUserId: string;
        currentFamilyId?: string;
        tokenData: any;
        existingScopes?: string[];
        expectedRefreshTokenVersion: number;
    }
): Promise<void> {
    const scopes = params.tokenData.scope
        ? params.tokenData.scope.split(/\s+/).filter(Boolean)
        : (Array.isArray(params.existingScopes) && params.existingScopes.length > 0
            ? params.existingScopes
            : ["openid"]);
    await database.collection("oauthAccessToken").insertOne({
        token: params.jwtAt,
        clientId: params.canonicalClientId,
        userId: params.resolvedUserId,
        familyId: params.currentFamilyId || undefined,
        expiresAt: new Date(Date.now() + (params.tokenData.expires_in || 900) * 1000),
        createdAt: new Date(),
        scopes,
        tokenVersion: params.expectedRefreshTokenVersion,
    }).catch(() => {});

    if (params.tokenData.refresh_token) {
        await database.collection("oauthRefreshToken").updateOne(
            { token: params.tokenData.refresh_token },
            { $set: { familyId: params.currentFamilyId || undefined, tokenVersion: params.expectedRefreshTokenVersion } }
        ).catch(() => {});
    }
}

export async function revokeRotatedFamilyOnMintFailure(
    database: any,
    tokenData: any,
    familyId: string | undefined,
    newHash: string
): Promise<void> {
    await purgeTokensOnMintFailure(database, tokenData, null);
    if (familyId) {
        await database.collection("oauth_token_families").updateOne(
            { familyId, activeTokenHash: newHash },
            { $set: { status: "revoked", revokedAt: new Date(), rotating: false } }
        ).catch(() => {});
    }
}
