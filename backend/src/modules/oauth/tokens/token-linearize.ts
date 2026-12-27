import { ObjectId } from "mongodb";
import { hashToken } from "../../../security/validation/security";
import {
    commitClientIssuanceLinearization,
    commitUserIssuanceLinearization,
    type ClientIssuanceFence,
} from "../clients/client-fence";
export {
    buildClientIssuanceFence,
    commitClientIssuanceLinearization,
    commitUserIssuanceLinearization,
    commitSelectedSessionLinearization,
    resolveSessionFenceFromTransaction,
    purgeAuthorizationCodeOnCommitFailure,
    finalizeAuthorizeCodeWithFence,
    isArtifactInvalidatedByClientTransition,
    type ClientIssuanceFence,
    type SelectedSessionIssuanceFence,
} from "../clients/client-fence";

/**
 * Resolves authenticated subject userId from ID token, access token JWT payload, or database tokens.
 */
export async function resolveTokenSubjectUserId(
    database: any,
    tokenData: any,
    fallbackUserId?: string
): Promise<string | undefined> {
    if (fallbackUserId) return fallbackUserId;

    if (tokenData?.id_token && typeof tokenData.id_token === "string") {
        const parts = tokenData.id_token.split(".");
        if (parts.length === 3) {
            try {
                const jwtPayload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
                const sub = jwtPayload.sub || jwtPayload.userId;
                if (sub) return String(sub);
            } catch {}
        }
    }

    if (tokenData?.access_token && typeof tokenData.access_token === "string") {
        const parts = tokenData.access_token.split(".");
        if (parts.length === 3) {
            try {
                const jwtPayload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf-8"));
                const sub = jwtPayload.sub || jwtPayload.userId;
                if (sub) return String(sub);
            } catch {}
        }
    }

    for (let attempt = 0; attempt < 5; attempt++) {
        if (attempt > 0) await new Promise((r) => setTimeout(r, 40 * attempt));
        if (tokenData?.refresh_token) {
            const refDoc = await database.collection("oauthRefreshToken").findOne({
                token: tokenData.refresh_token,
            });
            if (refDoc?.userId) return String(refDoc.userId);
        }
        if (tokenData?.access_token) {
            const accDoc = await database.collection("oauthAccessToken").findOne({
                token: tokenData.access_token,
            });
            if (accDoc?.userId) return String(accDoc.userId);
        }
    }

    return undefined;
}

export interface TokenCommitSessionGuard {
    sessionId?: string;
    transactionId?: string;
    familyId?: string;
}

/**
 * Exact Issuance/Revocation Linearization Point:
 * Durable Conditional State Transition coordinated with user, client,
 * and optional session/transaction/token-family revocation fences.
 */
export async function commitTokenIssuanceLinearization(
    database: any,
    resolvedUserId: string,
    expectedTokenVersion: number,
    issuedAtMs?: number,
    clientFence?: ClientIssuanceFence,
    sessionGuard?: TokenCommitSessionGuard
): Promise<boolean> {
    const runCommit = async (dbSession?: any): Promise<boolean> => {
        const opt = dbSession ? { session: dbSession } : {};
        if (clientFence) {
            const clientOk = await commitClientIssuanceLinearization(database, clientFence, dbSession);
            if (!clientOk) return false;
        }
        if (sessionGuard?.transactionId) {
            // Conditional write on pending, unrevoked transaction so concurrent revocation
            // cannot interleave with issuance inside the transaction.
            const txStamp = await database.collection("oauth_transactions").findOneAndUpdate(
                {
                    transactionId: sessionGuard.transactionId,
                    $or: [{ revokedAt: null }, { revokedAt: { $exists: false } }],
                },
                { $set: { lastTokenIssuedAt: new Date() } },
                { ...opt, returnDocument: "after" }
            );
            const txDoc = txStamp && (txStamp.value !== undefined ? txStamp.value : txStamp);
            if (!txDoc) return false;
        }
        if (sessionGuard?.familyId) {
            // Conditional write on active status so concurrent family revocation conflicts atomically.
            const famStamp = await database.collection("oauth_token_families").findOneAndUpdate(
                { familyId: sessionGuard.familyId, status: "active" },
                { $set: { lastTokenIssuedAt: new Date() } },
                { ...opt, returnDocument: "after" }
            );
            const famDoc = famStamp && (famStamp.value !== undefined ? famStamp.value : famStamp);
            if (!famDoc) return false;
        }
        if (sessionGuard?.sessionId) {
            const sid = String(sessionGuard.sessionId);
            const sessFilters: any[] = [{ id: sid }];
            if (ObjectId.isValid(sid) && sid.length === 24) sessFilters.push({ _id: new ObjectId(sid) });
            const sessStamp = await database.collection("session").findOneAndUpdate(
                {
                    $or: sessFilters,
                    expiresAt: { $gt: new Date(), $type: "date" },
                    $and: [{ $or: [{ revokedAt: null }, { revokedAt: { $exists: false } }] }],
                },
                { $set: { lastTokenIssuedAt: new Date() } },
                { ...opt, returnDocument: "after" }
            );
            const stamped = sessStamp && (sessStamp.value !== undefined ? sessStamp.value : sessStamp);
            if (!stamped) return false;
        }
        return commitUserIssuanceLinearization(database, resolvedUserId, expectedTokenVersion, issuedAtMs, dbSession);
    };

    const requiresTx = Boolean(sessionGuard && (sessionGuard.sessionId || sessionGuard.familyId || sessionGuard.transactionId));
    const mongoClient = (database as any).client;
    if (requiresTx) {
        if (!mongoClient || typeof mongoClient.startSession !== "function") {
            // Fail closed: never run multi-collection issuance/revocation fencing without a transaction.
            return false;
        }
        const dbSession = mongoClient.startSession();
        try {
            let ok = false;
            await dbSession.withTransaction(async () => {
                ok = await runCommit(dbSession);
                if (!ok) await dbSession.abortTransaction();
            });
            return ok;
        } finally {
            await dbSession.endSession().catch(() => {});
        }
    }
    return runCommit(undefined);
}

/**
 * Purge newly minted tokens and token family state when access token signing fails.
 */
export async function purgeTokensOnMintFailure(
    database: any,
    tokenData: any,
    familyId?: string | null
): Promise<void> {
    const newRefreshStoredHash = tokenData.refresh_token ? hashToken(tokenData.refresh_token, "base64url") : null;
    const newAccessStoredHash = tokenData.access_token ? hashToken(tokenData.access_token, "base64url") : null;

    if (tokenData.refresh_token) {
        await database.collection("oauthRefreshToken").deleteMany({
            $or: [
                { token: tokenData.refresh_token },
                ...(newRefreshStoredHash ? [{ token: newRefreshStoredHash }] : []),
            ],
        }).catch(() => {});
        if (familyId) {
            await database.collection("oauth_token_families").deleteMany({ familyId }).catch(() => {});
        }
    }
    if (tokenData.access_token) {
        await database.collection("oauthAccessToken").deleteMany({
            $or: [
                { token: tokenData.access_token },
                ...(newAccessStoredHash ? [{ token: newAccessStoredHash }] : []),
            ],
        }).catch(() => {});
    }
}

/**
 * Purge tokens and revoke token family state when conditional linearization commit fails.
 */
export async function purgeTokensOnCommitFailure(
    database: any,
    canonicalClientId: string,
    resolvedUserId: string,
    jwtAt: string,
    tokenData: any,
    familyId?: string | null,
    revokeFamilyInsteadOfDelete?: boolean,
    scope: "targeted" | "account" = "targeted"
): Promise<void> {
    const familyQuery = familyId
        ? { familyId }
        : scope === "account"
            ? { clientId: canonicalClientId, userId: resolvedUserId }
            : null;
    const atHashes = tokenData?.access_token
        ? [tokenData.access_token, hashToken(tokenData.access_token, "base64url"), hashToken(tokenData.access_token, "hex")]
        : [];
    const rtHashes = tokenData?.refresh_token
        ? [tokenData.refresh_token, hashToken(tokenData.refresh_token, "base64url"), hashToken(tokenData.refresh_token, "hex")]
        : [];

    // Targeted cleanup preserves legitimate tokens belonging to unrelated sessions
    // of the same user and client. Never fall back to deleting all families for
    // client+user when scope="targeted" and familyId is absent.
    const accessOr: Record<string, any>[] = [
        { token: jwtAt },
        ...atHashes.map((t) => ({ token: t })),
        ...(familyId ? [{ familyId }] : []),
    ];
    const refreshOr: Record<string, any>[] = [
        ...rtHashes.map((t) => ({ token: t })),
        ...(familyId ? [{ familyId }] : []),
    ];
    if (scope === "account") {
        accessOr.push({ clientId: canonicalClientId, userId: resolvedUserId });
        refreshOr.push({ clientId: canonicalClientId, userId: resolvedUserId });
    }

    await Promise.all([
        accessOr.length > 0
            ? database.collection("oauthAccessToken").deleteMany({ $or: accessOr })
            : Promise.resolve(),
        refreshOr.length > 0
            ? database.collection("oauthRefreshToken").deleteMany({ $or: refreshOr })
            : Promise.resolve(),
        familyQuery
            ? (revokeFamilyInsteadOfDelete
                ? database.collection("oauth_token_families").updateMany(familyQuery, {
                    $set: { status: "revoked", revokedAt: new Date(), rotating: false },
                })
                : database.collection("oauth_token_families").deleteMany(familyQuery))
            : Promise.resolve(),
    ]);
}
