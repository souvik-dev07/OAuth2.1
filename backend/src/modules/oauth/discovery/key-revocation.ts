import { ObjectId } from "mongodb";

let signingKeyOverrideForTesting: (() => Promise<{ privateKey: any; kid: string; alg?: any } | null>) | null = null;
export function setSigningKeyOverrideForTesting(
    override: (() => Promise<{ privateKey: any; kid: string; alg?: any } | null>) | null
): void {
    signingKeyOverrideForTesting = override;
}
export function getSigningKeyOverrideForTesting() {
    return signingKeyOverrideForTesting;
}

export type TokenBarrierStage =
    | "before_authorize_commit"
    | "before_issuance_commit"
    | "after_issuance_commit"
    | "before_fence_code"
    | "before_fence_refresh"
    | "after_lease_claim"
    | "before_selected_session_commit";

let tokenBarrierHookForTesting: ((stage: TokenBarrierStage, userId?: string) => Promise<void>) | null = null;
export function setTokenBarrierHookForTesting(hook: ((stage: TokenBarrierStage, userId?: string) => Promise<void>) | null): void {
    tokenBarrierHookForTesting = hook;
}
export function getTokenBarrierHookForTesting(): ((stage: TokenBarrierStage, userId?: string) => Promise<void>) | null {
    return tokenBarrierHookForTesting;
}

export async function revokeUserTokensDurable(database: any, userId: string, revocationTime?: Date): Promise<number> {
    const now = revocationTime || new Date();
    const filter = {
        $or: [
            { id: userId },
            ...(ObjectId.isValid(userId) && userId.length === 24 ? [{ _id: new ObjectId(userId) }] : []),
        ],
    };

    const updateResult = await database.collection("user").findOneAndUpdate(
        filter,
        [
            {
                $set: {
                    tokenVersion: {
                        $add: [{ $ifNull: ["$tokenVersion", 1] }, 1],
                    },
                    tokensRevokedBefore: {
                        $cond: {
                            if: { $gt: ["$tokensRevokedBefore", now] },
                            then: "$tokensRevokedBefore",
                            else: now,
                        },
                    },
                },
            },
        ],
        { returnDocument: "after" }
    );

    const updatedDoc = updateResult?.value || updateResult;
    const finalVersion = typeof updatedDoc?.tokenVersion === "number" ? updatedDoc.tokenVersion : 2;

    await database.collection("oauth_token_families").updateMany(
        { userId },
        { $set: { status: "revoked", revokedAt: now, rotating: false } }
    );

    await Promise.all([
        database.collection("oauthAccessToken").deleteMany({ userId }),
        database.collection("oauthRefreshToken").deleteMany({ userId }),
    ]);

    return finalVersion;
}
