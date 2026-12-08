import crypto from "crypto";
import { ObjectId } from "mongodb";
import { generateKeyPair, exportJWK, importJWK } from "jose";
import { symmetricEncrypt } from "better-auth/crypto";
import { getDb } from "../../../infrastructure/database/mongo";
import { config } from "../../../config";
import { isSuperAdmin, checkUserIsClientAdmin } from "../../../middleware/admin-auth";
import {
    isSupportedSigningAlgorithm,
    sealSigningPrivateKeyV2,
    unwrapSigningPrivateKey,
    type SupportedSigningAlgorithm,
} from "../../../security/crypto/signing-key-envelope";

export type { SupportedSigningAlgorithm };

interface CachedSigningKey {
    privateKey: any;
    kid: string;
    alg: SupportedSigningAlgorithm;
    fetchedAt: number;
}

const signingKeyCache = new Map<SupportedSigningAlgorithm, CachedSigningKey>();

export async function resolveUserRoleForClient(
    database: any,
    userDoc: any,
    clientId: string
): Promise<{ role: string; scopedClientId: string | null }> {
    if (!userDoc) {
        return { role: "user", scopedClientId: null };
    }

    // 1. Global Super Admin: MAuth platform dashboard only.
    // USER-REQUIRED POLICY: Super admins must NEVER receive consumer app-admin privileges or enter consumer admin portals using their platform identity.
    if (isSuperAdmin(userDoc)) {
        return { role: "user", scopedClientId: null };
    }

    if (!clientId) {
        return { role: "user", scopedClientId: null };
    }

    // 2. Application Administrator: verify explicit assignment for this target clientId
    const userIdStr = (userDoc.id || userDoc._id)?.toString();
    if (userIdStr && database) {
        const isClientAdmin = await checkUserIsClientAdmin(database, userDoc, userIdStr, clientId);
        if (isClientAdmin) {
            return { role: "admin", scopedClientId: clientId };
        }
    }

    // 3. Default to role: "user" with scopedClientId null
    return { role: "user", scopedClientId: null };
}

async function generateAndStoreFreshKeypair(
    database: any,
    alg: SupportedSigningAlgorithm = "RS256"
): Promise<{ privateKey: any; kid: string; alg: SupportedSigningAlgorithm } | null> {
    try {
        const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
        const publicJwk: any = await exportJWK(publicKey);
        const privateJwk: any = await exportJWK(privateKey);
        const kid = alg === "RS256"
            ? `idp-key-${crypto.randomUUID()}`
            : `idp-pqc-${alg.toLowerCase()}-${crypto.randomUUID()}`;
        publicJwk.kid = kid;
        publicJwk.alg = alg;
        publicJwk.use = "sig";
        privateJwk.kid = kid;
        privateJwk.alg = alg;
        privateJwk.use = "sig";

        const isPqc = alg !== "RS256";
        const collectionName = isPqc ? "jwks_pqc" : "jwks";

        let storedV2: string | undefined;
        let storedLegacyCompatible: string = JSON.stringify(privateJwk);
        let keyFormat: "v2-aead" | "unencrypted" = "unencrypted";

        if (config.auth.secret) {
            try {
                const encV2 = sealSigningPrivateKeyV2(privateJwk, {
                    kid,
                    alg,
                    secret: config.auth.secret,
                });
                storedV2 = JSON.stringify(encV2);
                keyFormat = "v2-aead";

                if (!isPqc) {
                    // Keep Better Auth's symmetricEncrypt format in `privateKey` so Better Auth's
                    // internal jwt/oauthProvider plugin continues to decrypt RS256 keys seamlessly.
                    const legacyEnc = await symmetricEncrypt({
                        key: config.auth.secret,
                        data: JSON.stringify(privateJwk),
                    });
                    storedLegacyCompatible = JSON.stringify(legacyEnc);
                }
            } catch (encryptErr) {
                console.error("[getIdpSigningKey] Critical: Failed to encrypt fresh private key at rest:", encryptErr);
                return null;
            }
        }

        const newDoc: Record<string, any> = {
            _id: kid as any,
            id: kid,
            kid,
            alg,
            keyFormat,
            publicKey: JSON.stringify(publicJwk),
            privateKey: isPqc && storedV2 ? storedV2 : storedLegacyCompatible,
            ...(storedV2 ? { privateKeyV2: storedV2 } : {}),
            createdAt: new Date(),
            updatedAt: new Date(),
        };

        await database.collection(collectionName).insertOne(newDoc);
        console.log(`[getIdpSigningKey] Self-healed: generated and stored fresh ${alg} keypair (kid: ${kid})`);

        const entry: CachedSigningKey = {
            privateKey,
            kid,
            alg,
            fetchedAt: Date.now(),
        };
        signingKeyCache.set(alg, entry);
        return { privateKey, kid, alg };
    } catch (healErr) {
        console.error(`[getIdpSigningKey] Catastrophic failure self-healing ${alg} keypair:`, healErr);
        return null;
    }
}

let signingKeyOverrideForTesting: (() => Promise<{ privateKey: any; kid: string; alg?: SupportedSigningAlgorithm } | null>) | null = null;
export function setSigningKeyOverrideForTesting(
    override: (() => Promise<{ privateKey: any; kid: string; alg?: SupportedSigningAlgorithm } | null>) | null
): void {
    signingKeyOverrideForTesting = override;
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

export function clearSigningKeyCacheForTesting(): void {
    signingKeyCache.clear();
    signingKeyOverrideForTesting = null;
}

export async function getIdpSigningKey(
    requestedAlg: SupportedSigningAlgorithm = "RS256"
): Promise<{ privateKey: any; kid: string; alg: SupportedSigningAlgorithm } | null> {
    if (signingKeyOverrideForTesting) {
        const overridden = await signingKeyOverrideForTesting();
        return overridden ? { ...overridden, alg: overridden.alg ?? "RS256" } : null;
    }

    const alg: SupportedSigningAlgorithm = isSupportedSigningAlgorithm(requestedAlg) ? requestedAlg : "RS256";
    const now = Date.now();
    const cached = signingKeyCache.get(alg);
    if (cached && now - cached.fetchedAt < 60_000) {
        return { privateKey: cached.privateKey, kid: cached.kid, alg: cached.alg };
    }

    const database = await getDb();
    const isPqc = alg !== "RS256";
    const collectionName = isPqc ? "jwks_pqc" : "jwks";
    const filter = isPqc
        ? { privateKey: { $exists: true }, alg }
        : { privateKey: { $exists: true }, $or: [{ alg: "RS256" }, { alg: { $exists: false } }] };

    const jwksRecord = await database.collection(collectionName).findOne(filter, { sort: { createdAt: -1 } });
    if (!jwksRecord || (!jwksRecord.privateKey && !jwksRecord.privateKeyV2)) {
        console.warn(`[getIdpSigningKey] No valid ${alg} signing key found in database. Self-healing with fresh keypair...`);
        return generateAndStoreFreshKeypair(database, alg);
    }

    const kid = jwksRecord.kid || (jwksRecord._id ? jwksRecord._id.toString() : "idp-key");
    const recordAlg: SupportedSigningAlgorithm = isSupportedSigningAlgorithm(jwksRecord.alg) ? jwksRecord.alg : alg;
    const encryptedSource = jwksRecord.privateKeyV2 ?? jwksRecord.privateKey;

    try {
        const unwrapped = await unwrapSigningPrivateKey(encryptedSource, {
            kid,
            alg: recordAlg,
            secret: config.auth.secret,
            allowLegacyRaw: config.env !== "production",
        });

        // Transparently migrate legacy keys by storing privateKeyV2 (v2-aead) while
        // preserving Better Auth's `privateKey` on `jwks` for RS256 compatibility.
        if ((unwrapped.needsMigration || !jwksRecord.privateKeyV2) && config.auth.secret) {
            try {
                const upgradedEnvelope = sealSigningPrivateKeyV2(unwrapped.jwk, {
                    kid,
                    alg: recordAlg,
                    secret: config.auth.secret,
                });
                const serializedV2 = JSON.stringify(upgradedEnvelope);
                await database.collection(collectionName).updateOne(
                    { _id: jwksRecord._id },
                    {
                        $set: {
                            ...(isPqc ? { privateKey: serializedV2 } : {}),
                            privateKeyV2: serializedV2,
                            keyFormat: "v2-aead",
                            alg: recordAlg,
                            migratedAt: new Date(),
                            updatedAt: new Date(),
                        },
                    }
                );
            } catch (migErr) {
                console.warn(`[getIdpSigningKey] Non-fatal: failed to auto-migrate signing key ${kid} to v2-aead:`, migErr);
            }
        }

        const importedPrivateKey = await importJWK(unwrapped.jwk as any, recordAlg);
        signingKeyCache.set(alg, {
            privateKey: importedPrivateKey,
            kid,
            alg: recordAlg,
            fetchedAt: now,
        });
        return { privateKey: importedPrivateKey, kid, alg: recordAlg };
    } catch (err) {
        console.warn(`[getIdpSigningKey] Existing ${alg} signing key is unreadable or corrupted. Self-healing with fresh keypair...`, err);
        if (jwksRecord && jwksRecord._id) {
            await database.collection(collectionName).deleteOne({ _id: jwksRecord._id }).catch(() => {});
        }
        return generateAndStoreFreshKeypair(database, alg);
    }
}
