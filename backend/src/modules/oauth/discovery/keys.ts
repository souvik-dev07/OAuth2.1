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
const ensuredActiveIndexes = new Set<string>();

async function ensureActiveKeyIndex(database: any, collectionName: string): Promise<void> {
    if (ensuredActiveIndexes.has(collectionName)) return;
    try {
        await database.collection(collectionName).createIndex(
            { alg: 1 },
            { unique: true, partialFilterExpression: { active: true }, name: `uniq_active_alg_${collectionName}` }
        );
        ensuredActiveIndexes.add(collectionName);
    } catch (err: any) {
        if (err?.code === 85 || err?.code === 86 || err?.codeName === "IndexOptionsConflict") {
            ensuredActiveIndexes.add(collectionName);
        }
    }
}

export async function resolveUserRoleForClient(
    database: any,
    userDoc: any,
    clientId: string
): Promise<{ role: string; scopedClientId: string | null }> {
    if (!userDoc) {
        return { role: "user", scopedClientId: null };
    }

    if (isSuperAdmin(userDoc)) {
        return { role: "user", scopedClientId: null };
    }

    if (!clientId) {
        return { role: "user", scopedClientId: null };
    }

    const userIdStr = (userDoc.id || userDoc._id)?.toString();
    if (userIdStr && database) {
        const isClientAdmin = await checkUserIsClientAdmin(database, userDoc, userIdStr, clientId);
        if (isClientAdmin) {
            return { role: "admin", scopedClientId: clientId };
        }
    }

    return { role: "user", scopedClientId: null };
}

async function buildEncryptedKeyDoc(
    alg: SupportedSigningAlgorithm,
    active: boolean
): Promise<{ doc: Record<string, any>; privateKey: any; kid: string } | null> {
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
    let storedV2: string | undefined;
    let storedLegacyCompatible: string = JSON.stringify(privateJwk);
    let keyFormat: "v2-aead" | "unencrypted" = "unencrypted";

    if (config.auth.secret) {
        const encV2 = sealSigningPrivateKeyV2(privateJwk, {
            kid,
            alg,
            secret: config.auth.secret,
        });
        storedV2 = JSON.stringify(encV2);
        keyFormat = "v2-aead";

        if (!isPqc) {
            const legacyEnc = await symmetricEncrypt({
                key: config.auth.secret,
                data: JSON.stringify(privateJwk),
            });
            storedLegacyCompatible = JSON.stringify(legacyEnc);
        }
    } else if (config.env === "production") {
        console.error("[getIdpSigningKey] Critical: AUTH_SECRET is required in production to encrypt signing keys");
        return null;
    }

    const now = new Date();
    const doc: Record<string, any> = {
        _id: kid as any,
        id: kid,
        kid,
        alg,
        active,
        keyFormat,
        publicKey: JSON.stringify(publicJwk),
        privateKey: isPqc && storedV2 ? storedV2 : storedLegacyCompatible,
        ...(storedV2 ? { privateKeyV2: storedV2 } : {}),
        createdAt: now,
        updatedAt: now,
    };

    return { doc, privateKey, kid };
}

async function generateAndStoreFreshKeypair(
    database: any,
    alg: SupportedSigningAlgorithm = "RS256"
): Promise<{ privateKey: any; kid: string; alg: SupportedSigningAlgorithm } | null> {
    const isPqc = alg !== "RS256";
    const collectionName = isPqc ? "jwks_pqc" : "jwks";
    try {
        await ensureActiveKeyIndex(database, collectionName);
        const built = await buildEncryptedKeyDoc(alg, true);
        if (!built) return null;

        try {
            await database.collection(collectionName).insertOne(built.doc);
            console.log(`[getIdpSigningKey] Provisioned active ${alg} keypair (kid: ${built.kid})`);
            signingKeyCache.set(alg, {
                privateKey: built.privateKey,
                kid: built.kid,
                alg,
                fetchedAt: Date.now(),
            });
            return { privateKey: built.privateKey, kid: built.kid, alg };
        } catch (insertErr: any) {
            // Concurrent cold environment won the active key slot: read and use the winner's key
            if (insertErr?.code === 11000) {
                const winner = await database.collection(collectionName).findOne(
                    { alg, active: true },
                    { sort: { createdAt: -1 } }
                );
                if (winner) {
                    const winnerKid = winner.kid || winner._id?.toString();
                    const unwrapped = await unwrapSigningPrivateKey(winner.privateKeyV2 ?? winner.privateKey, {
                        kid: winnerKid,
                        alg,
                        secret: config.auth.secret,
                        allowLegacyRaw: config.env !== "production",
                    });
                    const imported = await importJWK(unwrapped.jwk as any, alg);
                    signingKeyCache.set(alg, { privateKey: imported, kid: winnerKid, alg, fetchedAt: Date.now() });
                    return { privateKey: imported, kid: winnerKid, alg };
                }
            }
            throw insertErr;
        }
    } catch (healErr) {
        console.error(`[getIdpSigningKey] Failed to provision ${alg} keypair:`, healErr);
        return null;
    }
}

/**
 * Atomically rotates the active signing key for `alg`, preserving all previous
 * public keys in `jwks` / `jwks_pqc` for outstanding tokens.
 */
export async function rotateIdpSigningKey(
    database: any,
    alg: SupportedSigningAlgorithm = "RS256"
): Promise<{ kid: string; alg: SupportedSigningAlgorithm } | null> {
    const isPqc = alg !== "RS256";
    const collectionName = isPqc ? "jwks_pqc" : "jwks";
    await ensureActiveKeyIndex(database, collectionName);

    const built = await buildEncryptedKeyDoc(alg, false);
    if (!built) return null;

    // 1. Insert new key as inactive first so its public key is durable before activation
    await database.collection(collectionName).insertOne(built.doc);

    // 2. Atomically deactivate prior active keys (preserving publicKey) and activate new key
    const now = new Date();
    const filterPrev = isPqc
        ? { alg, active: true, _id: { $ne: built.doc._id } }
        : { $or: [{ alg: "RS256" }, { alg: { $exists: false } }], active: true, _id: { $ne: built.doc._id } };

    await database.collection(collectionName).updateMany(filterPrev, {
        $set: { active: false, retiredAt: now, updatedAt: now },
    });
    await database.collection(collectionName).updateOne(
        { _id: built.doc._id },
        { $set: { active: true, activatedAt: now, updatedAt: now } }
    );

    signingKeyCache.set(alg, {
        privateKey: built.privateKey,
        kid: built.kid,
        alg,
        fetchedAt: Date.now(),
    });
    return { kid: built.kid, alg };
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
    ensuredActiveIndexes.clear();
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
    const algFilter = isPqc
        ? { alg }
        : { $or: [{ alg: "RS256" }, { alg: { $exists: false } }] };

    // Prefer explicitly active key, then fall back to most recent legacy key (where active is unset)
    let jwksRecord = await database.collection(collectionName).findOne(
        { ...algFilter, active: true, $or: [{ privateKey: { $exists: true } }, { privateKeyV2: { $exists: true } }] },
        { sort: { createdAt: -1 } }
    );
    if (!jwksRecord) {
        jwksRecord = await database.collection(collectionName).findOne(
            { ...algFilter, active: { $ne: false }, $or: [{ privateKey: { $exists: true } }, { privateKeyV2: { $exists: true } }] },
            { sort: { createdAt: -1 } }
        );
    }

    if (!jwksRecord || (!jwksRecord.privateKey && !jwksRecord.privateKeyV2)) {
        console.warn(`[getIdpSigningKey] No ${alg} signing key found in database. Provisioning active keypair...`);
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

        // Non-destructively upgrade legacy keys by adding privateKeyV2 (v2-aead)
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
        // P0 Gap 3: NEVER delete or destructively self-heal existing keys on decryption, import,
        // configuration, or provider failures. Preserve the record and fail closed.
        console.error(`[getIdpSigningKey] Signing key ${kid} (${recordAlg}) failed decryption or import; preserving record and failing closed:`, err instanceof Error ? err.message : err);
        return null;
    }
}
