import { importJWK } from "jose";
import { client as mongoClient, getDb } from "../../../infrastructure/database/mongo";
import { config } from "../../../config";
import {
    isSupportedSigningAlgorithm,
    sealSigningPrivateKeyV2,
    unwrapSigningPrivateKey,
    type SupportedSigningAlgorithm,
} from "../../../security/crypto/signing-key-envelope";
import { resolveUserRoleForClient } from "./role-resolver";
import {
    buildEncryptedKeyDoc,
    clearVerifiedActiveIndexesForTesting,
    ensureActiveKeyIndex,
} from "./key-storage";
import {
    getSigningKeyOverrideForTesting,
    getTokenBarrierHookForTesting,
    revokeUserTokensDurable,
    setSigningKeyOverrideForTesting,
    setTokenBarrierHookForTesting,
    type TokenBarrierStage,
} from "./key-revocation";

export {
    resolveUserRoleForClient,
    getTokenBarrierHookForTesting,
    revokeUserTokensDurable,
    setSigningKeyOverrideForTesting,
    setTokenBarrierHookForTesting,
    type TokenBarrierStage,
};
export type { SupportedSigningAlgorithm };

interface CachedSigningKey {
    privateKey: any;
    kid: string;
    alg: SupportedSigningAlgorithm;
    fetchedAt: number;
}

const signingKeyCache = new Map<SupportedSigningAlgorithm, CachedSigningKey>();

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

export interface RotateKeyDeps {
    mongoClient?: any;
    barrierBeforeActivate?: () => Promise<void>;
}

/**
 * Atomically rotates the active signing key for `alg` inside a MongoDB transaction,
 * preserving all previous public keys in `jwks` / `jwks_pqc` for outstanding tokens.
 */
export async function rotateIdpSigningKey(
    database: any,
    alg: SupportedSigningAlgorithm = "RS256",
    deps: RotateKeyDeps = {}
): Promise<{ kid: string; alg: SupportedSigningAlgorithm } | null> {
    const isPqc = alg !== "RS256";
    const collectionName = isPqc ? "jwks_pqc" : "jwks";
    await ensureActiveKeyIndex(database, collectionName);

    const built = await buildEncryptedKeyDoc(alg, false);
    if (!built) return null;

    // 1. Insert new key as inactive first so its public key is durable before activation
    await database.collection(collectionName).insertOne(built.doc);

    // 2. Atomically deactivate prior active keys and activate new key in a transaction
    const now = new Date();
    const filterPrev = isPqc
        ? { alg, active: true, _id: { $ne: built.doc._id } }
        : { $or: [{ alg: "RS256" }, { alg: { $exists: false } }], active: true, _id: { $ne: built.doc._id } };

    const activeClient = deps.mongoClient ?? mongoClient;
    const session = activeClient.startSession();
    try {
        await session.withTransaction(async () => {
            await database.collection(collectionName).updateMany(
                filterPrev,
                { $set: { active: false, retiredAt: now, updatedAt: now } },
                { session }
            );
            if (deps.barrierBeforeActivate) {
                await deps.barrierBeforeActivate();
            }
            const actRes = await database.collection(collectionName).updateOne(
                { _id: built.doc._id },
                { $set: { active: true, activatedAt: now, updatedAt: now } },
                { session }
            );
            if (actRes.matchedCount !== 1) {
                throw new Error(`Failed to activate rotated signing key ${built.kid}`);
            }
        });
    } finally {
        await session.endSession();
    }

    signingKeyCache.set(alg, {
        privateKey: built.privateKey,
        kid: built.kid,
        alg,
        fetchedAt: Date.now(),
    });
    return { kid: built.kid, alg };
}

export function clearSigningKeyCacheForTesting(): void {
    signingKeyCache.clear();
    clearVerifiedActiveIndexesForTesting();
    setSigningKeyOverrideForTesting(null);
}

export async function getIdpSigningKey(
    requestedAlg: SupportedSigningAlgorithm = "RS256"
): Promise<{ privateKey: any; kid: string; alg: SupportedSigningAlgorithm } | null> {
    const signingKeyOverride = getSigningKeyOverrideForTesting();
    if (signingKeyOverride) {
        const overridden = await signingKeyOverride();
        return overridden ? { ...overridden, alg: overridden.alg ?? "RS256" } : null;
    }

    if (!isSupportedSigningAlgorithm(requestedAlg)) {
        return null;
    }
    const alg: SupportedSigningAlgorithm = requestedAlg;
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
    const keyMaterialFilter = { $or: [{ privateKey: { $exists: true } }, { privateKeyV2: { $exists: true } }] };

    let jwksRecord = await database.collection(collectionName).findOne(
        { $and: [algFilter, { active: true }, keyMaterialFilter] },
        { sort: { createdAt: -1 } }
    );
    if (!jwksRecord) {
        jwksRecord = await database.collection(collectionName).findOne(
            { $and: [algFilter, { active: { $ne: false } }, keyMaterialFilter] },
            { sort: { createdAt: -1 } }
        );
    }

    if (!jwksRecord || (!jwksRecord.privateKey && !jwksRecord.privateKeyV2)) {
        console.warn(`[getIdpSigningKey] No ${alg} signing key found in database. Provisioning active keypair...`);
        return generateAndStoreFreshKeypair(database, alg);
    }

    // Reject explicitly unsupported algorithm metadata; allow RS256 only when absent
    if (jwksRecord.alg !== undefined && jwksRecord.alg !== null && !isSupportedSigningAlgorithm(jwksRecord.alg)) {
        console.error(`[getIdpSigningKey] Unsupported algorithm metadata on signing key: ${String(jwksRecord.alg)}`);
        return null;
    }

    const kid = jwksRecord.kid || (jwksRecord._id ? jwksRecord._id.toString() : "idp-key");
    const recordAlg: SupportedSigningAlgorithm = (jwksRecord.alg ?? alg) as SupportedSigningAlgorithm;
    const encryptedSource = jwksRecord.privateKeyV2 ?? jwksRecord.privateKey;

    try {
        const unwrapped = await unwrapSigningPrivateKey(encryptedSource, {
            kid,
            alg: recordAlg,
            secret: config.auth.secret,
            allowLegacyRaw: config.env !== "production",
        });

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
        console.error(`[getIdpSigningKey] Signing key ${kid} (${recordAlg}) failed decryption or import; preserving record and failing closed:`, err instanceof Error ? err.message : err);
        return null;
    }
}
