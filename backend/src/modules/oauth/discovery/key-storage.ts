import crypto from "crypto";
import { generateKeyPair, exportJWK } from "jose";
import { symmetricEncrypt } from "better-auth/crypto";
import { config } from "../../../config";
import {
    sealSigningPrivateKeyV2,
    type SupportedSigningAlgorithm,
} from "../../../security/crypto/signing-key-envelope";

const verifiedActiveIndexes = new Set<string>();

export function clearVerifiedActiveIndexesForTesting(): void {
    verifiedActiveIndexes.clear();
}

/**
 * Verifies or creates the unique partial active-key index `{ alg: 1 }` (`unique: true`,
 * `partialFilterExpression: { active: true }`). Never swallows index creation or
 * definition conflicts; fails closed when unavailable.
 */
export async function ensureActiveKeyIndex(database: any, collectionName: string): Promise<void> {
    if (verifiedActiveIndexes.has(collectionName)) return;

    const col = database.collection(collectionName);
    const indexName = `uniq_active_alg_${collectionName}`;

    // 1. Check existing indexes first when supported (real MongoDB; ignore NamespaceNotFound=26 when collection is new)
    if (typeof col.indexes === "function") {
        let existing: any[] = [];
        try {
            existing = await col.indexes();
        } catch (idxErr: any) {
            if (idxErr?.code !== 26 && idxErr?.codeName !== "NamespaceNotFound") {
                throw idxErr;
            }
        }
        const match = existing.find(
            (idx) =>
                idx?.key?.alg === 1 &&
                idx?.unique === true &&
                idx?.partialFilterExpression?.active === true
        );
        if (match) {
            verifiedActiveIndexes.add(collectionName);
            return;
        }
        const conflicting = existing.find((idx) => idx?.name === indexName);
        if (conflicting) {
            throw new Error(
                `Conflicting index definition for ${indexName} on ${collectionName}: expected unique partial index on { alg: 1 } where { active: true }`
            );
        }
    }

    // 2. Create the index if supported; propagate any error or conflict (fail closed)
    if (typeof col.createIndex === "function") {
        await col.createIndex(
            { alg: 1 },
            { unique: true, partialFilterExpression: { active: true }, name: indexName }
        );
        // Re-verify if indexes() is available
        if (typeof col.indexes === "function") {
            const after: any[] = await col.indexes();
            const verified = after.find(
                (idx) =>
                    idx?.key?.alg === 1 &&
                    idx?.unique === true &&
                    idx?.partialFilterExpression?.active === true
            );
            if (!verified) {
                throw new Error(`Active-key unique index verification failed on ${collectionName}`);
            }
        }
        verifiedActiveIndexes.add(collectionName);
        return;
    }

    throw new Error(`Database collection ${collectionName} does not support index verification`);
}

export async function buildEncryptedKeyDoc(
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
