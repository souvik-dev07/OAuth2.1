import { importJWK } from "jose";
import { getDb } from "../infrastructure/database/mongo";
import { ObjectId } from "mongodb";
import {
  isSupportedSigningAlgorithm,
  type SupportedSigningAlgorithm,
} from "../security/crypto/signing-key-envelope";

interface CachedPublicKey {
  key: any;
  alg: SupportedSigningAlgorithm;
  cachedAt: number;
}
const MAX_PUBLIC_KEY_CACHE_SIZE = 50;
const publicKeyCache = new Map<string, CachedPublicKey>();

function setInPublicKeyCache(keyId: string, entry: CachedPublicKey): void {
  if (publicKeyCache.size >= MAX_PUBLIC_KEY_CACHE_SIZE) {
    const oldestKey = publicKeyCache.keys().next().value;
    if (oldestKey) {
      publicKeyCache.delete(oldestKey);
    }
  }
  publicKeyCache.set(keyId, entry);
}

export function clearPublicKeyCacheForTesting(): void {
  publicKeyCache.clear();
}

export async function getIdpPublicKeyWithAlg(
  kid?: string
): Promise<{ key: any; alg: SupportedSigningAlgorithm } | null> {
  const now = Date.now();
  const cacheKey = kid || "latest";
  const cached = publicKeyCache.get(cacheKey);
  if (cached && now - cached.cachedAt < 60_000) {
    return { key: cached.key, alg: cached.alg };
  }

  const database = await getDb();
  let jwksRecord: any = null;
  let matchedRequestedKid = false;

  // Reject unknown/invalid kid: NEVER fall back to latest key when a specific kid was supplied.
  if (kid !== undefined) {
    const trimmedKid = typeof kid === "string" ? kid.trim() : "";
    if (!trimmedKid) {
      return null;
    }
    jwksRecord = await database.collection("jwks").findOne({
      $or: [
        { kid: trimmedKid },
        { id: trimmedKid },
        ...(ObjectId.isValid(trimmedKid) ? [{ _id: new ObjectId(trimmedKid) }] : []),
      ],
    });
    if (!jwksRecord) {
      jwksRecord = await database.collection("jwks_pqc").findOne({
        $or: [{ kid: trimmedKid }, { id: trimmedKid }],
      });
    }
    if (!jwksRecord) {
      return null;
    }
    matchedRequestedKid = true;
  } else {
    jwksRecord = await database.collection("jwks").findOne({}, { sort: { createdAt: -1 } });
  }

  if (!jwksRecord || !jwksRecord.publicKey) {
    return null;
  }

  let jwk: any;
  try {
    jwk = typeof jwksRecord.publicKey === "string" ? JSON.parse(jwksRecord.publicKey) : jwksRecord.publicKey;
  } catch {
    return null;
  }

  const alg: SupportedSigningAlgorithm = isSupportedSigningAlgorithm(jwk?.alg || jwksRecord.alg)
    ? (jwk?.alg || jwksRecord.alg)
    : "RS256";
  const importedKey = await importJWK(jwk, alg);
  const cacheEntry: CachedPublicKey = { key: importedKey, alg, cachedAt: now };

  if (cacheKey === "latest" || matchedRequestedKid) {
    setInPublicKeyCache(cacheKey, cacheEntry);
  }
  if (jwksRecord.kid) {
    setInPublicKeyCache(jwksRecord.kid, cacheEntry);
  }

  return { key: importedKey, alg };
}

export async function getIdpPublicKey(kid?: string): Promise<any> {
  const res = await getIdpPublicKeyWithAlg(kid);
  return res ? res.key : null;
}
