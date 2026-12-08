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

function validateAndNormalizeKid(kid: unknown): { valid: boolean; normalized?: string } {
  if (kid === undefined) {
    return { valid: true, normalized: undefined };
  }
  if (typeof kid !== "string") {
    return { valid: false };
  }
  const trimmed = kid.trim();
  if (!trimmed || trimmed.length > 256 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { valid: false };
  }
  return { valid: true, normalized: trimmed };
}

export async function getIdpPublicKeyWithAlg(
  kid?: string
): Promise<{ key: any; alg: SupportedSigningAlgorithm } | null> {
  // Validate kid BEFORE accessing public-key caches
  const kidCheck = validateAndNormalizeKid(kid);
  if (!kidCheck.valid) {
    return null;
  }

  const now = Date.now();
  const normalizedKid = kidCheck.normalized;
  const cacheKey = normalizedKid ? `kid:${normalizedKid}` : "__latest__";
  const cached = publicKeyCache.get(cacheKey);
  if (cached && now - cached.cachedAt < 60_000) {
    return { key: cached.key, alg: cached.alg };
  }

  const database = await getDb();
  let jwksRecord: any = null;
  let matchedRequestedKid = false;

  // Reject unknown/invalid kid: NEVER fall back to latest key when a specific kid was supplied.
  if (normalizedKid !== undefined) {
    jwksRecord = await database.collection("jwks").findOne({
      $or: [
        { kid: normalizedKid },
        { id: normalizedKid },
        ...(ObjectId.isValid(normalizedKid) ? [{ _id: new ObjectId(normalizedKid) }] : []),
      ],
    });
    if (!jwksRecord) {
      jwksRecord = await database.collection("jwks_pqc").findOne({
        $or: [{ kid: normalizedKid }, { id: normalizedKid }],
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

  // Reject explicitly unsupported or mismatched algorithm metadata;
  // allow RS256 compatibility ONLY when algorithm metadata is absent (legacy records).
  const jwkAlg = jwk?.alg;
  const recAlg = jwksRecord.alg;
  if (jwkAlg !== undefined && jwkAlg !== null && !isSupportedSigningAlgorithm(jwkAlg)) {
    return null;
  }
  if (recAlg !== undefined && recAlg !== null && !isSupportedSigningAlgorithm(recAlg)) {
    return null;
  }
  if (jwkAlg && recAlg && jwkAlg !== recAlg) {
    return null;
  }

  const alg: SupportedSigningAlgorithm = (jwkAlg ?? recAlg ?? "RS256") as SupportedSigningAlgorithm;
  const importedKey = await importJWK(jwk, alg);
  const cacheEntry: CachedPublicKey = { key: importedKey, alg, cachedAt: now };

  if (cacheKey === "__latest__" || matchedRequestedKid) {
    setInPublicKeyCache(cacheKey, cacheEntry);
  }
  if (jwksRecord.kid && typeof jwksRecord.kid === "string") {
    setInPublicKeyCache(`kid:${jwksRecord.kid}`, cacheEntry);
  }

  return { key: importedKey, alg };
}

export async function getIdpPublicKey(kid?: string): Promise<any> {
  const res = await getIdpPublicKeyWithAlg(kid);
  return res ? res.key : null;
}
