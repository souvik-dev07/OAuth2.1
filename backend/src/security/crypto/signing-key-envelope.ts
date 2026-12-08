import crypto from "node:crypto";
import { symmetricDecrypt } from "better-auth/crypto";

export type SupportedSigningAlgorithm = "RS256" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";

export const SUPPORTED_SIGNING_ALGORITHMS: readonly SupportedSigningAlgorithm[] = [
  "RS256",
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
];

export function isSupportedSigningAlgorithm(alg: unknown): alg is SupportedSigningAlgorithm {
  return typeof alg === "string" && (SUPPORTED_SIGNING_ALGORITHMS as readonly string[]).includes(alg);
}

export interface SigningKeyEnvelopeV2 {
  v: 2;
  alg: "AES-256-GCM";
  kdf: "HKDF-SHA-256";
  iv: string;
  tag: string;
  ct: string;
}

function deriveSigningKeyWrappingKey(secret: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(secret, "utf8"),
      Buffer.from("swyra-jwks-key-wrap-v2", "utf8"),
      Buffer.from("signing-private-jwk-aead", "utf8"),
      32
    )
  );
}

function buildSigningKeyAad(kid: string, alg: SupportedSigningAlgorithm, version: 2): Buffer {
  return Buffer.from(JSON.stringify(["jwks-private-key", version, kid, alg]), "utf8");
}

export function isSigningKeyEnvelopeV2(val: unknown): val is SigningKeyEnvelopeV2 {
  if (!val || typeof val !== "object") return false;
  const obj = val as Record<string, unknown>;
  return (
    obj.v === 2 &&
    obj.alg === "AES-256-GCM" &&
    obj.kdf === "HKDF-SHA-256" &&
    typeof obj.iv === "string" &&
    typeof obj.tag === "string" &&
    typeof obj.ct === "string"
  );
}

/**
 * Seals a private JWK using AES-256-GCM with an HKDF-SHA-256 derived key and
 * canonical AAD binding (kid, alg, version).
 */
export function sealSigningPrivateKeyV2(
  privateJwk: Record<string, unknown>,
  params: { kid: string; alg: SupportedSigningAlgorithm; secret: string }
): SigningKeyEnvelopeV2 {
  if (!params.secret || params.secret.trim().length < 16) {
    throw new Error("Signing key encryption requires a valid AUTH_SECRET");
  }
  const key = deriveSigningKeyWrappingKey(params.secret);
  const iv = crypto.randomBytes(12);
  const aad = buildSigningKeyAad(params.kid, params.alg, 2);
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aad);
    const pt = Buffer.from(JSON.stringify(privateJwk), "utf8");
    const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
    return {
      v: 2,
      alg: "AES-256-GCM",
      kdf: "HKDF-SHA-256",
      iv: iv.toString("base64url"),
      tag: cipher.getAuthTag().toString("base64url"),
      ct: ct.toString("base64url"),
    };
  } finally {
    key.fill(0);
  }
}

export function openSigningPrivateKeyV2(
  envelope: SigningKeyEnvelopeV2,
  params: { kid: string; alg: SupportedSigningAlgorithm; secret: string }
): Record<string, unknown> {
  if (!params.secret) {
    throw new Error("Signing key decryption requires AUTH_SECRET");
  }
  const key = deriveSigningKeyWrappingKey(params.secret);
  const aad = buildSigningKeyAad(params.kid, params.alg, 2);
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(envelope.iv, "base64url"));
    decipher.setAAD(aad);
    decipher.setAuthTag(Buffer.from(envelope.tag, "base64url"));
    const pt = Buffer.concat([decipher.update(Buffer.from(envelope.ct, "base64url")), decipher.final()]);
    const parsed = JSON.parse(pt.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || typeof parsed.kty !== "string") {
      throw new Error("Decrypted signing key payload is not a valid JWK");
    }
    return parsed as Record<string, unknown>;
  } finally {
    key.fill(0);
  }
}

export interface UnwrappedSigningKeyResult {
  jwk: Record<string, unknown>;
  format: "v2-aead" | "legacy-better-auth" | "legacy-raw";
  needsMigration: boolean;
}

/**
 * Unwraps a stored private key record, supporting:
 * 1. v2 AEAD envelope (fails closed on tampering/bad secret — never falls back to raw)
 * 2. Legacy Better Auth symmetricEncrypt payload (fails closed on corrupt ciphertext)
 * 3. Legacy unencrypted JWK object (only when allowLegacyRaw is true)
 */
export async function unwrapSigningPrivateKey(
  storedValue: unknown,
  params: {
    kid: string;
    alg: SupportedSigningAlgorithm;
    secret?: string;
    allowLegacyRaw?: boolean;
  }
): Promise<UnwrappedSigningKeyResult> {
  let rawData: unknown = storedValue;
  if (typeof storedValue === "string") {
    try {
      rawData = JSON.parse(storedValue);
    } catch {
      rawData = storedValue;
    }
  }

  // 1. Versioned v2 AEAD envelope: strict fail-closed verification
  if (isSigningKeyEnvelopeV2(rawData)) {
    if (!params.secret) {
      throw new Error("AUTH_SECRET is required to decrypt v2 signing key");
    }
    const jwk = openSigningPrivateKeyV2(rawData, {
      kid: params.kid,
      alg: params.alg,
      secret: params.secret,
    });
    return { jwk, format: "v2-aead", needsMigration: false };
  }

  // 2. Legacy unencrypted JWK object (only allowed during explicit migration or non-prod compat)
  if (rawData && typeof rawData === "object" && typeof (rawData as Record<string, unknown>).kty === "string") {
    if (params.allowLegacyRaw === false) {
      throw new Error("Unencrypted raw signing key is rejected in strict mode");
    }
    return {
      jwk: rawData as Record<string, unknown>,
      format: "legacy-raw",
      needsMigration: Boolean(params.secret),
    };
  }

  // 3. Legacy Better Auth symmetricEncrypt string/object
  if (params.secret && rawData !== null && rawData !== undefined) {
    const decrypted = await symmetricDecrypt({
      key: params.secret,
      data: rawData as any,
    });
    const parsed = typeof decrypted === "string" ? JSON.parse(decrypted) : decrypted;
    if (!parsed || typeof parsed !== "object" || typeof parsed.kty !== "string") {
      throw new Error("Decrypted legacy signing key is not a valid JWK");
    }
    return {
      jwk: parsed as Record<string, unknown>,
      format: "legacy-better-auth",
      needsMigration: true,
    };
  }

  throw new Error("Invalid or unreadable signing key format");
}
