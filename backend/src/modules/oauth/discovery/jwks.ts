import type { Context } from "hono";
import { authProvider } from "../../../infrastructure/better-auth/auth";
import { getDb } from "../../../infrastructure/database/mongo";
import {
    isSupportedSigningAlgorithm,
    SUPPORTED_SIGNING_ALGORITHMS,
} from "../../../security/crypto/signing-key-envelope";

/**
 * Standard OIDC JWKS Aliases (RFC 7517 / RFC 8414) handler.
 * Forwards requests for /jwks.json and /jwks to /api/auth/jwks, and appends
 * any active or retired post-quantum (ML-DSA) public keys from jwks_pqc.
 */
export async function handleGetJwks(c: Context) {
    const forwardUrl = new URL("/api/auth/jwks", c.req.raw.url);
    const forwardReq = new Request(forwardUrl.toString(), {
        method: "GET",
        headers: c.req.raw.headers,
    });
    const res = await authProvider.handler(forwardReq);
    if (!res.ok) return res;

    try {
        const database = await getDb();
        const pqcRecords = await database
            .collection("jwks_pqc")
            .find(
                { alg: { $in: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] }, publicKey: { $exists: true } },
                { projection: { publicKey: 1, kid: 1, alg: 1 }, sort: { createdAt: -1 } }
            )
            .toArray();

        if (pqcRecords.length === 0) {
            return res;
        }

        const body = await res.json() as { keys?: any[] };
        const existingKeys = Array.isArray(body?.keys) ? body.keys : [];
        const existingKids = new Set(existingKeys.map((k: any) => k?.kid).filter(Boolean));

        for (const rec of pqcRecords) {
            const pub = typeof rec.publicKey === "string" ? JSON.parse(rec.publicKey) : rec.publicKey;
            if (!pub || typeof pub !== "object" || !isSupportedSigningAlgorithm(pub.alg || rec.alg)) continue;
            const kid = pub.kid || rec.kid;
            if (kid && existingKids.has(kid)) continue;
            // Strictly allowlist public JWK parameters only — never expose private key material
            const safePub: Record<string, unknown> = {
                kty: pub.kty,
                alg: pub.alg || rec.alg,
                use: pub.use || "sig",
                kid,
                pub: pub.pub,
            };
            existingKeys.push(safePub);
            if (kid) existingKids.add(kid);
        }

        return c.json({ keys: existingKeys }, 200);
    } catch {
        return res;
    }
}

/**
 * OIDC Discovery (RFC 8414 / OpenID Connect Discovery 1.0) handler.
 * Advertises approved PQC signing algorithms alongside RS256.
 */
export async function handleGetOpenIdConfiguration(c: Context) {
    const res = await authProvider.handler(c.req.raw);
    if (!res.ok) return res;

    try {
        const meta = await res.json() as Record<string, unknown>;
        const existing = Array.isArray(meta.id_token_signing_alg_values_supported)
            ? meta.id_token_signing_alg_values_supported.filter((a): a is string => typeof a === "string")
            : ["RS256"];
        const merged = Array.from(new Set([...existing, ...SUPPORTED_SIGNING_ALGORITHMS]));
        return c.json({
            ...meta,
            id_token_signing_alg_values_supported: merged,
        }, 200);
    } catch {
        return res;
    }
}
