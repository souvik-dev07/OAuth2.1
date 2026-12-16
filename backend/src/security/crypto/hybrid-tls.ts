import fs from "node:fs";
import type tls from "node:tls";

export type HybridTlsMode = "hybrid_preferred" | "hybrid_strict" | "classical";

export interface HybridTlsConfig {
  mode: HybridTlsMode;
  cert: string | Buffer;
  key: string | Buffer;
  ca?: string | Buffer;
  allowTls12Fallback?: boolean;
}

export interface NegotiatedTlsInfo {
  protocol: string | null;
  cipherName: string | null;
  ephemeralType: string | null;
  ephemeralName: string | null;
  ephemeralSize: number | null;
  isHybridPq: boolean;
}

const HYBRID_GROUPS_PREFERRED = "X25519MLKEM768:X25519:P-256";
const HYBRID_GROUPS_STRICT = "X25519MLKEM768";
const CLASSICAL_GROUPS = "X25519:P-256";

/**
 * Builds Node.js TLS server options using OpenSSL 3.5+ native TLS 1.3
 * X25519MLKEM768 hybrid post-quantum key exchange without custom crypto primitives.
 */
export function createHybridTlsServerOptions(cfg: HybridTlsConfig): tls.TlsOptions {
  if (cfg.mode === "hybrid_strict" && cfg.allowTls12Fallback) {
    throw new Error("TLS_ALLOW_TLS12_FALLBACK cannot be enabled when TLS_PQ_MODE=hybrid_strict");
  }

  const ecdhCurve =
    cfg.mode === "hybrid_strict"
      ? HYBRID_GROUPS_STRICT
      : cfg.mode === "classical"
        ? CLASSICAL_GROUPS
        : HYBRID_GROUPS_PREFERRED;

  const minVersion: tls.SecureVersion =
    cfg.mode !== "hybrid_strict" && cfg.allowTls12Fallback ? "TLSv1.2" : "TLSv1.3";

  const options: tls.TlsOptions = {
    cert: cfg.cert,
    key: cfg.key,
    minVersion,
    maxVersion: "TLSv1.3",
    ecdhCurve,
    honorCipherOrder: true,
  };

  if (cfg.ca) {
    options.ca = cfg.ca;
  }

  return options;
}

/**
 * Extracts negotiated TLS protocol, cipher, and ephemeral key exchange group
 * from an established Node.js TLSSocket.
 */
export function getNegotiatedTlsInfo(socket: tls.TLSSocket): NegotiatedTlsInfo {
  const protocol = socket.getProtocol();
  const cipher = socket.getCipher();
  const eph = socket.getEphemeralKeyInfo() as
    | { type?: string; name?: string; size?: number }
    | null
    | undefined;

  const ephemeralName = eph && typeof eph.name === "string" ? eph.name : null;
  const isHybridPq =
    ephemeralName !== null &&
    /mlkem|kyber/i.test(ephemeralName);

  return {
    protocol: protocol ?? null,
    cipherName: cipher?.name ?? null,
    ephemeralType: eph && typeof eph.type === "string" ? eph.type : null,
    ephemeralName,
    ephemeralSize: eph && typeof eph.size === "number" ? eph.size : null,
    isHybridPq,
  };
}

/**
 * Loads portable self-hosted TLS configuration from environment variables
 * when TLS_CERT_PATH and TLS_KEY_PATH are provided.
 */
export function loadHybridTlsConfigFromEnv(): HybridTlsConfig | null {
  const tlsEnabledRaw = process.env.TLS_ENABLED?.trim().toLowerCase();
  if (tlsEnabledRaw !== undefined && tlsEnabledRaw !== "" && tlsEnabledRaw !== "true" && tlsEnabledRaw !== "false") {
    throw new Error(`Invalid TLS_ENABLED "${process.env.TLS_ENABLED}": expected "true" or "false"`);
  }
  const certPath = process.env.TLS_CERT_PATH?.trim();
  const keyPath = process.env.TLS_KEY_PATH?.trim();
  const caPath = process.env.TLS_CA_PATH?.trim();
  const rawModeEnv = process.env.TLS_PQ_MODE?.trim();
  const allowTls12 = process.env.TLS_ALLOW_TLS12_FALLBACK === "true";

  const anyTlsConfigured =
    tlsEnabledRaw === "true" ||
    Boolean(certPath) ||
    Boolean(keyPath) ||
    Boolean(caPath) ||
    Boolean(rawModeEnv) ||
    allowTls12;

  if (!anyTlsConfigured || tlsEnabledRaw === "false") {
    if (tlsEnabledRaw === "false" && (certPath || keyPath || rawModeEnv === "hybrid_strict")) {
      throw new Error("Conflicting TLS configuration: TLS_ENABLED=false with TLS_CERT_PATH/TLS_KEY_PATH or hybrid_strict set");
    }
    return null;
  }

  if (!certPath || !keyPath) {
    throw new Error("Incomplete TLS configuration: both TLS_CERT_PATH and TLS_KEY_PATH are required when TLS is enabled");
  }

  const rawMode = rawModeEnv || "hybrid_preferred";
  if (rawMode !== "hybrid_preferred" && rawMode !== "hybrid_strict" && rawMode !== "classical") {
    throw new Error(`Invalid TLS_PQ_MODE "${rawMode}": expected hybrid_preferred, hybrid_strict, or classical`);
  }
  if (rawMode === "hybrid_strict" && allowTls12) {
    throw new Error("TLS_ALLOW_TLS12_FALLBACK cannot be enabled when TLS_PQ_MODE=hybrid_strict");
  }

  return {
    mode: rawMode,
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
    ca: caPath ? fs.readFileSync(caPath) : undefined,
    allowTls12Fallback: allowTls12,
  };
}
