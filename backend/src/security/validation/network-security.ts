import { config } from "../../config";
import {
  extractDirectPeerProvenance,
  ipMatchesCidr,
  ipv4ToNumber,
  ipv6ToBigInt,
  isValidCidr,
  normalizeIp,
  resolveClientIpFromSource,
  type DirectPeerProvenance,
  type ResolveClientIpOptions,
  type TrustedIngressMode,
} from "./ip-provenance";

export {
  extractDirectPeerProvenance,
  ipMatchesCidr,
  ipv4ToNumber,
  ipv6ToBigInt,
  isValidCidr,
  normalizeIp,
  type DirectPeerProvenance,
  type ResolveClientIpOptions,
  type TrustedIngressMode,
};

/**
 * True if hostname is strictly a local loopback interface (localhost, 127.0.0.1, ::1).
 * RFC 8252 permits loopback redirect URIs for local application development.
 */
export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.endsWith(".localhost")
  ) {
    return true;
  }
  if (host.startsWith("::ffff:")) {
    const rest = host.slice(7);
    if (rest.includes(".")) {
      return rest === "127.0.0.1" || rest.startsWith("127.");
    }
    const parts = rest.split(":");
    if (parts.length === 2) {
      const w1 = parseInt(parts[0], 16);
      return !isNaN(w1) && ((w1 >> 8) & 0xff) === 127;
    }
  }
  return false;
}

/** True if hostname is loopback, link-local, or RFC1918 / unique-local. */
export function isPrivateOrLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");

  if (
    host === "localhost" ||
    host === "0.0.0.0" ||
    host === "::" ||
    host === "::1" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local")
  ) {
    return true;
  }

  // IPv4-mapped IPv6 addresses (e.g. ::ffff:192.168.1.1 or ::ffff:c0a8:101)
  if (host.startsWith("::ffff:")) {
    const rest = host.slice(7);
    if (rest.includes(".")) {
      return isPrivateOrLocalHost(rest);
    }
    const parts = rest.split(":");
    if (parts.length === 2) {
      const w1 = parseInt(parts[0], 16);
      const w2 = parseInt(parts[1], 16);
      if (!isNaN(w1) && !isNaN(w2)) {
        const ipv4 = `${(w1 >> 8) & 0xff}.${w1 & 0xff}.${(w2 >> 8) & 0xff}.${w2 & 0xff}`;
        return isPrivateOrLocalHost(ipv4);
      }
    }
    return true; // Unknown/malformed ::ffff: mapped address, fail closed
  }

  // IPv4
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const parts = host.split(".").map(Number);
    if (parts.some((p) => p > 255)) return true;
    const [a, b] = parts;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local / AWS metadata
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }

  // IPv6 local / unique-local / link-local
  if (host.includes(":")) {
    if (host === "::1" || host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) {
      return true;
    }
  }

  return false;
}

export function defaultPort(protocol: string): string {
  return protocol === "https:" ? "443" : protocol === "http:" ? "80" : "";
}

export function getTrustedClientIp(
  source: any,
  trustedProxyCidrs: string[] = config.trustedProxyCidrs,
  options: ResolveClientIpOptions = {},
): string {
  // Never bypass transport provenance in production, even when callers pass raw Headers.
  const requireTransportProvenance =
    options.requireTransportProvenance ?? config.env === "production";
  return resolveClientIpFromSource(source, trustedProxyCidrs, {
    ingressMode: options.ingressMode ?? config.trustedIngressMode,
    requireTransportProvenance,
  });
}

export function getHeaders(c: any): Headers {
  if (c?.req?.raw?.headers) return c.req.raw.headers;
  if (c?.req?.header) return new Headers(c.req.header());
  return new Headers();
}
