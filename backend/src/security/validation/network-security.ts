import { config } from "../../config";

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

export function normalizeIp(raw: string): string | null {
  const trimmed = raw.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!trimmed || /[\s;,/]/.test(trimmed)) return null;
  if (ipv4ToNumber(trimmed) !== null) return trimmed;
  if (trimmed.startsWith("::ffff:")) {
    const rest = trimmed.slice(7);
    if (ipv4ToNumber(rest) !== null) return rest;
  }
  if (ipv6ToBigInt(trimmed) !== null) return trimmed;
  return null;
}

export function ipv6ToBigInt(ip: string): bigint | null {
  const clean = ip.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!clean.includes(":") || clean.includes(".")) {
    // Handle IPv4-mapped IPv6 (e.g. ::ffff:192.0.2.1)
    if (clean.startsWith("::ffff:")) {
      const v4 = ipv4ToNumber(clean.slice(7));
      if (v4 === null) return null;
      return (BigInt(0xffff) << 32n) | BigInt(v4);
    }
    return null;
  }
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const parseGroup = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const nums: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      nums.push(parseInt(tok, 16));
    }
    return nums;
  };
  const left = parseGroup(halves[0]);
  const right = halves.length === 2 ? parseGroup(halves[1]) : [];
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const full = [...left, ...new Array(Math.max(0, missing)).fill(0), ...right];
  let result = 0n;
  for (const seg of full) {
    result = (result << 16n) | BigInt(seg);
  }
  return result;
}

export function ipMatchesCidr(ip: string, cidr: string): boolean {
  const normIp = normalizeIp(ip);
  if (!normIp) return false;
  const [rangeRaw, bitsRaw] = cidr.trim().split("/");
  const normRange = rangeRaw ? normalizeIp(rangeRaw) : null;
  if (!normRange) return false;
  if (bitsRaw === undefined || bitsRaw === "") return normIp === normRange;
  if (!/^\d+$/.test(bitsRaw)) return false;

  const ipNum = ipv4ToNumber(normIp);
  const rangeNum = ipv4ToNumber(normRange);
  if (ipNum !== null && rangeNum !== null) {
    const bits = Number(bitsRaw);
    if (bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipNum & mask) === (rangeNum & mask);
  }

  const ip6 = ipv6ToBigInt(normIp);
  const range6 = ipv6ToBigInt(normRange);
  if (ip6 !== null && range6 !== null) {
    const bits = Number(bitsRaw);
    if (bits < 0 || bits > 128) return false;
    if (bits === 0) return true;
    const shift = BigInt(128 - bits);
    return (ip6 >> shift) === (range6 >> shift);
  }
  return false;
}

export function ipv4ToNumber(ip: string): number | null {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return null;
  const parts = ip.split(".").map(Number);
  if (parts.some((part) => part > 255)) return null;
  return parts.reduce((acc, part) => ((acc << 8) + part) >>> 0, 0);
}

function extractDirectPeerIp(source: any): string | null {
  const apiGwIp = source?.env?.event?.requestContext?.http?.sourceIp;
  if (typeof apiGwIp === "string") {
    const norm = normalizeIp(apiGwIp);
    if (norm) return norm;
  }
  const socketIp = source?.env?.incoming?.socket?.remoteAddress;
  if (typeof socketIp === "string") {
    const norm = normalizeIp(socketIp);
    if (norm) return norm;
  }
  return null;
}

export function getTrustedClientIp(
  source: any,
  trustedProxyCidrs: string[] = config.trustedProxyCidrs,
): string {
  const directPeer = extractDirectPeerIp(source);
  if (directPeer && !trustedProxyCidrs.some((cidr) => ipMatchesCidr(directPeer, cidr))) {
    // Untrusted direct transport peer: never trust client-supplied forwarding headers.
    return directPeer;
  }

  let headers: Headers;
  if (source instanceof Headers) {
    headers = source;
  } else if (source?.req?.raw?.headers instanceof Headers) {
    headers = source.req.raw.headers;
  } else if (source?.headers instanceof Headers) {
    headers = source.headers;
  } else if (typeof source?.req?.header === "function") {
    headers = new Headers(source.req.header());
  } else {
    headers = new Headers();
  }

  const singleHopCandidates = [
    headers.get("cf-connecting-ip"),
    headers.get("true-client-ip"),
    headers.get("x-real-ip"),
  ].filter((v): v is string => typeof v === "string" && v.trim().length > 0);
  const xff = headers.get("x-forwarded-for");

  if (!xff && singleHopCandidates.length === 0) {
    return directPeer ?? "unknown";
  }

  if (trustedProxyCidrs.length === 0) {
    return directPeer ?? "unknown";
  }

  // Validate single-hop forwarding headers and fail closed on conflicting values.
  const normalizedSingles: string[] = [];
  for (const raw of singleHopCandidates) {
    const norm = normalizeIp(raw);
    if (!norm) return directPeer ?? "unknown";
    normalizedSingles.push(norm);
  }
  if (new Set(normalizedSingles).size > 1) {
    return directPeer ?? "unknown";
  }
  const singleHop = normalizedSingles[0] ?? null;

  const xffHops: string[] = [];
  if (xff) {
    for (const part of xff.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const norm = normalizeIp(trimmed);
      if (!norm) return directPeer ?? "unknown";
      xffHops.push(norm);
    }
  }

  const chain = [
    ...xffHops,
    ...(singleHop ? [singleHop] : []),
  ];
  if (chain.length === 0) return directPeer ?? "unknown";

  for (let i = chain.length - 1; i >= 0; i--) {
    const ip = chain[i];
    if (!trustedProxyCidrs.some((cidr) => ipMatchesCidr(ip, cidr))) return ip;
  }

  return chain[0] ?? directPeer ?? "unknown";
}

export function getHeaders(c: any): Headers {
  if (c?.req?.raw?.headers) return c.req.raw.headers;
  if (c?.req?.header) return new Headers(c.req.header());
  return new Headers();
}
