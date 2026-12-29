export type TrustedIngressMode =
  | "auto"
  | "direct"
  | "aws_http_api"
  | "cloudflare"
  | "reverse_proxy";

export interface DirectPeerProvenance {
  ip: string;
  transport: "aws_http_api" | "aws_rest_api" | "node_socket";
}

export interface ResolveClientIpOptions {
  ingressMode?: TrustedIngressMode;
  requireTransportProvenance?: boolean;
}

export function ipv4ToNumber(ip: string): number | null {
  if (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip)) return null;
  const parts = ip.split(".").map(Number);
  if (parts.some((part) => part > 255)) return null;
  return parts.reduce((acc, part) => ((acc << 8) + part) >>> 0, 0);
}

function numberToIpv4(num: number): string {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join(".");
}

function parseIpv6Groups(ip: string): number[] | null {
  const clean = ip.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!clean.includes(":")) return null;
  if (clean.includes(".")) {
    const lastColon = clean.lastIndexOf(":");
    const v4 = ipv4ToNumber(clean.slice(lastColon + 1));
    if (v4 === null) return null;
    const prefix = `${clean.slice(0, lastColon)}:${((v4 >>> 16) & 0xffff).toString(16)}:${(v4 & 0xffff).toString(16)}`;
    return parseIpv6Groups(prefix);
  }
  const halves = clean.split("::");
  if (halves.length > 2) return null;
  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(parseInt(tok, 16));
    }
    return out;
  };
  const left = parsePart(halves[0]);
  const right = halves.length === 2 ? parsePart(halves[1]) : [];
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  return [...left, ...new Array<number>(Math.max(0, missing)).fill(0), ...right];
}

function formatCanonicalIpv6(groups: number[]): string {
  // RFC 5952: canonicalize IPv4-mapped IPv6 (::ffff:0:0/96) to dotted IPv4.
  const isV4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (isV4Mapped) {
    const v4 = ((groups[6] << 16) | groups[7]) >>> 0;
    return numberToIpv4(v4);
  }

  // RFC 5952: compress the longest run of >= 2 zero 16-bit groups (leftmost wins ties).
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

export function ipv6ToBigInt(ip: string): bigint | null {
  const groups = parseIpv6Groups(ip);
  if (!groups) return null;
  let result = 0n;
  for (const seg of groups) {
    result = (result << 16n) | BigInt(seg);
  }
  return result;
}

export function normalizeIp(raw: string): string | null {
  const trimmed = raw.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!trimmed || /[\s;,/]/.test(trimmed)) return null;
  if (ipv4ToNumber(trimmed) !== null) return trimmed;
  const groups = parseIpv6Groups(trimmed);
  if (groups) return formatCanonicalIpv6(groups);
  return null;
}

export function isValidCidr(cidr: string): boolean {
  const trimmed = cidr.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  const slashParts = trimmed.split("/");
  if (slashParts.length > 2) return false;
  const [rangeRaw, bitsRaw] = slashParts;
  if (!rangeRaw) return false;
  const normRange = normalizeIp(rangeRaw);
  if (!normRange) return false;
  if (slashParts.length === 1) return true;
  if (!bitsRaw || !/^(?:0|[1-9]\d*)$/.test(bitsRaw)) return false;
  const bits = Number(bitsRaw);
  if (ipv4ToNumber(normRange) !== null) {
    return bits >= 0 && bits <= 32;
  }
  return bits >= 0 && bits <= 128;
}

export function ipMatchesCidr(ip: string, cidr: string): boolean {
  const normIp = normalizeIp(ip);
  if (!normIp || !isValidCidr(cidr)) return false;
  const [rangeRaw, bitsRaw] = cidr.trim().split("/");
  const normRange = normalizeIp(rangeRaw);
  if (!normRange) return false;
  if (bitsRaw === undefined) return normIp === normRange;

  const ipNum = ipv4ToNumber(normIp);
  const rangeNum = ipv4ToNumber(normRange);
  if (ipNum !== null && rangeNum !== null) {
    const bits = Number(bitsRaw);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipNum & mask) === (rangeNum & mask);
  }

  const ip6 = ipv6ToBigInt(normIp);
  const range6 = ipv6ToBigInt(normRange);
  if (ip6 !== null && range6 !== null) {
    const bits = Number(bitsRaw);
    if (bits === 0) return true;
    const shift = BigInt(128 - bits);
    return (ip6 >> shift) === (range6 >> shift);
  }
  return false;
}

export function extractDirectPeerProvenance(source: any): DirectPeerProvenance | null {
  const reqCtx = source?.env?.requestContext ?? source?.env?.event?.requestContext;
  const httpApiIp = reqCtx?.http?.sourceIp;
  if (typeof httpApiIp === "string") {
    const norm = normalizeIp(httpApiIp);
    if (norm) return { ip: norm, transport: "aws_http_api" };
  }
  const restApiIp = reqCtx?.identity?.sourceIp;
  if (typeof restApiIp === "string") {
    const norm = normalizeIp(restApiIp);
    if (norm) return { ip: norm, transport: "aws_rest_api" };
  }
  const socketIp = source?.env?.incoming?.socket?.remoteAddress;
  if (typeof socketIp === "string") {
    const norm = normalizeIp(socketIp);
    if (norm) return { ip: norm, transport: "node_socket" };
  }
  return null;
}

function readHeaders(source: any): Headers {
  if (source instanceof Headers) return source;
  if (source?.req?.raw?.headers instanceof Headers) return source.req.raw.headers;
  if (source?.headers instanceof Headers) return source.headers;
  if (typeof source?.req?.header === "function") return new Headers(source.req.header());
  return new Headers();
}

function parseXffHops(xff: string | null): string[] | null {
  if (!xff) return [];
  const hops: string[] = [];
  for (const part of xff.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const norm = normalizeIp(trimmed);
    if (!norm) return null;
    hops.push(norm);
  }
  return hops;
}

function resolveRightmostUntrusted(hops: string[], validCidrs: string[]): string | null {
  if (hops.length === 0) return null;
  for (let i = hops.length - 1; i >= 0; i--) {
    if (!validCidrs.some((cidr) => ipMatchesCidr(hops[i], cidr))) return hops[i];
  }
  return hops[0];
}

function parseSingleHopHeaders(headers: Headers, names: string[]): { value: string | null; valid: boolean } {
  const normalized: string[] = [];
  for (const name of names) {
    const raw = headers.get(name);
    if (typeof raw !== "string" || raw.trim().length === 0) continue;
    const norm = normalizeIp(raw);
    if (!norm) return { value: null, valid: false };
    normalized.push(norm);
  }
  if (new Set(normalized).size > 1) return { value: null, valid: false };
  return { value: normalized[0] ?? null, valid: true };
}

export function resolveClientIpFromSource(
  source: any,
  trustedProxyCidrs: string[],
  options: ResolveClientIpOptions = {},
): string {
  const mode = options.ingressMode ?? "auto";
  const provenance = extractDirectPeerProvenance(source);
  const directPeer = provenance?.ip ?? null;
  const validCidrs = trustedProxyCidrs.filter((cidr) => isValidCidr(cidr));

  if (mode === "direct") {
    return directPeer ?? "unknown";
  }

  if (mode === "aws_http_api") {
    return provenance && (provenance.transport === "aws_http_api" || provenance.transport === "aws_rest_api")
      ? provenance.ip
      : "unknown";
  }

  if (mode === "auto" && provenance && (provenance.transport === "aws_http_api" || provenance.transport === "aws_rest_api")) {
    // API Gateway populates sourceIp authoritatively; ignore client-controlled forwarding headers.
    return provenance.ip;
  }

  if (directPeer && !validCidrs.some((cidr) => ipMatchesCidr(directPeer, cidr))) {
    // Untrusted direct transport peer: never trust client-supplied forwarding headers.
    return directPeer;
  }

  if (!directPeer && options.requireTransportProvenance) {
    return "unknown";
  }

  if (validCidrs.length === 0) {
    return directPeer ?? "unknown";
  }

  const headers = readHeaders(source);
  const singleNames =
    mode === "cloudflare"
      ? ["cf-connecting-ip", "true-client-ip"]
      : mode === "reverse_proxy"
        ? ["x-real-ip"]
        : ["cf-connecting-ip", "true-client-ip", "x-real-ip"];

  const single = parseSingleHopHeaders(headers, singleNames);
  if (!single.valid) return directPeer ?? "unknown";

  const xffHops = parseXffHops(headers.get("x-forwarded-for"));
  if (xffHops === null) return directPeer ?? "unknown";
  const xffClient = resolveRightmostUntrusted(xffHops, validCidrs);

  if (single.value && xffClient && single.value !== xffClient) {
    // Conflicting forwarding chain between single-hop header and X-Forwarded-For: fail closed.
    return directPeer ?? "unknown";
  }

  if (mode === "cloudflare") {
    return single.value ?? directPeer ?? "unknown";
  }

  return xffClient ?? single.value ?? directPeer ?? "unknown";
}
