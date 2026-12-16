import { config } from "../../../config";

export interface PasswordScreeningPrefixRangeResult {
  ok: boolean;
  entries: Map<string, number>;
  reason?: string;
}

export interface PasswordScreeningProvider {
  readonly id: string;
  lookupSha1Prefix(
    prefix5: string,
    opts?: { timeoutMs?: number }
  ): Promise<PasswordScreeningPrefixRangeResult>;
}

const PREFIX_RE = /^[0-9A-F]{5}$/;
const LINE_RE = /^([0-9A-F]{35}):(\d+)$/i;

/**
 * Strictly parses HIBP-style SUFFIX:COUNT text responses.
 * Rejects empty, truncated, HTML, or malformed lines so unavailable/corrupt
 * responses are never misclassified as screened_clean.
 */
export function parsePrefixRangeText(text: string): PasswordScreeningPrefixRangeResult {
  if (typeof text !== "string") {
    return { ok: false, entries: new Map(), reason: "non_string_range_response" };
  }
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) {
    return { ok: false, entries: new Map(), reason: "empty_range_response" };
  }
  const entries = new Map<string, number>();
  for (const line of lines) {
    const m = LINE_RE.exec(line);
    if (!m) {
      return { ok: false, entries: new Map(), reason: "malformed_range_line" };
    }
    const count = Number(m[2]);
    if (!Number.isSafeInteger(count) || count < 0) {
      return { ok: false, entries: new Map(), reason: "invalid_breach_count" };
    }
    if (count > 0) {
      entries.set(m[1].toUpperCase(), count);
    }
  }
  return { ok: true, entries };
}

export function parsePrefixRangeJson(payload: unknown): PasswordScreeningPrefixRangeResult {
  if (!payload || typeof payload !== "object" || !("entries" in payload)) {
    return { ok: false, entries: new Map(), reason: "malformed_json_response" };
  }
  const rawEntries = (payload as { entries?: unknown }).entries;
  if (!rawEntries || typeof rawEntries !== "object" || Array.isArray(rawEntries)) {
    return { ok: false, entries: new Map(), reason: "malformed_json_entries" };
  }
  const entries = new Map<string, number>();
  for (const [k, v] of Object.entries(rawEntries as Record<string, unknown>)) {
    if (!/^[0-9A-F]{35}$/i.test(k) || typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
      return { ok: false, entries: new Map(), reason: "malformed_json_entry" };
    }
    if (v > 0) {
      entries.set(k.toUpperCase(), v);
    }
  }
  return { ok: true, entries };
}

async function readVerifiedResponseText(
  res: Response
): Promise<{ ok: true; text: string } | { ok: false; reason: string }> {
  const buf = Buffer.from(await res.arrayBuffer());
  const contentEncoding = (res.headers.get("content-encoding") || "").trim().toLowerCase();
  const isCompressed = contentEncoding !== "" && contentEncoding !== "identity";
  const contentLengthHeader = res.headers.get("content-length");
  if (!isCompressed && contentLengthHeader !== null) {
    const expectedLength = Number(contentLengthHeader.trim());
    if (!Number.isSafeInteger(expectedLength) || expectedLength < 0 || buf.length !== expectedLength) {
      return { ok: false, reason: "incomplete_range_response" };
    }
  }
  if (buf.length === 0) {
    return { ok: false, reason: "empty_range_response" };
  }
  return { ok: true, text: buf.toString("utf8") };
}

export class HibpPasswordScreeningProvider implements PasswordScreeningProvider {
  readonly id = "hibp";
  private readonly fetchFn: typeof fetch;
  private readonly defaultTimeoutMs: number;

  constructor(opts?: { fetchFn?: typeof fetch; timeoutMs?: number }) {
    this.fetchFn = opts?.fetchFn ?? fetch;
    this.defaultTimeoutMs = opts?.timeoutMs ?? config.identity.passwordScreeningTimeoutMs;
  }

  async lookupSha1Prefix(
    prefix5: string,
    opts?: { timeoutMs?: number }
  ): Promise<PasswordScreeningPrefixRangeResult> {
    const normalized = prefix5.toUpperCase();
    if (!PREFIX_RE.test(normalized)) {
      return { ok: false, entries: new Map(), reason: "invalid_prefix" };
    }
    try {
      const res = await this.fetchFn(`https://api.pwnedpasswords.com/range/${normalized}`, {
        headers: { "Add-Padding": "true", "User-Agent": "SWYRA-Auth-V2" },
        signal: AbortSignal.timeout(opts?.timeoutMs ?? this.defaultTimeoutMs),
      });
      if (!res.ok) {
        return { ok: false, entries: new Map(), reason: `http_${res.status}` };
      }
      const body = await readVerifiedResponseText(res);
      if (!body.ok) {
        return { ok: false, entries: new Map(), reason: body.reason };
      }
      return parsePrefixRangeText(body.text);
    } catch {
      return { ok: false, entries: new Map(), reason: "network_or_timeout" };
    }
  }
}

export class SelfHostedPrefixPasswordScreeningProvider implements PasswordScreeningProvider {
  readonly id = "self_hosted_prefix";
  private readonly endpoint: string;
  private readonly apiKey?: string;
  private readonly fetchFn: typeof fetch;
  private readonly defaultTimeoutMs: number;

  constructor(opts: {
    endpoint: string;
    apiKey?: string;
    fetchFn?: typeof fetch;
    timeoutMs?: number;
  }) {
    this.endpoint = opts.endpoint.replace(/\/+$/, "");
    this.apiKey = opts.apiKey;
    this.fetchFn = opts.fetchFn ?? fetch;
    this.defaultTimeoutMs = opts.timeoutMs ?? config.identity.passwordScreeningTimeoutMs;
  }

  async lookupSha1Prefix(
    prefix5: string,
    opts?: { timeoutMs?: number }
  ): Promise<PasswordScreeningPrefixRangeResult> {
    const normalized = prefix5.toUpperCase();
    if (!PREFIX_RE.test(normalized)) {
      return { ok: false, entries: new Map(), reason: "invalid_prefix" };
    }
    const headers: Record<string, string> = { "User-Agent": "SWYRA-Auth-V2" };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    try {
      const res = await this.fetchFn(`${this.endpoint}/range/${normalized}`, {
        headers,
        signal: AbortSignal.timeout(opts?.timeoutMs ?? this.defaultTimeoutMs),
      });
      if (!res.ok) {
        return { ok: false, entries: new Map(), reason: `http_${res.status}` };
      }
      const body = await readVerifiedResponseText(res);
      if (!body.ok) {
        return { ok: false, entries: new Map(), reason: body.reason };
      }
      const ct = (res.headers.get("content-type") || "").toLowerCase();
      if (ct.includes("application/json")) {
        let json: unknown = null;
        try {
          json = JSON.parse(body.text);
        } catch {
          json = null;
        }
        return parsePrefixRangeJson(json);
      }
      return parsePrefixRangeText(body.text);
    } catch {
      return { ok: false, entries: new Map(), reason: "network_or_timeout" };
    }
  }
}

const customProviders = new Map<string, () => PasswordScreeningProvider>();

export function registerPasswordScreeningProvider(
  id: string,
  factory: () => PasswordScreeningProvider
): void {
  customProviders.set(id, factory);
}

export function clearCustomPasswordScreeningProviders(): void {
  customProviders.clear();
}

export async function createConfiguredPasswordScreeningProvider(opts?: {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}): Promise<PasswordScreeningProvider | null> {
  const kind = config.identity.passwordScreeningProvider;
  if (kind === "disabled") return null;

  const custom = customProviders.get(kind);
  if (custom) return custom();

  if (kind === "self_hosted_prefix") {
    const endpoint = config.identity.passwordScreeningEndpoint;
    if (!endpoint) {
      throw new Error("PASSWORD_SCREENING_ENDPOINT is required for self_hosted_prefix");
    }
    return new SelfHostedPrefixPasswordScreeningProvider({
      endpoint,
      apiKey: config.identity.passwordScreeningApiKey,
      fetchFn: opts?.fetchFn,
      timeoutMs: opts?.timeoutMs,
    });
  }

  if (kind === "offline_dataset") {
    const datasetPath = config.identity.passwordScreeningDatasetPath;
    if (!datasetPath) {
      throw new Error("PASSWORD_SCREENING_DATASET_PATH is required for offline_dataset");
    }
    const { OfflineDatasetPasswordScreeningProvider } = await import("./offline-password-dataset");
    return new OfflineDatasetPasswordScreeningProvider({ datasetPath });
  }

  if (kind === "hibp") {
    return new HibpPasswordScreeningProvider({
      fetchFn: opts?.fetchFn,
      timeoutMs: opts?.timeoutMs,
    });
  }

  throw new Error(`Unsupported PASSWORD_SCREENING_PROVIDER: "${kind}"`);
}
