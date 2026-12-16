import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { config } from "../../config";
import { PROVIDER_TIMEOUT_MS, type EmailMessage, type EmailSender } from "./types";

function isPrivateOrRestrictedIp(ip: string): boolean {
  const normalized = ip.toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized.startsWith("::ffff:")) {
    return isPrivateOrRestrictedIp(normalized.slice(7));
  }
  if (net.isIPv4(normalized)) {
    const parts = normalized.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }
  if (net.isIPv6(normalized)) {
    if (normalized === "::" || normalized === "::1") return true;
    if (normalized.startsWith("fe80:") || normalized.startsWith("fc") || normalized.startsWith("fd")) return true;
    return false;
  }
  return true;
}

export async function validateOutboundWebhookUrl(endpoint: string): Promise<void> {
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    const e: any = new Error("Invalid mail webhook URL");
    e.permanent = true;
    e.category = "ssrf_blocked";
    throw e;
  }

  if (parsed.protocol !== "https:" && (config.env === "production" || parsed.protocol !== "http:")) {
    const e: any = new Error(`Disallowed mail webhook protocol: ${parsed.protocol}`);
    e.permanent = true;
    e.category = "ssrf_blocked";
    throw e;
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, "");
  const allowLoopbackInTest =
    config.env === "test" && (hostname === "127.0.0.1" || hostname === "::1" || hostname === "localhost");
  const allowPrivateInNonProd = config.env !== "production" && process.env.MAIL_WEBHOOK_ALLOW_PRIVATE === "true";
  if (allowPrivateInNonProd || allowLoopbackInTest) {
    return;
  }
  if (net.isIP(hostname)) {
    if (isPrivateOrRestrictedIp(hostname)) {
      const e: any = new Error(`Blocked restricted mail webhook IP: ${hostname}`);
      e.permanent = true;
      e.category = "ssrf_blocked";
      throw e;
    }
    return;
  }

  const addrs = await dns.lookup(hostname, { all: true }).catch(() => []);
  if (addrs.length === 0 || addrs.some((a) => isPrivateOrRestrictedIp(a.address))) {
    const e: any = new Error(`Blocked mail webhook host resolving to restricted/unresolvable IP: ${hostname}`);
    e.permanent = true;
    e.category = "ssrf_blocked";
    throw e;
  }
}

export const webhookSender: EmailSender = {
  async send(message: EmailMessage, idempotencyKey: string, deadlineMs: number): Promise<{ providerMessageId: string }> {
    const remaining = deadlineMs - Date.now();
    if (remaining <= 0) {
      const e: any = new Error("Deadline exceeded before webhook send");
      e.permanent = true;
      e.category = "deadline_expired";
      throw e;
    }
    const timeoutMs = Math.min(PROVIDER_TIMEOUT_MS, remaining);
    const endpoint = config.identity.mailProviderUrl;
    if (!endpoint) {
      const e: any = new Error("Mail provider endpoint not configured");
      e.transient = true;
      e.category = "provider_unconfigured";
      throw e;
    }

    await validateOutboundWebhookUrl(endpoint);

    const bodyStr = JSON.stringify({ ...message, idempotencyKey });
    const ts = Math.floor(Date.now() / 1000).toString();
    const nonce = crypto.randomUUID();
    const digest = crypto.createHash("sha256").update(bodyStr).digest("hex");
    const sig = crypto.createHmac("sha256", config.identity.mailWebhookKeyRef).update(`${ts}.${nonce}.${digest}`).digest("hex");

    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": idempotencyKey,
        "X-Mail-Timestamp": ts,
        "X-Mail-Nonce": nonce,
        "X-Mail-Signature": sig,
      },
      body: bodyStr,
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      const e: any = new Error(`Mail provider HTTP ${res.status}`);
      e.transient = res.status >= 500 || res.status === 429;
      e.permanent = res.status >= 400 && res.status < 500 && res.status !== 429;
      throw e;
    }
    const body = await res.json().catch(() => ({}));
    return { providerMessageId: String((body as any).messageId || `msg-${crypto.randomUUID()}`) };
  },
};
