import crypto from "node:crypto";
import { config } from "../../config";
import { PROVIDER_TIMEOUT_MS, type EmailMessage, type EmailSender } from "./types";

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
