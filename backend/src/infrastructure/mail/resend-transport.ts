import { config } from "../../config";
import { PROVIDER_TIMEOUT_MS, type EmailMessage, type EmailSender } from "./types";

/**
 * Resend HTTP API transport adapter using native fetch (zero external SDK dependency).
 * Requires RESEND_API_KEY and IDENTITY_MAIL_FROM.
 */
export const resendSender: EmailSender = {
  async send(message: EmailMessage, idempotencyKey: string, deadlineMs: number): Promise<{ providerMessageId: string }> {
    const remaining = deadlineMs - Date.now();
    if (remaining <= 0) {
      const e: any = new Error("Deadline exceeded before Resend send");
      e.permanent = true;
      e.category = "deadline_expired";
      throw e;
    }

    const apiKey = config.identity.resendApiKey?.trim();
    const from = (message.from || config.identity.mailFrom || "").trim();
    if (!apiKey || !from) {
      const e: any = new Error("Resend transport configuration incomplete");
      e.permanent = true;
      e.category = "resend_unconfigured";
      throw e;
    }

    const endpoint = config.identity.resendApiUrl;
    const timeoutMs = Math.max(1, Math.min(PROVIDER_TIMEOUT_MS, remaining));

    let res: Response;
    try {
      res = await fetch(endpoint, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
          "Idempotency-Key": idempotencyKey,
        },
        body: JSON.stringify({
          from,
          to: [message.to],
          subject: message.subject,
          text: message.text,
          html: message.html,
          headers: {
            "X-Swyra-Purpose": message.purpose,
            "X-Swyra-Template": message.templateVersion,
          },
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err: any) {
      if (err?.name === "TimeoutError" || err?.name === "AbortError") {
        const e: any = new Error("Resend HTTP request timed out");
        e.transient = true;
        e.uncertainDelivery = true;
        e.category = "resend_timeout";
        throw e;
      }
      const e: any = new Error(`Resend network error: ${err?.message || "unknown"}`);
      e.transient = true;
      e.category = "resend_network_error";
      throw e;
    }

    if (!res.ok) {
      const e: any = new Error(`Resend API HTTP ${res.status}`);
      if (res.status === 401 || res.status === 403) {
        e.permanent = true;
        e.category = "resend_auth_failed";
      } else if (res.status === 429 || res.status >= 500) {
        e.transient = true;
        e.category = `resend_http_${res.status}`;
      } else {
        e.permanent = true;
        e.category = "resend_permanent_rejected";
      }
      throw e;
    }

    let body: { id?: unknown } | null = null;
    try {
      body = (await res.json()) as { id?: unknown };
    } catch {
      const e: any = new Error("Resend API returned malformed JSON response");
      e.transient = true;
      e.uncertainDelivery = true;
      e.category = "resend_malformed_response";
      throw e;
    }

    const providerId = typeof body?.id === "string" ? body.id.trim() : "";
    if (!providerId) {
      const e: any = new Error("Resend API response missing provider message id");
      e.transient = true;
      e.uncertainDelivery = true;
      e.category = "resend_malformed_response";
      throw e;
    }

    return {
      providerMessageId: providerId,
    };
  },
};
