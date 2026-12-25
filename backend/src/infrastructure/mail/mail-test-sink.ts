import crypto from "node:crypto";
import { config } from "../../config";
import { isLoopbackHost } from "../../security/validation/security";
import type { OutboxMailPlaintext } from "../../modules/authentication/registration/registration-crypto";
import { renderOtpVerificationEmailHtml } from "./otp-email-template";
import type { EmailMessage } from "./types";

const testSinkMessages: Array<EmailMessage & { idempotencyKey: string; providerMessageId: string; receivedAt: string }> = [];
let autoDispatchEnabled = true;

export function getTestMailSinkMessages() {
  return [...testSinkMessages];
}

export function clearTestMailSink(): void {
  testSinkMessages.length = 0;
}

export function setMailWorkerAutoDispatchForTesting(enabled: boolean): void {
  autoDispatchEnabled = enabled;
}

export function isMailWorkerAutoDispatchEnabled(): boolean {
  return autoDispatchEnabled;
}

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderOutboxEmail(payload: OutboxMailPlaintext): EmailMessage {
  if (payload.subject && payload.text && payload.html) {
    return {
      to: payload.email,
      from: config.identity.mailFrom,
      subject: payload.subject,
      text: payload.text,
      html: payload.html,
      purpose: payload.purpose,
      templateVersion: payload.templateVersion,
    };
  }
  const expiresMin = Math.max(1, payload.expiresMinutes);
  return {
    to: payload.email,
    from: config.identity.mailFrom,
    subject: "SWYRA Auth verification code",
    text: `Your verification code is ${payload.code}. It expires in ${expiresMin} ${expiresMin === 1 ? "minute" : "minutes"}.\nDon't reply to this email or share this code with anyone. M Auth by SWYRA will never ask you for it.\nRequested for: ${payload.requestContext || "Account registration"}\nDidn't request this? You can safely ignore this email.`,
    html: renderOtpVerificationEmailHtml({
      code: payload.code,
      expiresMinutes: expiresMin,
      requestContext: payload.requestContext,
    }),
    purpose: payload.purpose,
    templateVersion: payload.templateVersion,
  };
}

export async function deliverToTestSink(
  message: EmailMessage,
  idempotencyKey: string,
  timeoutMs = 5000
): Promise<{ providerMessageId: string }> {
  if (config.env === "production") {
    const e: any = new Error("test_sink is forbidden in production");
    e.permanent = true;
    e.category = "invalid_transport";
    throw e;
  }
  const sinkUrl = config.identity.mailTestSinkUrl;
  if (sinkUrl) {
    const u = new URL(sinkUrl);
    if (!isLoopbackHost(u.hostname)) {
      const e: any = new Error("Loopback host required for test sink URL");
      e.permanent = true;
      throw e;
    }
    const res = await fetch(sinkUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": idempotencyKey },
      body: JSON.stringify({ to: message.to, subject: message.subject, text: message.text }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      const e: any = new Error(`Test sink returned HTTP ${res.status}`);
      e.transient = res.status >= 500 || res.status === 429;
      throw e;
    }
    const data = await res.json().catch(() => ({}));
    return { providerMessageId: String((data as any).messageId || `sink-${crypto.randomUUID()}`) };
  }
  const providerMessageId = `sink-${crypto.randomUUID()}`;
  testSinkMessages.push({ ...message, idempotencyKey, providerMessageId, receivedAt: new Date().toISOString() });
  return { providerMessageId };
}

export function recordPasswordResetMailForTesting(email: string, url: string, token: string): void {
  if (config.env === "production") return;
  testSinkMessages.push({
    to: email,
    from: "noreply@swyra.local",
    subject: "Reset your SWYRA Auth password",
    text: `Reset URL: ${url} (token: ${token})`,
    html: `<a href="${url}">Reset password</a>`,
    purpose: "password_reset",
    templateVersion: "v1",
    idempotencyKey: crypto.randomUUID(),
    providerMessageId: `local_sink_${crypto.randomUUID()}`,
    receivedAt: new Date().toISOString(),
  });
}

export function recordEmailChangeMailForTesting(
  to: string,
  purpose: "email_change_verify" | "email_change_notice",
  text: string,
): void {
  if (config.env === "production") return;
  testSinkMessages.push({
    to,
    from: "noreply@swyra.local",
    subject: purpose === "email_change_verify" ? "Confirm your new email address" : "Your SWYRA Auth email was changed",
    text,
    html: `<p>${text}</p>`,
    purpose,
    templateVersion: "v1",
    idempotencyKey: crypto.randomUUID(),
    providerMessageId: `local_sink_${crypto.randomUUID()}`,
    receivedAt: new Date().toISOString(),
  });
}
