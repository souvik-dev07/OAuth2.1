import { deliverToTestSink } from "./mail-test-sink";
import { resendSender } from "./resend-transport";
import { smtpSender } from "./smtp-transport";
import { PROVIDER_TIMEOUT_MS, type EmailSender } from "./types";
import { webhookSender } from "./webhook-transport";

export type MailProviderFactory = EmailSender | (() => EmailSender);

const testSinkSender: EmailSender = {
  send(message, idempotencyKey, deadlineMs) {
    const remaining = deadlineMs - Date.now();
    if (remaining <= 0) {
      const e: any = new Error("Deadline exceeded before test_sink send");
      e.permanent = true;
      e.category = "deadline_expired";
      throw e;
    }
    return deliverToTestSink(message, idempotencyKey, Math.min(PROVIDER_TIMEOUT_MS, remaining));
  },
};

const registry = new Map<string, MailProviderFactory>([
  ["test_sink", testSinkSender],
  ["approved_smtp", smtpSender],
  ["signed_webhook", webhookSender],
  ["resend", resendSender],
]);

export function registerMailProvider(name: string, provider: MailProviderFactory): void {
  const key = name.trim().toLowerCase();
  if (!key) {
    throw new Error("Mail provider name must be a non-empty string");
  }
  registry.set(key, provider);
}

export function unregisterMailProviderForTesting(name: string): void {
  registry.delete(name.trim().toLowerCase());
}

export function listRegisteredMailProviders(): string[] {
  return Array.from(registry.keys());
}

export function getMailProvider(name: string): EmailSender {
  const key = (name || "").trim().toLowerCase();
  const entry = registry.get(key);
  if (!entry) {
    const e: any = new Error(`Unsupported mail transport provider: "${name}"`);
    e.permanent = true;
    e.category = "mail_provider_unsupported";
    throw e;
  }
  return typeof entry === "function" ? entry() : entry;
}

export function validateRegisteredMailProvider(name: string): EmailSender {
  const provider = getMailProvider(name);
  if (!provider || typeof provider.send !== "function") {
    const e: any = new Error(`Invalid mail transport provider "${name}": missing send() method`);
    e.permanent = true;
    e.category = "mail_provider_invalid";
    throw e;
  }
  return provider;
}
