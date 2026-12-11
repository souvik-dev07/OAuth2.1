export interface EmailMessage {
  to: string;
  from: string;
  subject: string;
  text: string;
  html: string;
  purpose: string;
  templateVersion: string;
}

export interface EmailSender {
  send(message: EmailMessage, idempotencyKey: string, deadlineMs: number): Promise<{ providerMessageId: string }>;
}

export const PROVIDER_TIMEOUT_MS = 10_000;
