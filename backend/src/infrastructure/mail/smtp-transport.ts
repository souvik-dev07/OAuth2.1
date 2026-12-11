import crypto from "node:crypto";
import dns from "node:dns";
import net from "node:net";
import nodemailer, { type Transporter } from "nodemailer";
import { config } from "../../config";
import { PROVIDER_TIMEOUT_MS, type EmailMessage, type EmailSender } from "./types";

let cachedTransporterKey = "";
let cachedTransporter: Transporter | null = null;
let testTlsCaOverride: string | undefined;
const dnsCache = new Map<string, { address: string; expiresAt: number }>();

export function setSmtpTestCaForTesting(caPem: string | undefined): void {
  if (config.env !== "test") return;
  testTlsCaOverride = caPem;
  resetSmtpTransporterForTesting();
}

export function resetSmtpTransporterForTesting(): void {
  if (cachedTransporter) {
    try {
      cachedTransporter.close();
    } catch {
      // ignore close errors
    }
  }
  cachedTransporter = null;
  cachedTransporterKey = "";
  dnsCache.clear();
}

function classifySmtpError(err: any): never {
  const code = String(err?.code || "");
  const respCode = Number(err?.responseCode || 0);
  const out: any = new Error(err?.message ? `SMTP delivery error (${code || respCode || "unknown"})` : "SMTP delivery failed");

  if (code === "EAUTH" || respCode === 535 || respCode === 534) {
    out.permanent = true;
    out.category = "smtp_auth_failed";
    throw out;
  }
  if (respCode >= 500 && respCode < 600) {
    out.permanent = true;
    out.category = "smtp_permanent_rejected";
    throw out;
  }
  if (code === "ETIMEDOUT" || err?.category === "smtp_timeout") {
    out.transient = true;
    out.uncertainDelivery = true;
    out.category = "smtp_timeout";
    throw out;
  }
  out.transient = true;
  out.category = code ? `smtp_${code.toLowerCase()}` : "smtp_transient_error";
  throw out;
}

async function getOrCreateTransporter(timeoutMs: number): Promise<{ transporter: Transporter; key: string }> {
  const { host, port, secure, user, pass } = config.identity.smtp;
  if (!host || !user || !pass || !config.identity.mailFrom) {
    const e: any = new Error("SMTP transport configuration incomplete");
    e.permanent = true;
    e.category = "smtp_unconfigured";
    throw e;
  }
  if (port === 25 && config.env === "production") {
    const e: any = new Error("SMTP port 25 is disallowed in production");
    e.permanent = true;
    e.category = "smtp_invalid_port";
    throw e;
  }

  // Use OS dns.lookup (IPv4) instead of Nodemailer's internal dns.resolve to avoid 5s EDNS timeouts
  let connectHost = host;
  if (!net.isIP(host)) {
    const cachedDns = dnsCache.get(host);
    if (cachedDns && cachedDns.expiresAt > Date.now()) {
      connectHost = cachedDns.address;
    } else {
      const dnsBudgetMs = Math.max(1, Math.min(6000, timeoutMs));
      let dnsTimer: ReturnType<typeof setTimeout> | null = null;
      try {
        const resolved = await Promise.race([
          dns.promises.lookup(host, { family: 4 }),
          new Promise<never>((_, reject) => {
            dnsTimer = setTimeout(() => {
              const e: any = new Error("SMTP DNS lookup deadline exceeded");
              e.transient = true;
              e.category = "smtp_dns_timeout";
              reject(e);
            }, dnsBudgetMs);
          }),
        ]);
        if (resolved?.address) {
          connectHost = resolved.address;
          dnsCache.set(host, { address: resolved.address, expiresAt: Date.now() + 60_000 });
        }
      } catch (err: any) {
        if (err?.category === "smtp_dns_timeout") {
          throw err;
        }
        connectHost = host;
      } finally {
        if (dnsTimer) clearTimeout(dnsTimer);
      }
    }
  }

  const key = `${host}|${connectHost}|${port}|${secure}|${user}|${timeoutMs}|${Boolean(testTlsCaOverride)}`;
  if (cachedTransporter && cachedTransporterKey === key) {
    return { transporter: cachedTransporter, key };
  }

  resetSmtpTransporterForTesting();
  const isPort465 = port === 465;
  const useImplicitTls = isPort465 || secure;

  const transporter = nodemailer.createTransport({
    host: connectHost,
    port,
    secure: useImplicitTls,
    requireTLS: !useImplicitTls ? true : undefined,
    auth: { user, pass },
    connectionTimeout: timeoutMs,
    greetingTimeout: timeoutMs,
    socketTimeout: timeoutMs,
    tls: {
      rejectUnauthorized: true,
      minVersion: "TLSv1.2",
      ...(!net.isIP(host) ? { servername: host } : {}),
      ...(testTlsCaOverride ? { ca: testTlsCaOverride } : {}),
    },
  });

  cachedTransporter = transporter;
  cachedTransporterKey = key;
  return { transporter, key };
}

export const smtpSender: EmailSender = {
  async send(message: EmailMessage, idempotencyKey: string, deadlineMs: number): Promise<{ providerMessageId: string }> {
    const initialRemaining = deadlineMs - Date.now();
    if (initialRemaining <= 0) {
      const e: any = new Error("Deadline exceeded before SMTP send");
      e.permanent = true;
      e.category = "deadline_expired";
      throw e;
    }

    const initialTimeoutMs = Math.max(1, Math.min(PROVIDER_TIMEOUT_MS, initialRemaining));
    const { transporter } = await getOrCreateTransporter(initialTimeoutMs);

    const remainingAfterDns = deadlineMs - Date.now();
    if (remainingAfterDns <= 0) {
      const e: any = new Error("Deadline exceeded after SMTP DNS lookup");
      e.transient = true;
      e.category = "smtp_timeout";
      throw e;
    }
    const timeoutMs = Math.max(1, Math.min(PROVIDER_TIMEOUT_MS, remainingAfterDns));

    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      const sendPromise = transporter.sendMail({
        from: message.from,
        to: message.to,
        subject: message.subject,
        text: message.text,
        html: message.html,
        headers: {
          "X-Swyra-Purpose": message.purpose,
          "X-Swyra-Template": message.templateVersion,
          "X-Idempotency-Key": idempotencyKey,
        },
      });

      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          // Actively close underlying SMTP sockets so timed-out operations do not leak connections
          resetSmtpTransporterForTesting();
          const e: any = new Error("SMTP send deadline exceeded");
          e.transient = true;
          e.uncertainDelivery = true;
          e.category = "smtp_timeout";
          reject(e);
        }, timeoutMs + 50);
      });

      const info = await Promise.race([sendPromise, timeoutPromise]);
      return {
        providerMessageId: String(info?.messageId || `smtp-${crypto.randomUUID()}`),
      };
    } catch (err: any) {
      resetSmtpTransporterForTesting();
      return classifySmtpError(err);
    } finally {
      if (timer) clearTimeout(timer);
    }
  },
};
