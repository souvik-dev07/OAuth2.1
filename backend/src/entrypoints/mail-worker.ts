import { config } from "../config";
import { closeDb } from "../infrastructure/database/mongo";
import { ensureTtlIndexes } from "../infrastructure/database/indexes";
import { resetSmtpTransporterForTesting } from "../infrastructure/mail/smtp-transport";
import { validateRegisteredMailProvider } from "../infrastructure/mail/provider-registry";
import { startMailWorker } from "../workers/mail";

const pollIntervalMs = Math.max(200, Number(process.env.MAIL_WORKER_POLL_MS) || 1000);
const batchSize = Math.max(1, Number(process.env.MAIL_WORKER_BATCH_SIZE) || 5);

async function main() {
  validateRegisteredMailProvider(config.identity.mailTransport);
  console.log(`[MAIL_WORKER] Starting self-hosted mail worker (transport=${config.identity.mailTransport}, pollMs=${pollIntervalMs})`);
  await ensureTtlIndexes();

  const handle = startMailWorker({
    pollIntervalMs,
    batchSize,
    maxDurationMs: 20_000,
    stopTimeoutMs: 5000,
    onError: (err: any) => {
      console.error("[MAIL_WORKER] Pass error:", err?.category || err?.message || "unknown");
    },
  });

  async function shutdown(signal: string) {
    console.log(`[MAIL_WORKER] Received ${signal}, draining in-flight job...`);
    await handle.stop();
    resetSmtpTransporterForTesting();
    await closeDb().catch(() => {});
    process.exit(0);
  }

  process.on("SIGTERM", () => void shutdown("SIGTERM"));
  process.on("SIGINT", () => void shutdown("SIGINT"));
}

void main().catch((err) => {
  console.error("[MAIL_WORKER] Fatal startup error:", err);
  process.exit(1);
});
