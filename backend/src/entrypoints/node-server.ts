import https from "node:https";
import { serve } from "@hono/node-server";
import app, { appBootTime } from "../app";
import { config } from "../config";
import {
  createHybridTlsServerOptions,
  loadHybridTlsConfigFromEnv,
} from "../security/crypto/hybrid-tls";
import { startDeletionReconcileWorker } from "../workers/deletion";
import { startExportWorker } from "../workers/export";
import { startAuditWorker } from "../workers/audit";
import { getDb } from "../infrastructure/database/mongo";
import {
  archiveHotAuditBatch,
  enforceAuditRetention,
  LocalFsArchiveStore,
  S3CompatibleArchiveStore,
  validateAuditRetentionPolicy,
} from "../modules/admin/logs/audit-archive";

const initMs = Date.now() - appBootTime;
console.log(`Node server init in ${initMs}ms`);

const port = config.port || 3000;
const host = process.env.HOST || "0.0.0.0";
const tlsConfig = loadHybridTlsConfigFromEnv();

if (tlsConfig) {
  console.log(`Starting HTTPS server (mode=${tlsConfig.mode}) on ${host}:${port}`);
  serve({
    fetch: app.fetch,
    port,
    hostname: host,
    createServer: https.createServer,
    serverOptions: createHybridTlsServerOptions(tlsConfig),
  });
} else {
  console.log(`Starting server on ${host}:${port}`);
  serve({
    fetch: app.fetch,
    port,
    hostname: host,
  });
}

if (config.env !== "test" && config.identity.deletionReconcileEnabled) {
  startDeletionReconcileWorker({ intervalMs: config.identity.deletionReconcileIntervalMs });
}
if (config.env !== "test") {
  startExportWorker({ intervalMs: 5000 });
  let archivePass: (() => Promise<number>) | undefined;
  if (process.env.AUDIT_ARCHIVE_ENABLED === "true") {
    const policy = validateAuditRetentionPolicy({
      hotRetentionDays: Number(process.env.AUDIT_HOT_RETENTION_DAYS),
      coldRetentionDays: Number(process.env.AUDIT_COLD_RETENTION_DAYS),
    });
    const store = process.env.AUDIT_S3_ENDPOINT && process.env.AUDIT_S3_BUCKET
      ? new S3CompatibleArchiveStore({
          endpoint: process.env.AUDIT_S3_ENDPOINT,
          bucket: process.env.AUDIT_S3_BUCKET,
          region: process.env.AUDIT_S3_REGION || process.env.AWS_REGION || "ap-south-1",
          accessKeyId: process.env.AWS_ACCESS_KEY_ID || "",
          secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY || "",
          sessionToken: process.env.AWS_SESSION_TOKEN,
        })
      : new LocalFsArchiveStore(process.env.AUDIT_ARCHIVE_DIR || "/var/lib/swyra/audit-archive");
    archivePass = async () => {
      const db = await getDb();
      const batch = await archiveHotAuditBatch(db, store, policy);
      await enforceAuditRetention(db, store, policy);
      return batch ? batch.archivedCount : 0;
    };
  }
  startAuditWorker({ pollIntervalMs: 2000, batchSize: 50, archivePass });
}
