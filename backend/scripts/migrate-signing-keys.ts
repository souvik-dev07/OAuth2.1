import { getDb, closeDb } from "../src/infrastructure/database/mongo";
import { config } from "../src/config";
import {
  isSupportedSigningAlgorithm,
  sealSigningPrivateKeyV2,
  unwrapSigningPrivateKey,
  type SupportedSigningAlgorithm,
} from "../src/security/crypto/signing-key-envelope";

export interface SigningKeyMigrationSummary {
  total: number;
  alreadyV2: number;
  migrated: number;
  needsMigration: number;
  failed: number;
  applied: boolean;
}

export async function runSigningKeyMigration(
  database: any,
  secret: string,
  apply: boolean
): Promise<SigningKeyMigrationSummary> {
  if (!secret || secret.trim().length < 16) {
    throw new Error("AUTH_SECRET (>= 16 chars) is required for signing key migration");
  }

  const cursor = database.collection("jwks").find({ privateKey: { $exists: true } });
  const records = await cursor.toArray();

  const summary: SigningKeyMigrationSummary = {
    total: records.length,
    alreadyV2: 0,
    migrated: 0,
    needsMigration: 0,
    failed: 0,
    applied: apply,
  };

  for (const rec of records) {
    const kid = rec.kid || (rec._id ? rec._id.toString() : "idp-key");
    const alg: SupportedSigningAlgorithm = isSupportedSigningAlgorithm(rec.alg) ? rec.alg : "RS256";
    const source = rec.privateKeyV2 ?? rec.privateKey;
    try {
      const unwrapped = await unwrapSigningPrivateKey(source, {
        kid,
        alg,
        secret,
        allowLegacyRaw: true,
      });

      if (!unwrapped.needsMigration && rec.privateKeyV2) {
        summary.alreadyV2++;
        continue;
      }

      summary.needsMigration++;
      if (apply) {
        const envelope = sealSigningPrivateKeyV2(unwrapped.jwk, { kid, alg, secret });
        await database.collection("jwks").updateOne(
          { _id: rec._id },
          {
            $set: {
              privateKeyV2: JSON.stringify(envelope),
              keyFormat: "v2-aead",
              alg,
              migratedAt: new Date(),
              updatedAt: new Date(),
            },
          }
        );
        summary.migrated++;
      }
    } catch (err) {
      summary.failed++;
      console.error(`[migrate-signing-keys] Failed to process key ${kid}:`, err instanceof Error ? err.message : err);
    }
  }

  return summary;
}

const isCli = process.argv[1]?.endsWith("migrate-signing-keys.ts");
if (isCli) {
  const apply = process.argv.includes("--apply");
  (async () => {
    try {
      const db = await getDb();
      const summary = await runSigningKeyMigration(db, config.auth.secret, apply);
      console.log(JSON.stringify(summary, null, 2));
      process.exit(summary.failed > 0 ? 1 : 0);
    } catch (err) {
      console.error("[migrate-signing-keys] Fatal:", err);
      process.exit(1);
    } finally {
      await closeDb().catch(() => {});
    }
  })();
}
