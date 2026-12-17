import crypto from "node:crypto";
import { ObjectId } from "mongodb";
import { AccountKeyAccessError, type AccountKeyProvider } from "../accounts/account-key-provider";
import { createConfiguredAccountKeyProvider } from "../accounts/key-provider-factory";
import { ensureIdentityCollectionIndexes } from "../../../infrastructure/database/indexes";
import { redactQueuedAuditForUser } from "../../admin/logs/audit-outbox";
import { redactDirectTelemetryForUser } from "../../admin/logs/audit-direct-telemetry";

const CLEANUP_LEASE_MS = 30_000;

export interface DeletionCleanupDeps {
  accountKeyProvider?: AccountKeyProvider;
  keyRefsProvider?: (database: any, userId: string) => Promise<string[]>;
}

function buildUserIdFilters(userId: string): any[] {
  const filters: any[] = [{ userId }];
  if (ObjectId.isValid(userId) && userId.length === 24) {
    filters.push({ userId: new ObjectId(userId) });
  }
  return filters;
}

function parseEnvelopeKeyRef(raw: unknown): string | null {
  let obj: any = raw;
  if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  return typeof obj?.keyRef === "string" && obj.keyRef ? obj.keyRef : null;
}

async function collectAccountKeyInventory(
  database: any,
  userId: string,
  deps: DeletionCleanupDeps
): Promise<{ keyRefs: string[]; hasProtectedRecords: boolean }> {
  const refs = new Set<string>();
  if (deps.keyRefsProvider) {
    for (const r of await deps.keyRefsProvider(database, userId)) {
      if (typeof r === "string" && r) refs.add(r);
    }
  }
  const userQuery =
    ObjectId.isValid(userId) && userId.length === 24
      ? { $or: [{ _id: new ObjectId(userId) }, { id: userId }] }
      : { id: userId };
  const [userDoc, profDocs, exportJobs] = await Promise.all([
    database.collection("user").findOne(userQuery),
    database.collection("identity_profiles").find({ userId }).toArray(),
    database.collection("export_jobs").find({ ownerUserId: userId }).toArray(),
  ]);

  let hasProtectedRecords = Boolean(userDoc?.keyRef);
  if (typeof userDoc?.keyRef === "string" && userDoc.keyRef) refs.add(userDoc.keyRef);

  for (const profDoc of profDocs) {
    if (profDoc?.keyRef || profDoc?.nameEnvelope || profDoc?.emailEnvelope) {
      hasProtectedRecords = true;
    }
    if (typeof profDoc?.keyRef === "string" && profDoc.keyRef) refs.add(profDoc.keyRef);
    const nameRef = parseEnvelopeKeyRef(profDoc?.nameEnvelope);
    if (nameRef) refs.add(nameRef);
    const emailRef = parseEnvelopeKeyRef(profDoc?.emailEnvelope);
    if (emailRef) refs.add(emailRef);
  }

  for (const jobDoc of exportJobs) {
    if (jobDoc?.encryptedArtifact?.mode === "account_key") {
      hasProtectedRecords = true;
      const artRef = parseEnvelopeKeyRef(jobDoc?.encryptedArtifact?.envelope);
      if (artRef) refs.add(artRef);
    }
  }

  return { keyRefs: [...refs], hasProtectedRecords };
}

export async function processNextDeletionCleanupJob(
  database: any,
  deps: DeletionCleanupDeps = {}
): Promise<boolean> {
  await ensureIdentityCollectionIndexes(database);
  const jobsCol = database.collection("deletion_jobs");
  const ledgerCol = database.collection("deletion_ledger");
  const now = new Date();
  const leaseOwner = crypto.randomUUID();

  const claimed = await jobsCol.findOneAndUpdate(
    {
      state: { $in: ["deleting", "key_destruction_pending"] },
      $or: [
        { leaseExpiry: { $exists: false } },
        { leaseExpiry: null },
        { leaseExpiry: { $lt: now } },
      ],
    },
    {
      $set: { leaseOwner, leaseExpiry: new Date(now.getTime() + CLEANUP_LEASE_MS), updatedAt: now },
      $inc: { fence: 1 },
    },
    { sort: { updatedAt: 1 }, returnDocument: "after" }
  );
  const job = claimed && (claimed.value !== undefined ? claimed.value : claimed);
  if (!job) return false;

  const userId = String(job.userId);
  const fence = job.fence as number;
  const uFilters = buildUserIdFilters(userId);
  const inventory =
    job.state === "key_destruction_pending" && Array.isArray(job.keyInventory)
      ? { keyRefs: job.keyInventory as string[], hasProtectedRecords: job.keyInventory.length > 0 }
      : await collectAccountKeyInventory(database, userId, deps);
  const keyRefs = inventory.keyRefs;

  const accountKeyProvider = deps.accountKeyProvider ?? createConfiguredAccountKeyProvider({ database }) ?? undefined;

  try {
    if (job.state === "deleting") {
      if (inventory.hasProtectedRecords && keyRefs.length === 0) {
        throw new AccountKeyAccessError("key_not_found", "Protected account records are missing key inventory");
      }
      if (keyRefs.length > 0 && !accountKeyProvider) {
        throw new AccountKeyAccessError("provider_outage", "Account key provider is required to destroy account keys");
      }
      // Phase 1: Deny/schedule destruction on all account keys before purging profile envelopes
      if (accountKeyProvider && keyRefs.length > 0) {
        for (const keyRef of keyRefs) {
          try {
            await accountKeyProvider.denyAccess(userId, keyRef, `deletion:${job.operationId}`);
          } catch (err) {
            if (!(err instanceof AccountKeyAccessError && (err.code === "key_scheduled_destruction" || err.code === "key_destroyed" || err.code === "key_not_found"))) {
              throw err;
            }
          }
          try {
            await accountKeyProvider.scheduleDestruction(userId, keyRef);
          } catch (err) {
            if (!(err instanceof AccountKeyAccessError && err.code === "key_not_found")) {
              throw err;
            }
          }
        }
      }

      // Phase 2: Purge residual credentials, lookups, consents, sessions, profile envelopes, and queued/hot/archive audit PII
      redactQueuedAuditForUser(userId);
      redactDirectTelemetryForUser(userId);
      await Promise.all([
        database.collection("account").deleteMany({ $or: uFilters }),
        database.collection("twoFactor").deleteMany({ $or: uFilters }),
        database.collection("totp_used_steps").deleteMany({ userId }),
        database.collection("identity_lookup").deleteMany({ userId }),
        database.collection("identity_profiles").deleteMany({ userId }),
        database.collection("oauthConsent").deleteMany({ $or: uFilters }),
        database.collection("user_app_registrations").deleteMany({ $or: uFilters }),
        database.collection("export_jobs").deleteMany({ ownerUserId: userId }),
        database.collection("trusted_devices").deleteMany({ userId }),
        database.collection("webauthn_credentials").deleteMany({ userId }),
        database.collection("webauthn_challenges").deleteMany({ userId }),
        database.collection("device_step_up_challenges").deleteMany({ userId }),
        database.collection("auth_failure_counters").deleteMany({ userId }),
        database.collection("audit_outbox").updateMany(
          { "doc.userId": userId },
          {
            $set: {
              "doc.userId": null,
              "doc.targetIdentifier": null,
              "doc.ipAddress": null,
              "doc.userAgent": null,
              "doc.sessionId": null,
              "doc.redactedAt": now,
              "doc.redactedReason": "account_deleted",
            },
            $unset: { "doc.details": "" },
          }
        ),
        database.collection("audit_archive_manifests").updateMany(
          {},
          { $addToSet: { redactedUsers: userId } }
        ),
        database.collection("auth_events").updateMany(
          { $or: uFilters },
          {
            $set: {
              userId: null,
              targetIdentifier: null,
              ipAddress: null,
              userAgent: null,
              sessionId: null,
              redactedAt: now,
              redactedReason: "account_deleted",
            },
            $unset: { details: "" },
          }
        ),
        database.collection("admin_audit").updateMany(
          { actorUserId: userId },
          {
            $set: {
              actorUserId: "deleted",
              actorEmail: null,
              ipAddress: null,
              redactedAt: now,
              redactedReason: "account_deleted",
            },
          }
        ),
      ]);

      await Promise.all([
        jobsCol.updateOne(
          { operationId: job.operationId, leaseOwner, fence },
          { $set: { state: "key_destruction_pending", keyInventory: keyRefs, updatedAt: new Date() }, $unset: { leaseOwner: "", leaseExpiry: "" } }
        ),
        ledgerCol.updateOne(
          { userId },
          { $set: { status: "key_destruction_pending", updatedAt: new Date() } }
        ),
        database.collection("user").updateOne(
          ObjectId.isValid(userId) && userId.length === 24 ? { _id: new ObjectId(userId) } : { id: userId },
          { $set: { status: "key_destruction_pending", updatedAt: new Date() } }
        ),
      ]);
      return true;
    }

    if (job.state === "key_destruction_pending") {
      if (!Array.isArray(job.keyInventory)) {
        throw new AccountKeyAccessError("key_not_found", "Deletion job is missing required key inventory");
      }
      if (keyRefs.length > 0 && !accountKeyProvider) {
        throw new AccountKeyAccessError("provider_outage", "Account key provider is required to verify key destruction");
      }
      let allDestroyed = true;
      if (accountKeyProvider && keyRefs.length > 0) {
        for (const keyRef of keyRefs) {
          try {
            let st = await accountKeyProvider.getKeyState(userId, keyRef);
            if (st.state === "scheduled_destruction") {
              const res = await accountKeyProvider.scheduleDestruction(userId, keyRef);
              if (res.state === "destroyed") {
                st = { state: "destroyed", monotonicSeq: st.monotonicSeq };
              }
            }
            if (st.state !== "destroyed") {
              allDestroyed = false;
              break;
            }
          } catch (err) {
            if (err instanceof AccountKeyAccessError && err.code === "key_not_found") {
              continue;
            }
            throw err;
          }
        }
      }

      if (!allDestroyed) {
        await jobsCol.updateOne(
          { operationId: job.operationId, leaseOwner, fence },
          { $set: { updatedAt: new Date() }, $unset: { leaseOwner: "", leaseExpiry: "" } }
        );
        return true;
      }

      // Final phase: scrubbed tombstone preserving opaque _id/status/tokenVersion, removing PII
      const deletedAt = new Date();
      const userFilter = ObjectId.isValid(userId) && userId.length === 24 ? { _id: new ObjectId(userId) } : { id: userId };
      await Promise.all([
        database.collection("user").updateOne(
          userFilter,
          {
            $set: { status: "purged", disabled: true, isActive: false, deletedAt, updatedAt: deletedAt },
            $unset: { email: "", name: "", username: "", usernameNormalized: "", usernameLookup: "", keyRef: "" },
          }
        ),
        jobsCol.updateOne(
          { operationId: job.operationId, leaseOwner, fence },
          {
            $set: { state: "purged", erasedAt: deletedAt, purgedAt: deletedAt, updatedAt: deletedAt },
            $unset: { leaseOwner: "", leaseExpiry: "" },
          }
        ),
        ledgerCol.updateOne(
          { userId },
          { $set: { status: "purged", erasedAt: deletedAt, updatedAt: deletedAt } }
        ),
      ]);
      return true;
    }
  } catch {
    await jobsCol.updateOne(
      { operationId: job.operationId, leaseOwner, fence },
      { $set: { updatedAt: new Date() }, $unset: { leaseOwner: "", leaseExpiry: "" } }
    );
  }
  return true;
}

/**
 * Quarantine restore replay (P7.4): restores an older user snapshot into quarantine,
 * replays independent `deletion_ledger` denials, and prevents deleted accounts from resurrecting.
 */
export async function restoreSnapshotInQuarantine(
  database: any,
  snapshotUsers: any[]
): Promise<{ restoredActiveCount: number; quarantinedDeletedCount: number }> {
  await ensureIdentityCollectionIndexes(database);
  const ledgerDocs = await database.collection("deletion_ledger").find({}).toArray();
  const deniedByUser = new Map<string, any>(ledgerDocs.map((d: any) => [String(d.userId), d]));

  let restoredActiveCount = 0;
  let quarantinedDeletedCount = 0;
  const now = new Date();

  for (const snapUser of snapshotUsers) {
    const uid = String(snapUser._id || snapUser.id);
    const denial = deniedByUser.get(uid);
    if (denial) {
      await database.collection("user").updateOne(
        { _id: snapUser._id },
        {
          $set: {
            status: denial.status || "deleting",
            disabled: true,
            isActive: false,
            deletedAt: denial.committedAt || now,
            tokensRevokedBefore: now,
            tokenVersion: Math.max((snapUser.tokenVersion ?? 1) + 1, 2),
            updatedAt: now,
          },
          $unset: { email: "", name: "", username: "", usernameNormalized: "", usernameLookup: "", keyRef: "" },
        },
        { upsert: true }
      );
      await Promise.all([
        database.collection("session").deleteMany({ $or: buildUserIdFilters(uid) }),
        database.collection("oauthRefreshToken").deleteMany({ $or: buildUserIdFilters(uid) }),
        database.collection("oauthAccessToken").deleteMany({ $or: buildUserIdFilters(uid) }),
        database.collection("identity_profiles").deleteMany({ userId: uid }),
      ]);
      quarantinedDeletedCount += 1;
    } else {
      await database.collection("user").updateOne(
        { _id: snapUser._id },
        { $set: snapUser },
        { upsert: true }
      );
      restoredActiveCount += 1;
    }
  }

  return { restoredActiveCount, quarantinedDeletedCount };
}
