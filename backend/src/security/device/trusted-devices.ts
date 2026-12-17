import crypto from "node:crypto";
import { ObjectId, type Db } from "mongodb";
import type { CoarseDeviceSignals } from "./device-risk";

export type LoginRiskLevel = "normal" | "elevated" | "high";

export interface PreIssuanceRiskResult {
  level: LoginRiskLevel;
  reasons: string[];
  requireStepUp: boolean;
  blockLogin: boolean;
  knownTrustedDevice: boolean;
}

export async function recordAuthoritativeLoginFailure(
  database: Db,
  userId: string,
  now: Date = new Date()
): Promise<void> {
  if (!userId) return;
  const expiresAt = new Date(now.getTime() + 15 * 60 * 1000);
  await database.collection("auth_failure_counters").updateOne(
    { userId },
    {
      $push: {
        failureTimestamps: {
          $each: [now],
          $slice: -20,
        },
      } as any,
      $set: { expiresAt, updatedAt: now },
    },
    { upsert: true }
  );
}

export async function evaluatePreIssuanceLoginRisk(
  database: Db,
  params: {
    user: any;
    signals: CoarseDeviceSignals;
    now?: Date;
  }
): Promise<PreIssuanceRiskResult> {
  const { user, signals, now = new Date() } = params;
  const userId = String(user.id || user._id);
  const reasons: string[] = [];

  if (user.compromisedCredential === true) {
    reasons.push("compromised_credential");
  }

  let knownTrustedDevice = false;
  let hasRevokedMatch = false;
  let priorTrustedCount = 0;
  let priorRevokedCount = 0;

  if (signals.deviceKeyDigest) {
    const matched = await database.collection("trusted_devices").findOne({
      userId,
      deviceKeyDigest: signals.deviceKeyDigest,
    });
    if (matched) {
      if (matched.status === "revoked") {
        hasRevokedMatch = true;
        reasons.push("revoked_device");
      } else if (
        matched.status === "trusted" &&
        (matched.trustLevel === "cryptographic" || matched.trustLevel === "mfa_verified")
      ) {
        knownTrustedDevice = true;
      } else if (matched.status === "trusted") {
        // Legacy trusted_devices record without verified trustLevel: never silently promote to cryptographic trust
        reasons.push("legacy_unverified_device");
      }
    }
  }

  if (!knownTrustedDevice) {
    [priorTrustedCount, priorRevokedCount] = await Promise.all([
      database.collection("trusted_devices").countDocuments({
        userId,
        status: "trusted",
        trustLevel: { $in: ["cryptographic", "mfa_verified"] },
      }),
      database.collection("trusted_devices").countDocuments({ userId, status: "revoked" }),
    ]);
    if (priorTrustedCount > 0 || priorRevokedCount > 0) {
      reasons.push(signals.deviceKeyDigest ? "unknown_device" : "missing_device_binding");
    }
  }

  // Check repeated recent auth failures (last 15 minutes):
  // Authoritative state in auth_failure_counters is updated synchronously on failed login,
  // independent of async audit telemetry delivery lag. Fall back to auth_events for legacy/seeded records.
  const fifteenMinAgo = new Date(now.getTime() - 15 * 60 * 1000);
  const authEventsCol = database.collection("auth_events");
  const counterDoc = await database.collection("auth_failure_counters").findOne({ userId });
  const authoritativeFailures = Array.isArray(counterDoc?.failureTimestamps)
    ? counterDoc.failureTimestamps.filter((ts: any) => new Date(ts).getTime() >= fifteenMinAgo.getTime()).length
    : 0;

  let recentFailures = authoritativeFailures;
  if (recentFailures < 5) {
    let auditFailures = await authEventsCol.countDocuments({
      userId,
      outcome: "failure",
      timestamp: { $gte: fifteenMinAgo },
    });
    if (auditFailures < 5) {
      auditFailures += await authEventsCol.countDocuments({
        userId,
        outcome: "failure",
        timestamp: { $exists: false },
        createdAt: { $gte: fifteenMinAgo },
      });
    }
    recentFailures = Math.max(authoritativeFailures, auditFailures);
  }
  if (recentFailures >= 5) {
    reasons.push("repeated_auth_failures");
  }

  const isAdmin =
    user.role === "super-admin" ||
    user.role === "admin" ||
    user.role === "app-admin";
  if (isAdmin && !knownTrustedDevice && (priorTrustedCount > 0 || priorRevokedCount > 0)) {
    reasons.push("admin_unknown_device");
  }

  // Note: VPN / IP drift alone on a known trusted device never elevates risk or blocks the user.
  if (hasRevokedMatch || user.compromisedCredential === true) {
    return {
      level: "high",
      reasons,
      requireStepUp: true,
      blockLogin: true,
      knownTrustedDevice,
    };
  }

  if (reasons.length > 0) {
    const hasEnrolledWebAuthn =
      (await database.collection("webauthn_credentials").countDocuments({
        userId,
        status: "active",
      })) > 0;
    const hasStepUpFactor = Boolean(user.twoFactorEnabled || hasEnrolledWebAuthn);
    // High-risk login (e.g. >=5 recent auth failures) must NEVER silently allow just because no authenticator is enrolled
    const blockHighRiskWithoutFactor = recentFailures >= 5 && !hasStepUpFactor;
    return {
      level: recentFailures >= 5 || isAdmin ? "high" : "elevated",
      reasons,
      requireStepUp: hasStepUpFactor || blockHighRiskWithoutFactor,
      blockLogin: blockHighRiskWithoutFactor,
      knownTrustedDevice,
    };
  }

  return {
    level: "normal",
    reasons: [],
    requireStepUp: false,
    blockLogin: false,
    knownTrustedDevice,
  };
}

export async function recordObservedDevice(
  database: Db,
  params: {
    userId: string;
    deviceKeyDigest: string;
    uaFamily: string;
    ipPrefix: string;
    now?: Date;
  }
): Promise<{ deviceId: string }> {
  const { userId, deviceKeyDigest, uaFamily, ipPrefix, now = new Date() } = params;
  const existing = await database.collection("trusted_devices").findOne({ userId, deviceKeyDigest });
  if (existing) {
    if (existing.status === "revoked") {
      throw new Error("Cannot reuse a revoked device");
    }
    await database.collection("trusted_devices").updateOne(
      { _id: existing._id },
      { $set: { uaFamily, ipPrefix, lastSeenAt: now } }
    );
    return { deviceId: existing.deviceId };
  }

  const deviceId = `dev_${crypto.randomBytes(12).toString("hex")}`;
  await database.collection("trusted_devices").insertOne({
    deviceId,
    userId,
    deviceKeyDigest,
    credentialId: null,
    label: uaFamily,
    uaFamily,
    ipPrefix,
    status: "observed",
    trustLevel: "observed",
    createdAt: now,
    lastSeenAt: now,
    revokedAt: null,
  });
  return { deviceId };
}

export async function registerTrustedDevice(
  database: Db,
  params: {
    userId: string;
    deviceKeyDigest: string;
    uaFamily: string;
    ipPrefix: string;
    credentialId?: string | null;
    trustLevel?: "cryptographic" | "mfa_verified";
    label?: string;
    now?: Date;
  }
): Promise<{ deviceId: string }> {
  const { userId, deviceKeyDigest, uaFamily, ipPrefix, credentialId = null, trustLevel = "mfa_verified", label, now = new Date() } = params;
  const existing = await database.collection("trusted_devices").findOne({ userId, deviceKeyDigest });
  if (existing) {
    if (existing.status === "revoked") {
      throw new Error("Cannot re-trust a revoked device without explicit new enrollment");
    }
    await database.collection("trusted_devices").updateOne(
      { _id: existing._id },
      { $set: { status: "trusted", trustLevel, uaFamily, ipPrefix, lastSeenAt: now, ...(credentialId ? { credentialId } : {}) } }
    );
    return { deviceId: existing.deviceId };
  }

  const deviceId = `dev_${crypto.randomBytes(12).toString("hex")}`;
  await database.collection("trusted_devices").insertOne({
    deviceId,
    userId,
    deviceKeyDigest,
    credentialId,
    label: label || uaFamily,
    uaFamily,
    ipPrefix,
    status: "trusted",
    trustLevel,
    createdAt: now,
    lastSeenAt: now,
    revokedAt: null,
  });
  return { deviceId };
}

export async function revokeTrustedDevice(
  database: Db,
  userId: string,
  deviceId: string,
  now: Date = new Date()
): Promise<boolean> {
  const existing = await database.collection("trusted_devices").findOne({ userId, deviceId });
  if (!existing || existing.status === "revoked") return false;
  const res = await database.collection("trusted_devices").updateOne(
    { userId, deviceId, status: { $ne: "revoked" } },
    { $set: { status: "revoked", revokedAt: now } }
  );
  if (res.modifiedCount > 0 && existing.deviceKeyDigest) {
    const uFilters: any[] = [{ userId }];
    if (ObjectId.isValid(userId) && userId.length === 24) uFilters.push({ userId: new ObjectId(userId) });
    await database.collection("session").deleteMany({
      $or: uFilters,
      "deviceBinding.deviceKeyDigest": existing.deviceKeyDigest,
    });
  }
  return res.modifiedCount > 0;
}

export async function revokeWebAuthnCredential(
  database: Db,
  userId: string,
  credentialId: string,
  now: Date = new Date()
): Promise<boolean> {
  const res = await database.collection("webauthn_credentials").updateOne(
    { userId, credentialId, status: { $ne: "revoked" } },
    { $set: { status: "revoked", revokedAt: now } }
  );
  if (res.modifiedCount > 0) {
    const linked = await database.collection("trusted_devices").find({ userId, credentialId, status: { $ne: "revoked" } }).toArray();
    for (const dev of linked) {
      await revokeTrustedDevice(database, userId, dev.deviceId, now);
    }
  }
  return res.modifiedCount > 0;
}

export async function listTrustedDevices(database: Db, userId: string) {
  const rows = await database
    .collection("trusted_devices")
    .find(
      { userId },
      { projection: { _id: 0, deviceId: 1, label: 1, uaFamily: 1, ipPrefix: 1, status: 1, trustLevel: 1, credentialId: 1, createdAt: 1, lastSeenAt: 1, revokedAt: 1 } }
    )
    .sort({ lastSeenAt: -1 })
    .toArray();
  return rows.map((d: any) => {
    const hasVerifiedTrust = d.trustLevel === "cryptographic" || d.trustLevel === "mfa_verified";
    if (d.status === "trusted" && !hasVerifiedTrust) {
      return { ...d, status: "observed", trustLevel: "legacy_unverified" };
    }
    return d;
  });
}

export async function deleteUserDeviceRecords(database: Db, userId: string): Promise<void> {
  await Promise.all([
    database.collection("trusted_devices").deleteMany({ userId }),
    database.collection("webauthn_credentials").deleteMany({ userId }),
    database.collection("webauthn_challenges").deleteMany({ userId }),
  ]);
}
