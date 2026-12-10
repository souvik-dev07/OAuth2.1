import crypto from "node:crypto";
import type { Db } from "mongodb";
import type { CoarseDeviceSignals } from "./device-risk";

export type LoginRiskLevel = "normal" | "elevated" | "high";

export interface PreIssuanceRiskResult {
  level: LoginRiskLevel;
  reasons: string[];
  requireStepUp: boolean;
  blockLogin: boolean;
  knownTrustedDevice: boolean;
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

  if (signals.deviceKeyDigest) {
    const matched = await database.collection("trusted_devices").findOne({
      userId,
      deviceKeyDigest: signals.deviceKeyDigest,
    });
    if (matched) {
      if (matched.status === "revoked") {
        hasRevokedMatch = true;
        reasons.push("revoked_device");
      } else if (matched.status === "trusted") {
        knownTrustedDevice = true;
      }
    }
  }

  if (!knownTrustedDevice) {
    priorTrustedCount = await database.collection("trusted_devices").countDocuments({
      userId,
      status: "trusted",
    });
    if (priorTrustedCount > 0) {
      reasons.push(signals.deviceKeyDigest ? "unknown_device" : "missing_device_binding");
    }
  }

  // Check repeated recent auth failures (last 15 minutes)
  const fifteenMinAgo = new Date(now.getTime() - 15 * 60 * 1000);
  const recentFailures = await database.collection("auth_events").countDocuments({
    userId,
    outcome: "failure",
    createdAt: { $gte: fifteenMinAgo },
  });
  if (recentFailures >= 5) {
    reasons.push("repeated_auth_failures");
  }

  const isAdmin =
    user.role === "super-admin" ||
    user.role === "admin" ||
    user.role === "app-admin";
  if (isAdmin && !knownTrustedDevice && priorTrustedCount > 0) {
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
    const requireStepUp = Boolean(user.twoFactorEnabled || hasEnrolledWebAuthn);
    return {
      level: recentFailures >= 5 || isAdmin ? "high" : "elevated",
      reasons,
      requireStepUp,
      blockLogin: false,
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

export async function registerTrustedDevice(
  database: Db,
  params: {
    userId: string;
    deviceKeyDigest: string;
    uaFamily: string;
    ipPrefix: string;
    credentialId?: string | null;
    label?: string;
    now?: Date;
  }
): Promise<{ deviceId: string }> {
  const { userId, deviceKeyDigest, uaFamily, ipPrefix, credentialId = null, label, now = new Date() } = params;
  const existing = await database.collection("trusted_devices").findOne({ userId, deviceKeyDigest });
  if (existing) {
    if (existing.status === "revoked") {
      throw new Error("Cannot re-trust a revoked device without explicit new enrollment");
    }
    await database.collection("trusted_devices").updateOne(
      { _id: existing._id },
      { $set: { uaFamily, ipPrefix, lastSeenAt: now, ...(credentialId ? { credentialId } : {}) } }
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
  const res = await database.collection("trusted_devices").updateOne(
    { userId, deviceId, status: { $ne: "revoked" } },
    { $set: { status: "revoked", revokedAt: now } }
  );
  return res.modifiedCount > 0;
}

export async function listTrustedDevices(database: Db, userId: string) {
  return database
    .collection("trusted_devices")
    .find(
      { userId },
      { projection: { _id: 0, deviceId: 1, label: 1, uaFamily: 1, ipPrefix: 1, status: 1, credentialId: 1, createdAt: 1, lastSeenAt: 1, revokedAt: 1 } }
    )
    .sort({ lastSeenAt: -1 })
    .toArray();
}

export async function deleteUserDeviceRecords(database: Db, userId: string): Promise<void> {
  await Promise.all([
    database.collection("trusted_devices").deleteMany({ userId }),
    database.collection("webauthn_credentials").deleteMany({ userId }),
    database.collection("webauthn_challenges").deleteMany({ userId }),
  ]);
}
