import crypto from "node:crypto";
import type { Db } from "mongodb";

export type WebAuthnPurpose = "register" | "authenticate" | "step_up";

/**
 * Minimal deterministic CBOR decoder covering maps, arrays, byte strings, text strings, and ints
 * needed for WebAuthn attestationObject and COSE public keys without external dependencies.
 */
export function decodeCbor(buf: Buffer, offset = 0): { value: any; nextOffset: number } {
  if (offset >= buf.length) throw new Error("Unexpected end of CBOR buffer");
  const initial = buf[offset++];
  const major = initial >> 5;
  const info = initial & 0x1f;

  const readLen = (): number => {
    if (info < 24) return info;
    if (info === 24) { const v = buf.readUInt8(offset); offset += 1; return v; }
    if (info === 25) { const v = buf.readUInt16BE(offset); offset += 2; return v; }
    if (info === 26) { const v = buf.readUInt32BE(offset); offset += 4; return v; }
    throw new Error(`Unsupported CBOR length info: ${info}`);
  };

  if (major === 0) return { value: readLen(), nextOffset: offset };
  if (major === 1) return { value: -1 - readLen(), nextOffset: offset };
  if (major === 2) {
    const len = readLen();
    if (offset + len > buf.length) throw new Error("Truncated CBOR byte string");
    const slice = buf.subarray(offset, offset + len);
    return { value: slice, nextOffset: offset + len };
  }
  if (major === 3) {
    const len = readLen();
    if (offset + len > buf.length) throw new Error("Truncated CBOR text string");
    const str = buf.subarray(offset, offset + len).toString("utf8");
    return { value: str, nextOffset: offset + len };
  }
  if (major === 4) {
    const len = readLen();
    const arr: any[] = [];
    for (let i = 0; i < len; i++) {
      const item = decodeCbor(buf, offset);
      arr.push(item.value);
      offset = item.nextOffset;
    }
    return { value: arr, nextOffset: offset };
  }
  if (major === 5) {
    const len = readLen();
    const map = new Map<any, any>();
    for (let i = 0; i < len; i++) {
      const k = decodeCbor(buf, offset);
      const v = decodeCbor(buf, k.nextOffset);
      map.set(k.value, v.value);
      offset = v.nextOffset;
    }
    return { value: map, nextOffset: offset };
  }
  if (major === 7) {
    if (info === 20) return { value: false, nextOffset: offset };
    if (info === 21) return { value: true, nextOffset: offset };
    if (info === 22) return { value: null, nextOffset: offset };
  }
  throw new Error(`Unsupported CBOR major type ${major}`);
}

export function coseKeyToPublicKey(coseBytes: Buffer): { keyObject: crypto.KeyObject; alg: number } {
  const { value: map } = decodeCbor(coseBytes);
  if (!(map instanceof Map)) throw new Error("Invalid COSE key");
  const kty = map.get(1);
  const alg = map.get(3);

  // EC2 P-256 (kty=2, alg=-7, crv=1)
  if (kty === 2 && alg === -7 && map.get(-1) === 1) {
    const x: Buffer = map.get(-2);
    const y: Buffer = map.get(-3);
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) {
      throw new Error("Invalid EC2 P-256 coordinates");
    }
    const jwk = { kty: "EC", crv: "P-256", x: x.toString("base64url"), y: y.toString("base64url") };
    return { keyObject: crypto.createPublicKey({ key: jwk, format: "jwk" }), alg };
  }
  // OKP Ed25519 (kty=1, alg=-8, crv=6)
  if (kty === 1 && alg === -8 && map.get(-1) === 6) {
    const x: Buffer = map.get(-2);
    if (!Buffer.isBuffer(x) || x.length !== 32) throw new Error("Invalid Ed25519 key");
    const jwk = { kty: "OKP", crv: "Ed25519", x: x.toString("base64url") };
    return { keyObject: crypto.createPublicKey({ key: jwk, format: "jwk" }), alg };
  }
  // RSA RS256 (kty=3, alg=-257)
  if (kty === 3 && alg === -257) {
    const n: Buffer = map.get(-1);
    const e: Buffer = map.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e)) throw new Error("Invalid RSA COSE key");
    const jwk = { kty: "RSA", n: n.toString("base64url"), e: e.toString("base64url") };
    return { keyObject: crypto.createPublicKey({ key: jwk, format: "jwk" }), alg };
  }
  throw new Error(`Unsupported COSE key type/alg: kty=${kty}, alg=${alg}`);
}

export async function issueWebAuthnChallenge(
  database: Db,
  params: { userId: string; purpose: WebAuthnPurpose; rpId: string; origin: string; parentStepUpChallengeId?: string; ttlMs?: number }
): Promise<{ challengeId: string; challenge: string; expiresAt: Date }> {
  const challengeId = `wac_${crypto.randomBytes(12).toString("hex")}`;
  const challenge = crypto.randomBytes(32).toString("base64url");
  const now = new Date();
  const expiresAt = new Date(now.getTime() + (params.ttlMs ?? 5 * 60 * 1000));
  await database.collection("webauthn_challenges").insertOne({
    challengeId,
    userId: params.userId,
    purpose: params.purpose,
    parentStepUpChallengeId: params.parentStepUpChallengeId ?? null,
    challenge,
    rpId: params.rpId,
    origin: params.origin,
    consumedAt: null,
    createdAt: now,
    expiresAt,
  });
  return { challengeId, challenge, expiresAt };
}

async function consumeChallenge(
  database: Db,
  params: { challengeId: string; userId: string; purpose: WebAuthnPurpose; expectedParentStepUpChallengeId?: string }
) {
  const now = new Date();
  const filter: Record<string, any> = {
    challengeId: params.challengeId,
    userId: params.userId,
    purpose: params.purpose,
    consumedAt: null,
    expiresAt: { $gt: now },
  };
  if (params.expectedParentStepUpChallengeId !== undefined) {
    filter.parentStepUpChallengeId = params.expectedParentStepUpChallengeId;
  }
  const doc = await database.collection("webauthn_challenges").findOneAndUpdate(
    filter,
    { $set: { consumedAt: now } },
    { returnDocument: "before" }
  );
  if (!doc) throw new Error("Invalid, expired, or already consumed WebAuthn challenge");
  return doc;
}

function verifyClientDataAndRpId(
  clientDataJSONB64: string,
  expectedType: "webauthn.create" | "webauthn.get",
  expectedChallenge: string,
  expectedOrigin: string,
  authData: Buffer,
  expectedRpId: string,
  requireUserVerification = false
): { flags: number; signCount: number } {
  const clientData = JSON.parse(Buffer.from(clientDataJSONB64, "base64url").toString("utf8"));
  if (clientData.type !== expectedType) throw new Error(`Unexpected clientData.type: ${clientData.type}`);
  if (clientData.challenge !== expectedChallenge) throw new Error("WebAuthn challenge mismatch");
  if (clientData.origin !== expectedOrigin) throw new Error("WebAuthn origin mismatch");
  if (clientData.crossOrigin === true) throw new Error("Cross-origin WebAuthn ceremonies are not permitted");
  if (authData.length < 37) throw new Error("Malformed authenticatorData");

  const rpIdHash = authData.subarray(0, 32);
  const expectedRpIdHash = crypto.createHash("sha256").update(expectedRpId).digest();
  if (!crypto.timingSafeEqual(rpIdHash, expectedRpIdHash)) {
    throw new Error("WebAuthn RP ID hash mismatch");
  }
  const flags = authData[32];
  if ((flags & 0x01) === 0) throw new Error("WebAuthn User Presence (UP) flag not set");
  if (requireUserVerification && (flags & 0x04) === 0) {
    throw new Error("WebAuthn User Verification (UV) flag required but not set");
  }
  const signCount = authData.readUInt32BE(33);
  return { flags, signCount };
}

export async function verifyWebAuthnRegistration(
  database: Db,
  params: {
    userId: string;
    challengeId: string;
    clientDataJSON: string;
    attestationObject: string;
    deviceName?: string;
    requireUserVerification?: boolean;
  }
): Promise<{ credentialId: string; backupEligible: boolean; backupState: boolean; isSyncedPasskey: boolean }> {
  const ch = await consumeChallenge(database, {
    challengeId: params.challengeId,
    userId: params.userId,
    purpose: "register",
  });
  const attBuf = Buffer.from(params.attestationObject, "base64url");
  const { value: attMap } = decodeCbor(attBuf);
  if (!(attMap instanceof Map)) throw new Error("Invalid attestationObject");
  const fmt = attMap.get("fmt");
  if (typeof fmt !== "string" || !["none", "packed", "fido-u2f", "android-key", "tpm", "apple"].includes(fmt)) {
    throw new Error(`Unsupported WebAuthn attestation format: ${String(fmt)}`);
  }
  if (fmt !== "none" && !(attMap.get("attStmt") instanceof Map)) {
    throw new Error("Missing or invalid WebAuthn attestation statement");
  }
  const authData: Buffer = attMap.get("authData");
  if (!Buffer.isBuffer(authData) || authData.length < 55) throw new Error("Missing attestedCredentialData");

  const { flags, signCount } = verifyClientDataAndRpId(
    params.clientDataJSON,
    "webauthn.create",
    ch.challenge,
    ch.origin,
    authData,
    ch.rpId,
    params.requireUserVerification === true
  );
  if ((flags & 0x40) === 0) throw new Error("Attested credential data flag (AT) not set");

  const credIdLen = authData.readUInt16BE(53);
  const credIdEnd = 55 + credIdLen;
  if (authData.length <= credIdEnd) throw new Error("Truncated credentialId");
  const credentialId = authData.subarray(55, credIdEnd).toString("base64url");
  const existingCred = await database.collection("webauthn_credentials").findOne({ credentialId }, { projection: { _id: 1 } });
  if (existingCred) throw new Error("WebAuthn credentialId is already registered");
  const cosePublicKey = authData.subarray(credIdEnd);
  const { alg } = coseKeyToPublicKey(cosePublicKey);

  // BE (0x08) = Backup Eligibility (immutable after registration); BS (0x10) = Backup State.
  // Never treat backup-eligible/synced passkeys as unique physical-device identifiers.
  const backupEligible = (flags & 0x08) !== 0;
  const backupState = (flags & 0x10) !== 0;
  if (backupState && !backupEligible) throw new Error("Invalid WebAuthn flags: BS set without BE");
  const isSyncedPasskey = backupEligible && backupState;

  await database.collection("webauthn_credentials").insertOne({
    credentialId,
    userId: params.userId,
    rpId: ch.rpId,
    alg,
    cosePublicKeyB64: cosePublicKey.toString("base64url"),
    signCount,
    backupEligible,
    backupState,
    isSyncedPasskey,
    deviceName: (params.deviceName || "Trusted Passkey").slice(0, 80),
    status: "active",
    createdAt: new Date(),
    lastUsedAt: new Date(),
    revokedAt: null,
  });

  return { credentialId, backupEligible, backupState, isSyncedPasskey };
}

export async function verifyWebAuthnAssertion(
  database: Db,
  params: {
    userId: string;
    challengeId: string;
    purpose: "authenticate" | "step_up";
    expectedParentStepUpChallengeId?: string;
    credentialId: string;
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    requireUserVerification?: boolean;
  }
): Promise<{ credentialId: string; signCount: number }> {
  const ch = await consumeChallenge(database, {
    challengeId: params.challengeId,
    userId: params.userId,
    purpose: params.purpose,
    expectedParentStepUpChallengeId: params.expectedParentStepUpChallengeId,
  });

  const cred = await database.collection("webauthn_credentials").findOne({
    credentialId: params.credentialId,
    userId: params.userId,
    status: "active",
  });
  if (!cred) throw new Error("WebAuthn credential not found, revoked, or owned by another account");

  const authData = Buffer.from(params.authenticatorData, "base64url");
  const { flags, signCount } = verifyClientDataAndRpId(
    params.clientDataJSON,
    "webauthn.get",
    ch.challenge,
    ch.origin,
    authData,
    ch.rpId,
    params.requireUserVerification === true
  );
  const backupEligible = (flags & 0x08) !== 0;
  const backupState = (flags & 0x10) !== 0;
  if (backupState && !backupEligible) {
    throw new Error("Invalid WebAuthn flags: BS set without BE");
  }
  if (typeof cred.backupEligible === "boolean" && backupEligible !== cred.backupEligible) {
    throw new Error("WebAuthn backup eligibility (BE) changed after registration");
  }

  // Replay protection: zero-counter authenticators (both stored and incoming === 0) are allowed;
  // otherwise signCount must strictly advance.
  if ((cred.signCount > 0 || signCount > 0) && signCount <= cred.signCount) {
    throw new Error("WebAuthn signature counter replay detected");
  }

  const clientDataHash = crypto.createHash("sha256").update(Buffer.from(params.clientDataJSON, "base64url")).digest();
  const signedData = Buffer.concat([authData, clientDataHash]);
  const sigBuf = Buffer.from(params.signature, "base64url");
  const { keyObject, alg } = coseKeyToPublicKey(Buffer.from(cred.cosePublicKeyB64, "base64url"));

  let ok = false;
  if (alg === -8) {
    ok = crypto.verify(null, signedData, keyObject, sigBuf);
  } else {
    ok = crypto.verify("sha256", signedData, keyObject, sigBuf);
  }
  if (!ok) throw new Error("WebAuthn assertion signature verification failed");

  // Atomic conditional counter update to prevent concurrent assertion replay across workers
  const counterFilter = signCount > 0
    ? { $or: [{ signCount: { $lt: signCount } }, { signCount: 0 }] }
    : { signCount: 0 };
  const updated = await database.collection("webauthn_credentials").findOneAndUpdate(
    { credentialId: params.credentialId, userId: params.userId, status: "active", ...counterFilter },
    { $set: { signCount, backupState, isSyncedPasskey: backupEligible && backupState, lastUsedAt: new Date() } },
    { returnDocument: "after" }
  );
  if (!updated) {
    throw new Error("WebAuthn signature counter replay detected (concurrent assertion)");
  }

  return { credentialId: params.credentialId, signCount };
}
