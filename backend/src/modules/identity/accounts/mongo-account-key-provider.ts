import crypto from "node:crypto";
import {
  AccountKeyAccessError,
  type AccountKeyProvider,
  type AccountKeyState,
} from "./account-key-provider";

const KEY_REF_PREFIX = "builtin:v1:";
const COLLECTION_NAME = "account_keys";

export interface AccountKeyRecord {
  _id: string;
  accountId: string;
  keyRef: string;
  state: AccountKeyState;
  kekVersion: number;
  wrappedKeks?: Record<string, string>;
  monotonicSeq: number;
  denyReason?: string;
  createdAt: Date;
  updatedAt: Date;
  destroyedAt?: Date;
}

export interface AccountKeyCollectionLike {
  findOne(filter: Record<string, unknown>): Promise<AccountKeyRecord | null>;
  insertOne(doc: AccountKeyRecord): Promise<unknown>;
  findOneAndUpdate(
    filter: Record<string, unknown>,
    update: Record<string, unknown>,
    options?: Record<string, unknown>,
  ): Promise<any>;
}

function keyNameForAccount(accountId: string): string {
  return crypto.createHash("sha256").update(accountId, "utf8").digest("hex").slice(0, 32);
}

function parseKeyRef(keyRef: string): string {
  if (!keyRef || !keyRef.startsWith(KEY_REF_PREFIX)) {
    throw new AccountKeyAccessError("key_not_found", "Malformed built-in key reference");
  }
  const name = keyRef.slice(KEY_REF_PREFIX.length).trim();
  if (!/^[a-f0-9]{32}$/.test(name)) {
    throw new AccountKeyAccessError("key_not_found", "Invalid built-in key reference");
  }
  return name;
}

function deriveMasterKey(secret: string): Buffer {
  if (!secret || secret.trim().length < 32) {
    throw new AccountKeyAccessError(
      "provider_outage",
      "ACCOUNT_KEY_MASTER_SECRET must be at least 32 characters for built-in key provider",
    );
  }
  return Buffer.from(
    crypto.hkdfSync("sha256", Buffer.from(secret, "utf8"), Buffer.from("swyra-auth", "utf8"), Buffer.from("swyra-builtin-kek-v1", "utf8"), 32),
  );
}

function gcmEncrypt(key: Buffer, plaintext: Buffer, aad: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("base64url")}:${tag.toString("base64url")}:${ct.toString("base64url")}`;
}

function gcmDecrypt(key: Buffer, envelope: string, aad: string, onAuthError: () => never): Buffer {
  const parts = envelope.split(":");
  if (parts.length !== 3) onAuthError();
  const [ivB64, tagB64, ctB64] = parts;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB64, "base64url"));
    decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(Buffer.from(tagB64, "base64url"));
    return Buffer.concat([decipher.update(Buffer.from(ctB64, "base64url")), decipher.final()]);
  } catch {
    return onAuthError();
  }
}

function unwrapFindResult(res: any): AccountKeyRecord | null {
  if (!res) return null;
  if (res.value !== undefined) return res.value;
  return res as AccountKeyRecord;
}

/**
 * Built-in persistent AccountKeyProvider backed by MongoDB and Node.js crypto.
 * Uses HKDF-derived master key to wrap independent per-account AES-256-GCM KEKs
 * with versioned rotation, atomic lifecycle fences, and stateless multi-instance safety.
 */
export class MongoAccountKeyProvider implements AccountKeyProvider {
  private readonly masterKey: Buffer;
  private readonly collection: AccountKeyCollectionLike;

  constructor(opts: { masterSecret: string; database?: any; collection?: AccountKeyCollectionLike }) {
    this.masterKey = deriveMasterKey(opts.masterSecret);
    if (opts.collection) {
      this.collection = opts.collection;
    } else if (opts.database?.collection) {
      this.collection = opts.database.collection(COLLECTION_NAME);
    } else {
      throw new AccountKeyAccessError("provider_outage", "Built-in key provider requires a MongoDB database handle");
    }
  }

  private assertOwnsKeyRef(accountId: string, keyRef: string): string {
    const parsed = parseKeyRef(keyRef);
    const expected = keyNameForAccount(accountId);
    if (parsed !== expected) {
      throw new AccountKeyAccessError("cross_account_denied", "Account does not own this key");
    }
    return parsed;
  }

  private assertUsableState(state: AccountKeyState): void {
    if (state === "denied") throw new AccountKeyAccessError("key_denied", "Key access is denied");
    if (state === "scheduled_destruction") throw new AccountKeyAccessError("key_scheduled_destruction", "Key is scheduled for destruction");
    if (state === "destroyed") throw new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
  }

  private wrapKek(accountId: string, keyRef: string, version: number, kek: Buffer): string {
    return gcmEncrypt(this.masterKey, kek, `swyra_account_id:${accountId}|key_ref:${keyRef}|kek_v:${version}`);
  }

  private unwrapKek(accountId: string, keyRef: string, version: number, wrappedKek: string): Buffer {
    return gcmDecrypt(
      this.masterKey,
      wrappedKek,
      `swyra_account_id:${accountId}|key_ref:${keyRef}|kek_v:${version}`,
      () => {
        throw new AccountKeyAccessError("provider_outage", "Failed to unwrap account key (master key mismatch or corrupted record)");
      },
    );
  }

  private async getOrCreateActiveRecord(accountId: string): Promise<AccountKeyRecord> {
    const keyName = keyNameForAccount(accountId);
    const keyRef = `${KEY_REF_PREFIX}${keyName}`;
    const existing = await this.collection.findOne({ _id: keyName });
    if (existing) {
      this.assertUsableState(existing.state);
      return existing;
    }

    const now = new Date();
    const kek = crypto.randomBytes(32);
    let wrapped: string;
    try {
      wrapped = this.wrapKek(accountId, keyRef, 1, kek);
    } finally {
      kek.fill(0);
    }

    const doc: AccountKeyRecord = {
      _id: keyName,
      accountId,
      keyRef,
      state: "active",
      kekVersion: 1,
      wrappedKeks: { "1": wrapped },
      monotonicSeq: 1,
      createdAt: now,
      updatedAt: now,
    };

    try {
      await this.collection.insertOne(doc);
      return doc;
    } catch (err: any) {
      if (err?.code !== 11000) {
        throw new AccountKeyAccessError("provider_outage", "Built-in key store unavailable");
      }
      const raced = await this.collection.findOne({ _id: keyName });
      if (!raced) {
        throw new AccountKeyAccessError("provider_outage", "Concurrent key provisioning conflict");
      }
      this.assertUsableState(raced.state);
      return raced;
    }
  }

  async wrapDataKey(
    accountId: string,
    plaintextKey: Buffer,
  ): Promise<{ keyRef: string; wrappedKey: string; state: AccountKeyState }> {
    const rec = await this.getOrCreateActiveRecord(accountId);
    const version = rec.kekVersion;
    const wrappedKek = rec.wrappedKeks?.[String(version)];
    if (!wrappedKek) {
      throw new AccountKeyAccessError("key_destroyed", "Account key material is missing or destroyed");
    }

    const kek = this.unwrapKek(accountId, rec.keyRef, version, wrappedKek);
    let sealed: string;
    try {
      sealed = gcmEncrypt(kek, plaintextKey, `swyra_account_id:${accountId}|key_ref:${rec.keyRef}`);
    } finally {
      kek.fill(0);
    }

    // Re-check lifecycle state to prevent returning wrapped material after a concurrent revoke/destroy.
    const post = await this.collection.findOne({ _id: rec._id });
    if (!post) throw new AccountKeyAccessError("key_not_found", "Key record disappeared during wrap");
    this.assertUsableState(post.state);

    return {
      keyRef: rec.keyRef,
      wrappedKey: `v${version}:${sealed}`,
      state: "active",
    };
  }

  async unwrapDataKey(accountId: string, keyRef: string, wrappedKey: string): Promise<Buffer> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    const rec = await this.collection.findOne({ _id: keyName });
    if (!rec) throw new AccountKeyAccessError("key_not_found", "Key not found");
    this.assertUsableState(rec.state);

    const sep = wrappedKey.indexOf(":");
    if (sep <= 1 || !wrappedKey.startsWith("v")) {
      throw new AccountKeyAccessError("cross_account_denied", "Malformed wrapped data key");
    }
    const version = Number(wrappedKey.slice(1, sep));
    if (!Number.isInteger(version) || version <= 0) {
      throw new AccountKeyAccessError("cross_account_denied", "Invalid wrapped data key version");
    }
    const wrappedKek = rec.wrappedKeks?.[String(version)];
    if (!wrappedKek) {
      throw new AccountKeyAccessError("key_destroyed", "Key version has been destroyed or is unavailable");
    }

    const kek = this.unwrapKek(accountId, keyRef, version, wrappedKek);
    let plaintext: Buffer;
    try {
      plaintext = gcmDecrypt(
        kek,
        wrappedKey.slice(sep + 1),
        `swyra_account_id:${accountId}|key_ref:${keyRef}`,
        () => {
          throw new AccountKeyAccessError("cross_account_denied", "Account does not own this ciphertext");
        },
      );
    } finally {
      kek.fill(0);
    }

    const post = await this.collection.findOne({ _id: keyName });
    if (!post) throw new AccountKeyAccessError("key_destroyed", "Key was destroyed during unwrap");
    this.assertUsableState(post.state);
    return plaintext;
  }

  async rotateKey(accountId: string, keyRef: string): Promise<{ keyRef: string; latestVersion: number }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    const current = await this.collection.findOne({ _id: keyName });
    if (!current) throw new AccountKeyAccessError("key_not_found", "Key not found");
    this.assertUsableState(current.state);

    const nextVersion = current.kekVersion + 1;
    const newKek = crypto.randomBytes(32);
    let wrapped: string;
    try {
      wrapped = this.wrapKek(accountId, keyRef, nextVersion, newKek);
    } finally {
      newKek.fill(0);
    }

    const updated = unwrapFindResult(
      await this.collection.findOneAndUpdate(
        { _id: keyName, state: "active", kekVersion: current.kekVersion },
        {
          $set: {
            kekVersion: nextVersion,
            [`wrappedKeks.${nextVersion}`]: wrapped,
            updatedAt: new Date(),
          },
          $inc: { monotonicSeq: 1 },
        },
        { returnDocument: "after" },
      ),
    );
    if (!updated) {
      throw new AccountKeyAccessError("provider_outage", "Concurrent key state or rotation conflict");
    }
    return { keyRef, latestVersion: updated.kekVersion };
  }

  async denyAccess(
    accountId: string,
    keyRef: string,
    reason: string,
  ): Promise<{ state: "denied"; monotonicSeq: number }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    const updated = unwrapFindResult(
      await this.collection.findOneAndUpdate(
        { _id: keyName, state: { $in: ["active", "denied"] } },
        { $set: { state: "denied", denyReason: reason, updatedAt: new Date() }, $inc: { monotonicSeq: 1 } },
        { returnDocument: "after" },
      ),
    );
    if (updated) return { state: "denied", monotonicSeq: updated.monotonicSeq };

    const latest = await this.collection.findOne({ _id: keyName });
    if (!latest) throw new AccountKeyAccessError("key_not_found", "Key not found");
    this.assertUsableState(latest.state);
    throw new AccountKeyAccessError("provider_outage", "Concurrent key-state conflict during denyAccess");
  }

  async scheduleDestruction(
    accountId: string,
    keyRef: string,
  ): Promise<{ state: "scheduled_destruction" | "destroyed"; idempotent: boolean }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    const existing = await this.collection.findOne({ _id: keyName });
    if (!existing) throw new AccountKeyAccessError("key_not_found", "Key not found");
    if (existing.state === "destroyed") return { state: "destroyed", idempotent: true };

    const now = new Date();
    const updated = unwrapFindResult(
      await this.collection.findOneAndUpdate(
        { _id: keyName, state: { $ne: "destroyed" } },
        {
          $set: { state: "destroyed", destroyedAt: now, updatedAt: now },
          $unset: { wrappedKeks: "" },
          $inc: { monotonicSeq: 1 },
        },
        { returnDocument: "after" },
      ),
    );
    if (!updated) {
      const latest = await this.collection.findOne({ _id: keyName });
      if (latest?.state === "destroyed") return { state: "destroyed", idempotent: true };
      throw new AccountKeyAccessError("provider_outage", "Failed to finalize key destruction");
    }
    return { state: "destroyed", idempotent: false };
  }

  async getKeyState(accountId: string, keyRef: string): Promise<{ state: AccountKeyState; monotonicSeq: number }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    const rec = await this.collection.findOne({ _id: keyName });
    if (!rec) throw new AccountKeyAccessError("key_not_found", "Key not found");
    return { state: rec.state, monotonicSeq: rec.monotonicSeq };
  }
}
