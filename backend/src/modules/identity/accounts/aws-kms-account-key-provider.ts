import crypto from "node:crypto";
import {
  AccountKeyAccessError,
  type AccountKeyProvider,
  type AccountKeyState,
} from "./account-key-provider";

export interface AwsKmsKeyMetadata {
  KeyId?: string;
  Arn?: string;
  KeyState?: string;
  Enabled?: boolean;
}

export interface AwsKmsClient {
  encrypt(input: {
    KeyId: string;
    Plaintext: Uint8Array;
    EncryptionContext?: Record<string, string>;
  }): Promise<{ CiphertextBlob?: Uint8Array }>;
  decrypt(input: {
    CiphertextBlob: Uint8Array;
    KeyId?: string;
    EncryptionContext?: Record<string, string>;
  }): Promise<{ Plaintext?: Uint8Array; KeyId?: string }>;
  disableKey(input: { KeyId: string }): Promise<void>;
  scheduleKeyDeletion(input: {
    KeyId: string;
    PendingWindowInDays?: number;
  }): Promise<{ KeyState?: string; DeletionDate?: Date }>;
  describeKey(input: { KeyId: string }): Promise<{ KeyMetadata?: AwsKmsKeyMetadata }>;
}

function getAwsErrorName(err: unknown): string {
  if (err && typeof err === "object" && "name" in err) {
    return String((err as { name?: unknown }).name ?? "");
  }
  return "";
}

function mapKmsState(meta?: AwsKmsKeyMetadata): AccountKeyState {
  const keyState = meta?.KeyState;
  if (keyState === "PendingDeletion") return "scheduled_destruction";
  if (keyState === "Disabled" || meta?.Enabled === false) return "denied";
  if (keyState === "Enabled") return "active";
  return "denied";
}

/**
 * AWS KMS adapter for AccountKeyProvider.
 * Binds each wrap/unwrap to accountId via KMS EncryptionContext and fails closed on any outage or mismatch.
 */
export class AwsKmsAccountKeyProvider implements AccountKeyProvider {
  private readonly client: AwsKmsClient;
  private readonly resolveAccountKeyRef: (accountId: string) => Promise<string> | string;
  private readonly verifyExclusiveOwnership?: (accountId: string, keyRef: string) => Promise<boolean> | boolean;
  private readonly disallowedSharedKeyRefs: Set<string>;
  private readonly pendingWindowInDays: number;
  private seqCounter = 0;

  constructor(options: {
    client: AwsKmsClient;
    resolveAccountKeyRef: (accountId: string) => Promise<string> | string;
    verifyExclusiveOwnership?: (accountId: string, keyRef: string) => Promise<boolean> | boolean;
    disallowedSharedKeyRefs?: string[];
    pendingWindowInDays?: number;
  }) {
    this.client = options.client;
    this.resolveAccountKeyRef = options.resolveAccountKeyRef;
    this.verifyExclusiveOwnership = options.verifyExclusiveOwnership;
    this.disallowedSharedKeyRefs = new Set((options.disallowedSharedKeyRefs || []).filter(Boolean));
    this.pendingWindowInDays = options.pendingWindowInDays ?? 7;
  }

  private async assertAccountOwnsKeyRef(accountId: string, keyRef: string): Promise<void> {
    if (this.disallowedSharedKeyRefs.has(keyRef)) {
      throw new AccountKeyAccessError("cross_account_denied", "Shared key reference is not permitted for per-account ownership");
    }
    let expectedRef: string;
    try {
      expectedRef = await this.resolveAccountKeyRef(accountId);
    } catch {
      throw new AccountKeyAccessError("key_not_found", "Account key reference not found");
    }
    if (!expectedRef || expectedRef !== keyRef) {
      throw new AccountKeyAccessError("cross_account_denied", "Account does not own this key");
    }
    if (this.disallowedSharedKeyRefs.has(expectedRef)) {
      throw new AccountKeyAccessError("cross_account_denied", "Shared key reference is not permitted for per-account ownership");
    }
  }

  private async assertExclusiveOwnershipForDestruction(accountId: string, keyRef: string): Promise<void> {
    await this.assertAccountOwnsKeyRef(accountId, keyRef);
    if (this.verifyExclusiveOwnership) {
      const exclusive = await this.verifyExclusiveOwnership(accountId, keyRef);
      if (!exclusive) {
        throw new AccountKeyAccessError("cross_account_denied", "Destructive operation blocked: key is shared or ambiguously owned");
      }
    }
    try {
      const probeRef = await this.resolveAccountKeyRef(`__swyra_shared_key_probe_${accountId}`);
      if (probeRef && probeRef === keyRef) {
        throw new AccountKeyAccessError("cross_account_denied", "Destructive operation blocked: key resolver is shared across accounts");
      }
    } catch (err) {
      if (err instanceof AccountKeyAccessError && err.code === "cross_account_denied") {
        throw err;
      }
    }
  }

  private async classifyInvalidState(keyRef: string): Promise<AccountKeyAccessError> {
    try {
      const desc = await this.client.describeKey({ KeyId: keyRef });
      if (desc.KeyMetadata?.KeyState === "PendingDeletion") {
        return new AccountKeyAccessError("key_scheduled_destruction", "Key is scheduled for destruction");
      }
      return new AccountKeyAccessError("key_denied", "Key is not usable in its current state");
    } catch (descErr) {
      if (getAwsErrorName(descErr) === "NotFoundException") {
        return new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
      }
      return new AccountKeyAccessError("provider_outage", "Key provider unavailable");
    }
  }

  async wrapDataKey(
    accountId: string,
    plaintextKey: Buffer
  ): Promise<{ keyRef: string; wrappedKey: string; state: AccountKeyState }> {
    let keyRef = "";
    try {
      keyRef = await this.resolveAccountKeyRef(accountId);
    } catch {
      keyRef = "";
    }
    if (!keyRef || this.disallowedSharedKeyRefs.has(keyRef)) {
      throw new AccountKeyAccessError(
        keyRef ? "cross_account_denied" : "key_not_found",
        keyRef ? "Shared key reference is not permitted for per-account ownership" : "Account key reference not found",
      );
    }
    try {
      const res = await this.client.encrypt({
        KeyId: keyRef,
        Plaintext: plaintextKey,
        EncryptionContext: { swyra_account_id: accountId },
      });
      if (!res.CiphertextBlob) {
        throw new AccountKeyAccessError("provider_outage", "KMS encrypt returned empty ciphertext");
      }
      return {
        keyRef,
        wrappedKey: Buffer.from(res.CiphertextBlob).toString("base64"),
        state: "active",
      };
    } catch (err) {
      if (err instanceof AccountKeyAccessError) throw err;
      const name = getAwsErrorName(err);
      if (name === "DisabledException") {
        throw new AccountKeyAccessError("key_denied", "Key access is denied");
      }
      if (name === "KMSInvalidStateException") {
        throw await this.classifyInvalidState(keyRef);
      }
      if (name === "NotFoundException") {
        throw new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
      }
      throw new AccountKeyAccessError("provider_outage", "Key provider unavailable");
    }
  }

  async unwrapDataKey(
    accountId: string,
    keyRef: string,
    wrappedKey: string
  ): Promise<Buffer> {
    await this.assertAccountOwnsKeyRef(accountId, keyRef);
    try {
      const res = await this.client.decrypt({
        CiphertextBlob: Buffer.from(wrappedKey, "base64"),
        KeyId: keyRef,
        EncryptionContext: { swyra_account_id: accountId },
      });
      if (!res.Plaintext) {
        throw new AccountKeyAccessError("provider_outage", "KMS decrypt returned empty plaintext");
      }
      return Buffer.from(res.Plaintext);
    } catch (err) {
      if (err instanceof AccountKeyAccessError) throw err;
      const name = getAwsErrorName(err);
      if (name === "IncorrectKeyException" || name === "InvalidCiphertextException") {
        throw new AccountKeyAccessError("cross_account_denied", "Account does not own this ciphertext");
      }
      if (name === "DisabledException") {
        throw new AccountKeyAccessError("key_denied", "Key access is denied");
      }
      if (name === "KMSInvalidStateException") {
        throw await this.classifyInvalidState(keyRef);
      }
      if (name === "NotFoundException") {
        throw new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
      }
      throw new AccountKeyAccessError("provider_outage", "Key provider unavailable");
    }
  }

  async denyAccess(
    accountId: string,
    keyRef: string,
    _reason: string
  ): Promise<{ state: "denied"; monotonicSeq: number }> {
    await this.assertExclusiveOwnershipForDestruction(accountId, keyRef);
    const current = await this.getKeyState(accountId, keyRef);
    if (current.state === "scheduled_destruction" || current.state === "destroyed") {
      throw new AccountKeyAccessError(
        current.state === "destroyed" ? "key_destroyed" : "key_scheduled_destruction",
        "Cannot downgrade destruction state to temporary denial"
      );
    }
    try {
      await this.client.disableKey({ KeyId: keyRef });
      return { state: "denied", monotonicSeq: ++this.seqCounter };
    } catch (err) {
      const name = getAwsErrorName(err);
      if (name === "KMSInvalidStateException") {
        throw await this.classifyInvalidState(keyRef);
      }
      if (name === "NotFoundException") {
        throw new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
      }
      throw new AccountKeyAccessError("provider_outage", "Key provider unavailable");
    }
  }

  async scheduleDestruction(
    accountId: string,
    keyRef: string
  ): Promise<{ state: "scheduled_destruction" | "destroyed"; idempotent: boolean }> {
    await this.assertExclusiveOwnershipForDestruction(accountId, keyRef);
    const current = await this.getKeyState(accountId, keyRef);
    if (current.state === "destroyed") {
      return { state: "destroyed", idempotent: true };
    }
    if (current.state === "scheduled_destruction") {
      return { state: "scheduled_destruction", idempotent: true };
    }
    try {
      await this.client.scheduleKeyDeletion({
        KeyId: keyRef,
        PendingWindowInDays: this.pendingWindowInDays,
      });
      this.seqCounter += 1;
      return { state: "scheduled_destruction", idempotent: false };
    } catch (err) {
      const name = getAwsErrorName(err);
      if (name === "KMSInvalidStateException") {
        const after = await this.getKeyState(accountId, keyRef);
        if (after.state === "scheduled_destruction") {
          return { state: "scheduled_destruction", idempotent: true };
        }
      }
      if (name === "NotFoundException") {
        return { state: "destroyed", idempotent: true };
      }
      throw new AccountKeyAccessError("provider_outage", "Key provider unavailable");
    }
  }

  async getKeyState(
    accountId: string,
    keyRef: string
  ): Promise<{ state: AccountKeyState; monotonicSeq: number }> {
    await this.assertAccountOwnsKeyRef(accountId, keyRef);
    try {
      const desc = await this.client.describeKey({ KeyId: keyRef });
      return { state: mapKmsState(desc.KeyMetadata), monotonicSeq: ++this.seqCounter };
    } catch (err) {
      if (getAwsErrorName(err) === "NotFoundException") {
        return { state: "destroyed", monotonicSeq: ++this.seqCounter };
      }
      throw new AccountKeyAccessError("provider_outage", "Key provider unavailable");
    }
  }
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

/**
 * Lightweight native-fetch + AWS SigV4 KMS HTTP client (zero @aws-sdk/client-kms dependency).
 */
export function createAwsKmsHttpClient(opts?: { region?: string; endpoint?: string }): AwsKmsClient {
  const region = opts?.region || process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || "ap-south-1";
  const endpoint = (opts?.endpoint || `https://kms.${region}.amazonaws.com`).replace(/\/+$/, "");

  async function callKms(target: string, bodyObj: Record<string, unknown>): Promise<any> {
    const accessKeyId = process.env.AWS_ACCESS_KEY_ID || "";
    const secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY || "";
    const sessionToken = process.env.AWS_SESSION_TOKEN || "";
    if (!accessKeyId || !secretAccessKey) {
      throw Object.assign(new Error("AWS credentials missing for KMS"), { name: "CredentialsProviderError" });
    }

    const parsed = new URL(endpoint);
    const body = JSON.stringify(bodyObj);
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = amzDate.slice(0, 8);
    const amzTarget = `TrentService.${target}`;

    const canonicalHeaders =
      `content-type:application/x-amz-json-1.1\n` +
      `host:${parsed.host}\n` +
      `x-amz-date:${amzDate}\n` +
      (sessionToken ? `x-amz-security-token:${sessionToken}\n` : "") +
      `x-amz-target:${amzTarget}\n`;
    const signedHeaders = sessionToken
      ? "content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
      : "content-type;host;x-amz-date;x-amz-target";
    const canonicalRequest = `POST\n/\n\n${canonicalHeaders}\n${signedHeaders}\n${sha256Hex(body)}`;
    const credentialScope = `${dateStamp}/${region}/kms/aws4_request`;
    const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${credentialScope}\n${sha256Hex(canonicalRequest)}`;
    const kSigning = hmacSha256(hmacSha256(hmacSha256(hmacSha256(`AWS4${secretAccessKey}`, dateStamp), region), "kms"), "aws4_request");
    const signature = crypto.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

    const res = await fetch(`${endpoint}/`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Date": amzDate,
        "X-Amz-Target": amzTarget,
        ...(sessionToken ? { "X-Amz-Security-Token": sessionToken } : {}),
        Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
      },
      body,
      signal: AbortSignal.timeout(2000),
    });

    const json = (await res.json().catch(() => ({}))) as any;
    if (!res.ok) {
      const errType = String(json?.__type || "").split("#").pop() || `Http${res.status}`;
      throw Object.assign(new Error(json?.message || errType), { name: errType });
    }
    return json;
  }

  return {
    async encrypt(input) {
      const json = await callKms("Encrypt", {
        KeyId: input.KeyId,
        Plaintext: Buffer.from(input.Plaintext).toString("base64"),
        ...(input.EncryptionContext ? { EncryptionContext: input.EncryptionContext } : {}),
      });
      return { CiphertextBlob: json.CiphertextBlob ? Buffer.from(json.CiphertextBlob, "base64") : undefined };
    },
    async decrypt(input) {
      const json = await callKms("Decrypt", {
        CiphertextBlob: Buffer.from(input.CiphertextBlob).toString("base64"),
        ...(input.KeyId ? { KeyId: input.KeyId } : {}),
        ...(input.EncryptionContext ? { EncryptionContext: input.EncryptionContext } : {}),
      });
      return { Plaintext: json.Plaintext ? Buffer.from(json.Plaintext, "base64") : undefined, KeyId: json.KeyId };
    },
    async disableKey(input) {
      await callKms("DisableKey", { KeyId: input.KeyId });
    },
    async scheduleKeyDeletion(input) {
      const json = await callKms("ScheduleKeyDeletion", { KeyId: input.KeyId, PendingWindowInDays: input.PendingWindowInDays ?? 7 });
      return { KeyState: json.KeyState };
    },
    async describeKey(input) {
      const json = await callKms("DescribeKey", { KeyId: input.KeyId });
      return { KeyMetadata: json.KeyMetadata };
    },
  };
}

/**
 * Durable MongoDB per-account AWS KMS key-ownership store backed by unique accountId and keyRef indexes.
 */
export function createMongoAwsKmsKeyStore(database: any): {
  resolveAccountKeyRef: (accountId: string) => Promise<string>;
  verifyExclusiveOwnership: (accountId: string, keyRef: string) => Promise<boolean>;
  bindAccountKey: (accountId: string, keyRef: string) => Promise<void>;
} {
  return {
    async resolveAccountKeyRef(accountId: string): Promise<string> {
      const { ensureIdentityCollectionIndexes } = await import("../../../infrastructure/database/indexes");
      await ensureIdentityCollectionIndexes(database);
      const doc = await database.collection("account_key_bindings").findOne({
        accountId,
        ownership: "exclusive",
        status: { $ne: "released" },
      });
      if (!doc || typeof doc.keyRef !== "string" || !doc.keyRef) {
        throw new AccountKeyAccessError("key_not_found", "No exclusive AWS KMS key binding found for account");
      }
      return doc.keyRef;
    },
    async verifyExclusiveOwnership(accountId: string, keyRef: string): Promise<boolean> {
      const { ensureIdentityCollectionIndexes } = await import("../../../infrastructure/database/indexes");
      await ensureIdentityCollectionIndexes(database);
      const docs = await database.collection("account_key_bindings").find({ keyRef }).limit(2).toArray();
      return docs.length === 1 && docs[0].accountId === accountId && docs[0].ownership === "exclusive";
    },
    async bindAccountKey(accountId: string, keyRef: string): Promise<void> {
      const { ensureIdentityCollectionIndexes } = await import("../../../infrastructure/database/indexes");
      await ensureIdentityCollectionIndexes(database);
      await database.collection("account_key_bindings").insertOne({
        accountId,
        keyRef,
        ownership: "exclusive",
        status: "active",
        createdAt: new Date(),
      });
    },
  };
}
