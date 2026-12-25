import crypto from "node:crypto";
import {
  AccountKeyAccessError,
  type AccountKeyProvider,
  type AccountKeyState,
} from "./account-key-provider";

const KEY_REF_PREFIX = "openbao:v1:";
const REQUEST_TIMEOUT_MS = 2000;

export interface OpenBaoProviderOptions {
  address: string;
  token: string;
  transitMount?: string;
  kvMount?: string;
  namespace?: string;
  timeoutMs?: number;
}

function keyNameForAccount(accountId: string): string {
  const digest = crypto.createHash("sha256").update(accountId, "utf8").digest("hex").slice(0, 32);
  return `swyra-acct-${digest}`;
}

function parseKeyRef(keyRef: string): string {
  if (!keyRef || !keyRef.startsWith(KEY_REF_PREFIX)) {
    throw new AccountKeyAccessError("key_not_found", "Malformed OpenBao key reference");
  }
  const name = keyRef.slice(KEY_REF_PREFIX.length).trim();
  if (!/^[a-zA-Z0-9_-]+$/.test(name)) {
    throw new AccountKeyAccessError("key_not_found", "Invalid OpenBao key reference");
  }
  return name;
}

function accountAadBase64(accountId: string): string {
  return Buffer.from(`swyra_account_id:${accountId}`, "utf8").toString("base64");
}

function isValidKeyState(val: unknown): val is AccountKeyState {
  return val === "active" || val === "denied" || val === "scheduled_destruction" || val === "destroyed";
}

/**
 * Self-hosted production AccountKeyProvider backed by OpenBao Transit + KV v2.
 * Uses native fetch with bounded timeouts, per-account Transit keys (aes256-gcm96),
 * associated_data account binding, atomic KV compare-and-set state transitions,
 * pre-decryption denial enforcement, key rotation, and fail-closed outage handling.
 */
export class OpenBaoAccountKeyProvider implements AccountKeyProvider {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly transitMount: string;
  private readonly kvMount: string;
  private readonly namespace?: string;
  private readonly timeoutMs: number;

  constructor(options: OpenBaoProviderOptions) {
    this.baseUrl = options.address.replace(/\/+$/, "");
    this.token = options.token;
    this.transitMount = (options.transitMount || "transit").replace(/^\/+|\/+$/g, "");
    this.kvMount = (options.kvMount || "secret").replace(/^\/+|\/+$/g, "");
    this.namespace = options.namespace?.trim() || undefined;
    this.timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  }

  private async request(
    method: string,
    apiPath: string,
    body?: Record<string, unknown>,
  ): Promise<{ status: number; json: any }> {
    const headers: Record<string, string> = {
      "X-Vault-Token": this.token,
      "Content-Type": "application/json",
    };
    if (this.namespace) {
      headers["X-Vault-Namespace"] = this.namespace;
    }

    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}/v1/${apiPath.replace(/^\/+/, "")}`, {
        method,
        headers,
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      throw new AccountKeyAccessError("provider_outage", "OpenBao key provider unavailable");
    }

    if (res.status === 503) {
      const errBody = await res.json().catch(() => ({}));
      const errs = Array.isArray(errBody?.errors) ? errBody.errors.join(" ") : "";
      if (/sealed/i.test(errs)) {
        throw new AccountKeyAccessError("provider_outage", "OpenBao key provider is sealed (HTTP 503)");
      }
      throw new AccountKeyAccessError("provider_outage", "OpenBao key provider unavailable (HTTP 503)");
    }
    if (res.status >= 500 || res.status === 429) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao HTTP ${res.status}`);
    }
    if (res.status === 401 || res.status === 403) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao unauthorized (HTTP ${res.status})`);
    }

    const json = await res.json().catch(() => ({}));
    return { status: res.status, json };
  }

  private assertOwnsKeyRef(accountId: string, keyRef: string): string {
    const parsedName = parseKeyRef(keyRef);
    const expectedName = keyNameForAccount(accountId);
    if (parsedName !== expectedName) {
      throw new AccountKeyAccessError("cross_account_denied", "Account does not own this key");
    }
    return parsedName;
  }

  private async readKvState(keyName: string): Promise<{ state: AccountKeyState; monotonicSeq: number } | null> {
    const { status, json } = await this.request("GET", `${this.kvMount}/data/swyra-key-state/${keyName}`);
    if (status === 404) return null;
    if (status !== 200) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao KV read HTTP ${status}`);
    }
    if (json?.data?.metadata?.deletion_time) {
      throw new AccountKeyAccessError("provider_outage", "OpenBao key-state record deleted");
    }
    const rawState = json?.data?.data?.state;
    const seq = Number(json?.data?.metadata?.version ?? 0);
    if (!isValidKeyState(rawState) || !Number.isInteger(seq) || seq <= 0) {
      throw new AccountKeyAccessError("provider_outage", "Malformed OpenBao key-state record");
    }
    return { state: rawState, monotonicSeq: seq };
  }

  private async writeKvStateCas(
    keyName: string,
    state: AccountKeyState,
    cas: number,
    extra: Record<string, unknown> = {},
  ): Promise<{ conflict: boolean; version: number }> {
    const { status, json } = await this.request("POST", `${this.kvMount}/data/swyra-key-state/${keyName}`, {
      options: { cas },
      data: { state, updatedAt: new Date().toISOString(), ...extra },
    });
    if (status === 400) {
      return { conflict: true, version: 0 };
    }
    if (status !== 200 && status !== 204) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao KV write HTTP ${status}`);
    }
    return { conflict: false, version: Number(json?.data?.version ?? 1) };
  }

  private async ensureTransitKey(keyName: string): Promise<void> {
    const { status } = await this.request("POST", `${this.transitMount}/keys/${keyName}`, {
      type: "aes256-gcm96",
      exportable: false,
      allow_plaintext_backup: false,
    });
    if (status !== 200 && status !== 204) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao key provision HTTP ${status}`);
    }
  }

  private async destroyTransitKeyMaterial(keyName: string): Promise<void> {
    const cfgRes = await this.request("POST", `${this.transitMount}/keys/${keyName}/config`, {
      deletion_allowed: true,
    });
    if (cfgRes.status !== 200 && cfgRes.status !== 204 && cfgRes.status !== 404) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao key config HTTP ${cfgRes.status}`);
    }
    if (cfgRes.status !== 404) {
      const delRes = await this.request("DELETE", `${this.transitMount}/keys/${keyName}`);
      if (delRes.status !== 200 && delRes.status !== 204 && delRes.status !== 404) {
        throw new AccountKeyAccessError("provider_outage", `OpenBao key delete HTTP ${delRes.status}`);
      }
    }
  }

  private assertUsableState(state: AccountKeyState): void {
    if (state === "denied") throw new AccountKeyAccessError("key_denied", "Key access is denied");
    if (state === "scheduled_destruction") throw new AccountKeyAccessError("key_scheduled_destruction", "Key is scheduled for destruction");
    if (state === "destroyed") throw new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
  }

  async wrapDataKey(
    accountId: string,
    plaintextKey: Buffer,
  ): Promise<{ keyRef: string; wrappedKey: string; state: AccountKeyState }> {
    const keyName = keyNameForAccount(accountId);
    const keyRef = `${KEY_REF_PREFIX}${keyName}`;
    const kvState = await this.readKvState(keyName);
    if (kvState) this.assertUsableState(kvState.state);

    const payload = {
      plaintext: plaintextKey.toString("base64"),
      associated_data: accountAadBase64(accountId),
    };

    if (!kvState) {
      const casRes = await this.writeKvStateCas(keyName, "active", 0);
      if (casRes.conflict) {
        const latest = await this.readKvState(keyName);
        if (!latest) {
          throw new AccountKeyAccessError("provider_outage", "Concurrent key-state conflict during provisioning");
        }
        this.assertUsableState(latest.state);
      } else {
        const afterCas = await this.readKvState(keyName);
        if (afterCas) this.assertUsableState(afterCas.state);
        await this.ensureTransitKey(keyName);
      }
    }

    let res = await this.request("POST", `${this.transitMount}/encrypt/${keyName}`, payload);
    if (res.status === 400 || res.status === 404) {
      // Re-check KV state before creating key so destroyed/pending keys can never be recreated
      const latest = await this.readKvState(keyName);
      if (!latest) {
        throw new AccountKeyAccessError("key_not_found", "Key-state record missing during wrap");
      }
      this.assertUsableState(latest.state);
      await this.ensureTransitKey(keyName);
      res = await this.request("POST", `${this.transitMount}/encrypt/${keyName}`, payload);
    }

    const ciphertext = res.json?.data?.ciphertext;
    if (res.status !== 200 || typeof ciphertext !== "string" || !ciphertext) {
      throw new AccountKeyAccessError("provider_outage", "OpenBao encrypt failed");
    }

    // Post-encrypt lifecycle fence: abort & clean up if denial/destruction committed concurrently
    const postState = await this.readKvState(keyName);
    if (!postState) {
      throw new AccountKeyAccessError("provider_outage", "Missing OpenBao key-state after wrap");
    }
    if (postState.state !== "active") {
      if (postState.state === "scheduled_destruction" || postState.state === "destroyed") {
        await this.destroyTransitKeyMaterial(keyName).catch(() => {});
      }
      this.assertUsableState(postState.state);
    }

    return { keyRef, wrappedKey: ciphertext, state: "active" };
  }

  async unwrapDataKey(
    accountId: string,
    keyRef: string,
    wrappedKey: string,
  ): Promise<Buffer> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    // Always enforce KV denial/destruction state BEFORE attempting decryption
    const kvState = await this.readKvState(keyName);
    if (kvState) {
      this.assertUsableState(kvState.state);
    }

    const decRes = await this.request("POST", `${this.transitMount}/decrypt/${keyName}`, {
      ciphertext: wrappedKey,
      associated_data: accountAadBase64(accountId),
    });

    if (decRes.status === 404) {
      throw new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
    }
    if (decRes.status === 400) {
      const errs = Array.isArray(decRes.json?.errors) ? decRes.json.errors.join(" ") : "";
      if (/not found/i.test(errs)) {
        throw new AccountKeyAccessError("key_destroyed", "Key has been destroyed");
      }
      throw new AccountKeyAccessError("cross_account_denied", "Account does not own this ciphertext");
    }

    const ptB64 = decRes.json?.data?.plaintext;
    if (decRes.status !== 200 || typeof ptB64 !== "string" || !ptB64) {
      throw new AccountKeyAccessError("provider_outage", "OpenBao decrypt failed");
    }
    const postState = await this.readKvState(keyName);
    if (postState) {
      this.assertUsableState(postState.state);
    }
    return Buffer.from(ptB64, "base64");
  }

  async rotateKey(accountId: string, keyRef: string): Promise<{ keyRef: string; latestVersion: number }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    const kvState = await this.readKvState(keyName);
    if (kvState) this.assertUsableState(kvState.state);

    const res = await this.request("POST", `${this.transitMount}/keys/${keyName}/rotate`);
    if (res.status === 404) {
      throw new AccountKeyAccessError("key_not_found", "Key not found");
    }
    if (res.status !== 200 && res.status !== 204) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao key rotate HTTP ${res.status}`);
    }
    const readRes = await this.request("GET", `${this.transitMount}/keys/${keyName}`);
    const latestVersion = Number(readRes.json?.data?.latest_version ?? 1);
    return { keyRef, latestVersion };
  }

  async denyAccess(
    accountId: string,
    keyRef: string,
    reason: string,
  ): Promise<{ state: "denied"; monotonicSeq: number }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    for (let attempt = 0; attempt < 5; attempt++) {
      const [current, keyCheck] = await Promise.all([
        this.readKvState(keyName),
        this.request("GET", `${this.transitMount}/keys/${keyName}`),
      ]);
      if (current?.state === "scheduled_destruction" || current?.state === "destroyed") {
        throw new AccountKeyAccessError(
          current.state === "destroyed" ? "key_destroyed" : "key_scheduled_destruction",
          "Cannot downgrade destruction state to temporary denial",
        );
      }
      if (keyCheck.status === 404) {
        throw new AccountKeyAccessError(
          current ? "key_destroyed" : "key_not_found",
          current ? "Key has been destroyed" : "Key not found",
        );
      }
      if (keyCheck.status !== 200) {
        throw new AccountKeyAccessError("provider_outage", `OpenBao key read HTTP ${keyCheck.status}`);
      }
      const cas = current ? current.monotonicSeq : 0;
      const writeRes = await this.writeKvStateCas(keyName, "denied", cas, { reason });
      if (!writeRes.conflict) {
        return { state: "denied", monotonicSeq: writeRes.version };
      }
    }
    const latest = await this.readKvState(keyName);
    if (latest?.state === "scheduled_destruction" || latest?.state === "destroyed") {
      throw new AccountKeyAccessError(
        latest.state === "destroyed" ? "key_destroyed" : "key_scheduled_destruction",
        "Cannot downgrade destruction state to temporary denial",
      );
    }
    throw new AccountKeyAccessError("provider_outage", "Concurrent key-state conflict during denyAccess");
  }

  async scheduleDestruction(
    accountId: string,
    keyRef: string,
  ): Promise<{ state: "scheduled_destruction" | "destroyed"; idempotent: boolean }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    let pendingVersion = 0;
    let alreadyPending = false;

    // Phase 1: Commit monotonic scheduled_destruction fence in KV BEFORE deleting Transit material
    for (let attempt = 0; attempt < 6; attempt++) {
      const kvState = await this.readKvState(keyName);
      if (kvState?.state === "destroyed") {
        return { state: "destroyed", idempotent: true };
      }
      if (kvState?.state === "scheduled_destruction") {
        pendingVersion = kvState.monotonicSeq;
        alreadyPending = true;
        break;
      }
      const cas = kvState ? kvState.monotonicSeq : 0;
      const pendingRes = await this.writeKvStateCas(keyName, "scheduled_destruction", cas);
      if (!pendingRes.conflict) {
        pendingVersion = pendingRes.version;
        break;
      }
    }
    if (pendingVersion <= 0) {
      const latest = await this.readKvState(keyName);
      if (latest?.state === "destroyed") return { state: "destroyed", idempotent: true };
      if (latest?.state === "scheduled_destruction") {
        pendingVersion = latest.monotonicSeq;
        alreadyPending = true;
      } else {
        throw new AccountKeyAccessError("provider_outage", "Concurrent key-state conflict entering scheduled_destruction");
      }
    }

    // Phase 2: Destroy Transit key material while fence is active
    await this.destroyTransitKeyMaterial(keyName);

    // Phase 3: Commit terminal destroyed state via CAS
    const doneRes = await this.writeKvStateCas(keyName, "destroyed", pendingVersion);
    if (doneRes.conflict) {
      const latest = await this.readKvState(keyName);
      if (latest?.state === "destroyed") {
        return { state: "destroyed", idempotent: true };
      }
      throw new AccountKeyAccessError("provider_outage", "Concurrent key-state conflict finalizing destroyed state");
    }
    return { state: "destroyed", idempotent: alreadyPending };
  }

  async getKeyState(
    accountId: string,
    keyRef: string,
  ): Promise<{ state: AccountKeyState; monotonicSeq: number }> {
    const keyName = this.assertOwnsKeyRef(accountId, keyRef);
    const [kvState, keyRes] = await Promise.all([
      this.readKvState(keyName),
      this.request("GET", `${this.transitMount}/keys/${keyName}`),
    ]);

    if (kvState?.state === "destroyed") {
      return { state: "destroyed", monotonicSeq: kvState.monotonicSeq };
    }
    if (kvState?.state === "scheduled_destruction") {
      return { state: "scheduled_destruction", monotonicSeq: kvState.monotonicSeq };
    }
    if (keyRes.status === 404) {
      if (kvState) {
        return { state: "destroyed", monotonicSeq: kvState.monotonicSeq };
      }
      throw new AccountKeyAccessError("key_not_found", "Key not found");
    }
    if (keyRes.status !== 200) {
      throw new AccountKeyAccessError("provider_outage", `OpenBao key read HTTP ${keyRes.status}`);
    }
    if (kvState?.state === "denied") {
      return { state: "denied", monotonicSeq: kvState.monotonicSeq };
    }
    return {
      state: "active",
      monotonicSeq: kvState?.monotonicSeq ?? Number(keyRes.json?.data?.latest_version ?? 1),
    };
  }
}
