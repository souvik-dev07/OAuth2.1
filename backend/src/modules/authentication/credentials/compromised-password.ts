import crypto from "node:crypto";
import { ObjectId, type Db } from "mongodb";
import { config } from "../../../config";
import { recordAuthEvent } from "../../../infrastructure/database/state";
import {
  createConfiguredPasswordScreeningProvider,
  type PasswordScreeningProvider,
} from "./password-screening-provider";

export type PasswordScreeningPolicyResult =
  | "screened_clean"
  | "compromised"
  | "unscreened_fail_open"
  | "unscreened_fail_closed";

export interface CompromisedPasswordResult {
  compromised: boolean;
  count: number;
  screened: boolean;
  policyResult?: PasswordScreeningPolicyResult;
}

export function getPasswordScreeningOutagePolicy(): "fail_open_audited" | "fail_closed" {
  return config.identity.passwordScreeningOutagePolicy;
}

/**
 * k-Anonymity SHA-1 prefix check against Pwned Passwords range API.
 * Never transmits plaintext passwords or full hashes; sends only the 5-char hex prefix.
 */
export async function checkCompromisedPassword(
  password: string,
  opts?: { fetchFn?: typeof fetch; timeoutMs?: number; provider?: PasswordScreeningProvider }
): Promise<CompromisedPasswordResult> {
  if (!password || typeof password !== "string") {
    return { compromised: false, count: 0, screened: false };
  }
  const providerKind = config.identity.passwordScreeningProvider;
  if (
    process.env.NODE_ENV === "test" &&
    providerKind === "hibp" &&
    !opts?.fetchFn &&
    !opts?.provider &&
    process.env.ENABLE_HIBP_IN_TEST !== "true"
  ) {
    return { compromised: false, count: 0, screened: false };
  }
  const sha1 = crypto.createHash("sha1").update(password, "utf8").digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);

  try {
    const provider =
      opts?.provider ??
      (await createConfiguredPasswordScreeningProvider({
        fetchFn: opts?.fetchFn,
        timeoutMs: opts?.timeoutMs,
      }));
    if (!provider) {
      return { compromised: false, count: 0, screened: false };
    }
    const range = await provider.lookupSha1Prefix(prefix, { timeoutMs: opts?.timeoutMs });
    if (!range.ok) {
      const policy = getPasswordScreeningOutagePolicy();
      return {
        compromised: false,
        count: 0,
        screened: false,
        policyResult: policy === "fail_closed" ? "unscreened_fail_closed" : "unscreened_fail_open",
      };
    }
    const count = range.entries.get(suffix) ?? 0;
    if (count > 0) {
      return { compromised: true, count, screened: true, policyResult: "compromised" };
    }
    return { compromised: false, count: 0, screened: true, policyResult: "screened_clean" };
  } catch {
    const policy = getPasswordScreeningOutagePolicy();
    return {
      compromised: false,
      count: 0,
      screened: false,
      policyResult: policy === "fail_closed" ? "unscreened_fail_closed" : "unscreened_fail_open",
    };
  }
}

export async function handleCompromisedAccountLockdown(
  database: Db,
  params: {
    userId: string;
    reason: string;
    ipAddress?: string | null;
    userAgent?: string | null;
  }
): Promise<void> {
  const { userId, reason, ipAddress = null, userAgent = null } = params;
  const filters: any[] = [{ id: userId }];
  if (ObjectId.isValid(userId) && userId.length === 24) {
    filters.push({ _id: new ObjectId(userId) });
  }
  const now = new Date();
  const sFilters: any[] = [{ userId }];
  if (ObjectId.isValid(userId) && userId.length === 24) {
    sFilters.push({ userId: new ObjectId(userId) });
  }
  await Promise.all([
    database.collection("user").updateOne(
      { $or: filters },
      { $set: { compromisedCredential: true, tokensRevokedAt: now, updatedAt: now }, $inc: { tokenVersion: 1 } }
    ),
    database.collection("session").deleteMany({ $or: sFilters }),
    database.collection("oauthRefreshToken").deleteMany({ $or: sFilters }),
    database.collection("oauthAccessToken").deleteMany({ $or: sFilters }),
    database.collection("oauth_token_families").updateMany(
      { $or: sFilters, status: { $ne: "revoked" } },
      { $set: { status: "revoked", revokedAt: now, revokeReason: reason } }
    ),
    database.collection("identity_contexts").updateMany(
      { userId, revokedAt: null },
      { $set: { revokedAt: now } }
    ),
    database.collection("browser_session_sets").updateMany(
      { entries: { $elemMatch: { userId, status: "active" } } },
      {
        $set: {
          "entries.$[elem].status": "signed_out",
          "entries.$[elem].sessionId": null,
          "entries.$[elem].signedOutAt": now,
        },
        $inc: { version: 1 },
      },
      { arrayFilters: [{ "elem.userId": userId, "elem.status": "active" }] }
    ),
    recordAuthEvent({
      eventType: "credential_compromise_lockdown",
      outcome: "denied",
      userId,
      ipAddress,
      userAgent,
      reason,
    }),
  ]);
}

export async function clearCompromisedAccountState(database: Db, userId: string): Promise<void> {
  const filters: any[] = [{ id: userId }];
  if (ObjectId.isValid(userId) && userId.length === 24) {
    filters.push({ _id: new ObjectId(userId) });
  }
  await database.collection("user").updateOne(
    { $or: filters },
    { $set: { compromisedCredential: false, updatedAt: new Date() } }
  );
}
