import { csrfHeaders } from "./csrf";

// Tab-scoped in-memory handle only; never persisted to localStorage or sessionStorage.
let activeOwnerContextHandle: string | null = null;
let contextVersion = 0;
let contextReqSeq = 0;
let latestSucceededContextSeq = 0;
let inFlightRenew: { version: number; handle: string; promise: Promise<{ expiresAt: string; purpose: string; renewed: boolean }> } | null = null;

function bumpContextVersion(): number {
  contextVersion += 1;
  latestSucceededContextSeq = 0;
  inFlightRenew = null;
  return contextVersion;
}

export function getOwnerContextHandle(): string | null {
  return activeOwnerContextHandle;
}

export function getContextVersion(): number {
  return contextVersion;
}

export function clearOwnerContextHandle(): void {
  bumpContextVersion();
  activeOwnerContextHandle = null;
}

export async function issueOwnerContext(entryId: string): Promise<{
  contextHandle: string;
  expiresAt: string;
  purpose: string;
  account: { entryId: string; label: string };
  applied: boolean;
}> {
  const issueVersion = bumpContextVersion();
  const res = await fetch("/api/identity/contexts", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json", ...csrfHeaders() },
    body: JSON.stringify({ entryId, purpose: "owner_dashboard" }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.contextHandle) {
    throw new Error(data.message || data.code || "Failed to issue owner dashboard context");
  }
  // Never let an older in-flight issuance overwrite a newer context or undo a clear.
  const applied = issueVersion === contextVersion;
  if (applied) {
    activeOwnerContextHandle = data.contextHandle;
  }
  return { ...data, applied };
}

export async function renewOwnerContext(): Promise<{
  expiresAt: string;
  purpose: string;
  renewed: boolean;
}> {
  const reqHandle = activeOwnerContextHandle;
  const reqVersion = contextVersion;
  if (!reqHandle) {
    throw new Error("NO_ACTIVE_CONTEXT");
  }
  // Deduplicate overlapping timer and focus renewals on the same active context.
  if (inFlightRenew && inFlightRenew.version === reqVersion && inFlightRenew.handle === reqHandle) {
    return inFlightRenew.promise;
  }
  const reqSeq = ++contextReqSeq;
  const promise = (async () => {
    try {
      const res = await fetch("/api/identity/contexts/renew", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-Identity-Context": reqHandle, ...csrfHeaders() },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (
          res.status === 401 &&
          reqVersion === contextVersion &&
          activeOwnerContextHandle === reqHandle &&
          reqSeq > latestSucceededContextSeq
        ) {
          bumpContextVersion();
          activeOwnerContextHandle = null;
        }
        throw new Error(data.code || "ERR_CONTEXT_RENEW_FAILED");
      }
      const isCurrent = reqVersion === contextVersion && activeOwnerContextHandle === reqHandle;
      if (isCurrent && reqSeq > latestSucceededContextSeq) {
        latestSucceededContextSeq = reqSeq;
      }
      return { ...data, renewed: isCurrent };
    } finally {
      if (inFlightRenew && inFlightRenew.version === reqVersion && inFlightRenew.handle === reqHandle) {
        inFlightRenew = null;
      }
    }
  })();
  inFlightRenew = { version: reqVersion, handle: reqHandle, promise };
  return promise;
}

export async function fetchOwnerContextMe(): Promise<{
  entryId: string;
  userId: string;
  label: string;
  purpose: string;
  expiresAt: string;
}> {
  const reqHandle = activeOwnerContextHandle;
  const reqVersion = contextVersion;
  const reqSeq = ++contextReqSeq;
  if (!reqHandle) {
    throw new Error("NO_ACTIVE_CONTEXT");
  }
  const res = await fetch("/api/identity/contexts/me", {
    method: "GET",
    credentials: "include",
    headers: { "X-Identity-Context": reqHandle },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    // Only clear if this response belongs to the active context AND no newer
    // request (me or renew) sharing the same handle has already succeeded.
    if (
      res.status === 401 &&
      reqVersion === contextVersion &&
      activeOwnerContextHandle === reqHandle &&
      reqSeq > latestSucceededContextSeq
    ) {
      bumpContextVersion();
      activeOwnerContextHandle = null;
    }
    throw new Error(data.code || "ERR_CONTEXT_INVALID");
  }
  if (reqVersion === contextVersion && activeOwnerContextHandle === reqHandle && reqSeq > latestSucceededContextSeq) {
    latestSucceededContextSeq = reqSeq;
  }
  return data;
}
