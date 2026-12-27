import { csrfHeaders } from "./csrf";

// Tab-scoped in-memory handle only; never persisted to localStorage or sessionStorage.
let activeOwnerContextHandle: string | null = null;
let contextVersion = 0;

export function getOwnerContextHandle(): string | null {
  return activeOwnerContextHandle;
}

export function getContextVersion(): number {
  return contextVersion;
}

export function clearOwnerContextHandle(): void {
  contextVersion += 1;
  activeOwnerContextHandle = null;
}

export async function issueOwnerContext(entryId: string): Promise<{
  contextHandle: string;
  expiresAt: string;
  purpose: string;
  account: { entryId: string; label: string };
  applied: boolean;
}> {
  const issueVersion = ++contextVersion;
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
  const res = await fetch("/api/identity/contexts/renew", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json", "X-Identity-Context": reqHandle, ...csrfHeaders() },
    body: JSON.stringify({}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && reqVersion === contextVersion && activeOwnerContextHandle === reqHandle) {
      contextVersion += 1;
      activeOwnerContextHandle = null;
    }
    throw new Error(data.code || "ERR_CONTEXT_RENEW_FAILED");
  }
  return { ...data, renewed: reqVersion === contextVersion && activeOwnerContextHandle === reqHandle };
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
    // Only clear the handle if this response still belongs to the active context.
    if (res.status === 401 && reqVersion === contextVersion && activeOwnerContextHandle === reqHandle) {
      contextVersion += 1;
      activeOwnerContextHandle = null;
    }
    throw new Error(data.code || "ERR_CONTEXT_INVALID");
  }
  return data;
}
