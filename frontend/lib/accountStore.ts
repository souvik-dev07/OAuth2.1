import { create } from "zustand";
import { clearOwnerContextHandle, fetchOwnerContextMe, getOwnerContextHandle } from "./identityContext";

export const ACCOUNT_CACHE_TTL_MS = 60_000;

export interface AccountSummary {
  entryId: string;
  userId: string;
  label: string;
  expiresAt: string;
  totpEnabled?: boolean;
}

export interface ProfileData {
  userId: string;
  username: string | null;
  name: string;
  email: string;
  emailVerified: boolean;
}

export interface PrivacyState {
  userId: string;
  privacyVersion: number;
  shareEmail: boolean;
  shareProfile: boolean;
}

export interface OwnerSession {
  sessionId: string;
  current: boolean;
  label: string;
  createdAt: string | null;
  lastActiveAt?: string | null;
  expiresAt?: string | null;
  status: "active" | "expired" | "revoked" | "invalid" | string;
}

export interface ConnectedApp {
  clientId: string;
  name: string;
  scopes: string[];
  status: string;
}

interface AccountStoreState {
  contextHandle: string | null;
  account: AccountSummary | null;
  accountLastFetched: number;
  accountLoading: boolean;
  profile: ProfileData | null;
  profileLastFetched: number;
  profileLoading: boolean;
  profileError: string | null;
  privacy: PrivacyState | null;
  privacyLastFetched: number;
  privacyLoading: boolean;
  privacyError: string | null;
  sessions: OwnerSession[] | null;
  sessionsActiveCount: number;
  sessionsTotalCount: number;
  sessionsPage: number;
  sessionsTotalPages: number;
  apps: ConnectedApp[] | null;
  overviewLastFetched: number;
  overviewLoading: boolean;
  overviewError: string | null;
  syncContext: () => string | null;
  setAccount: (account: AccountSummary | null) => void;
  setProfile: (profile: ProfileData) => void;
  setPrivacy: (privacy: PrivacyState) => void;
  reset: () => void;
  fetchAccount: (force?: boolean) => Promise<AccountSummary | null>;
  fetchProfile: (force?: boolean) => Promise<ProfileData | null>;
  fetchOverview: (force?: boolean) => Promise<void>;
  fetchSessionsPage: (page: number) => Promise<void>;
}

// Monotonic epoch increments on every context change/reset; per-slice latestReqId
// prevents older requests from overwriting newer results even within the same account.
let contextEpoch = 0;
let reqSeq = 0;
let latestAccountReqId = 0;
let latestProfileReqId = 0;
let latestOverviewReqId = 0;
let inFlightAccount: { id: number; epoch: number; promise: Promise<AccountSummary | null> } | null = null;
let inFlightProfile: { id: number; epoch: number; promise: Promise<ProfileData | null> } | null = null;
let inFlightOverview: { id: number; epoch: number; promise: Promise<void> } | null = null;

function initialSlices() {
  return {
    account: null,
    accountLastFetched: 0,
    accountLoading: false,
    profile: null,
    profileLastFetched: 0,
    profileLoading: false,
    profileError: null,
    privacy: null,
    privacyLastFetched: 0,
    privacyLoading: false,
    privacyError: null,
    sessions: null,
    sessionsActiveCount: 0,
    sessionsTotalCount: 0,
    sessionsPage: 1,
    sessionsTotalPages: 1,
    apps: null,
    overviewLastFetched: 0,
    overviewLoading: false,
    overviewError: null,
  };
}

function isFresh(lastFetched: number, hasData: boolean): boolean {
  return hasData && lastFetched > 0 && Date.now() - lastFetched < ACCOUNT_CACHE_TTL_MS;
}

function isCurrent(reqEpoch: number, reqHandle: string): boolean {
  return reqEpoch === contextEpoch && getOwnerContextHandle() === reqHandle;
}

/**
 * In-memory Zustand store for the active tab-scoped owner account.
 * Strictly isolated per X-Identity-Context handle and monotonic epoch.
 * Never persisted to localStorage or sessionStorage.
 */
export const useAccountStore = create<AccountStoreState>((set, get) => ({
  contextHandle: null,
  ...initialSlices(),

  syncContext: () => {
    const handle = getOwnerContextHandle();
    if (handle !== get().contextHandle) {
      contextEpoch += 1;
      inFlightAccount = null;
      inFlightProfile = null;
      inFlightOverview = null;
      set({ contextHandle: handle, ...initialSlices() });
    }
    return handle;
  },

  setAccount: (account) => {
    const handle = getOwnerContextHandle();
    if (handle !== get().contextHandle) {
      contextEpoch += 1;
      inFlightAccount = null;
      inFlightProfile = null;
      inFlightOverview = null;
      set({ contextHandle: handle, ...initialSlices(), account, accountLastFetched: account ? Date.now() : 0 });
      return;
    }
    set({ account, accountLastFetched: account ? Date.now() : 0 });
  },

  setProfile: (profile) => {
    set((state) => ({
      profile,
      profileLastFetched: Date.now(),
      profileError: null,
      account: state.account && state.account.userId === profile.userId
        ? { ...state.account, label: profile.username || profile.email || state.account.label }
        : state.account,
    }));
  },

  setPrivacy: (privacy) => {
    set({ privacy, privacyLastFetched: Date.now(), privacyError: null });
  },

  reset: () => {
    contextEpoch += 1;
    inFlightAccount = null;
    inFlightProfile = null;
    inFlightOverview = null;
    set({ contextHandle: null, ...initialSlices() });
  },

  fetchAccount: async (force = false) => {
    const handle = get().syncContext();
    if (!handle) return null;

    const state = get();
    if (!force && isFresh(state.accountLastFetched, state.account !== null)) {
      return state.account;
    }
    const reqEpoch = contextEpoch;
    if (!force && inFlightAccount && inFlightAccount.epoch === reqEpoch) {
      return inFlightAccount.promise;
    }

    const reqId = ++reqSeq;
    latestAccountReqId = reqId;
    set({ accountLoading: state.account === null });
    const promise = (async () => {
      try {
        const me = await fetchOwnerContextMe();
        if (!isCurrent(reqEpoch, handle) || reqId !== latestAccountReqId) return null;
        set({ contextHandle: handle, account: me, accountLastFetched: Date.now(), accountLoading: false });
        return me;
      } catch {
        if (isCurrent(reqEpoch, handle) && reqId === latestAccountReqId) {
          set({ account: null, accountLoading: false });
        }
        return null;
      } finally {
        if (inFlightAccount && inFlightAccount.id === reqId) {
          inFlightAccount = null;
        }
      }
    })();

    inFlightAccount = { id: reqId, epoch: reqEpoch, promise };
    return promise;
  },

  fetchProfile: async (force = false) => {
    const handle = get().syncContext();
    if (!handle) return null;

    const state = get();
    if (!force && isFresh(state.profileLastFetched, state.profile !== null)) {
      return state.profile;
    }
    const reqEpoch = contextEpoch;
    if (!force && inFlightProfile && inFlightProfile.epoch === reqEpoch) {
      return inFlightProfile.promise;
    }

    const reqId = ++reqSeq;
    latestProfileReqId = reqId;
    set({ profileLoading: state.profile === null, profileError: null });
    const promise = (async () => {
      try {
        const res = await fetch("/api/identity/me", {
          credentials: "include",
          headers: { "X-Identity-Context": handle },
        });
        if (!isCurrent(reqEpoch, handle) || reqId !== latestProfileReqId) return null;

        if (res.status === 401 || res.status === 403) {
          clearOwnerContextHandle();
          get().reset();
          return null;
        }
        if (!res.ok) {
          const msg =
            res.status === 503
              ? "Profile is temporarily unavailable (provider outage). Your session is preserved — please retry shortly."
              : `Unable to load profile right now (HTTP ${res.status}). Your session is preserved — please retry.`;
          set({ profileLoading: false, profileError: msg });
          return null;
        }
        const data = (await res.json()) as ProfileData;
        if (!isCurrent(reqEpoch, handle) || reqId !== latestProfileReqId) return null;
        set({ profile: data, profileLastFetched: Date.now(), profileLoading: false, profileError: null });
        return data;
      } catch {
        if (isCurrent(reqEpoch, handle) && reqId === latestProfileReqId) {
          set({ profileLoading: false, profileError: "Profile service is temporarily unreachable. Please retry." });
        }
        return null;
      } finally {
        if (inFlightProfile && inFlightProfile.id === reqId) {
          inFlightProfile = null;
        }
      }
    })();

    inFlightProfile = { id: reqId, epoch: reqEpoch, promise };
    return promise;
  },

  fetchOverview: async (force = false) => {
    const handle = get().syncContext();
    if (!handle) return;

    const state = get();
    const hasOverview = state.sessions !== null && state.apps !== null && state.privacy !== null;
    if (!force && isFresh(state.overviewLastFetched, hasOverview)) {
      return;
    }
    const reqEpoch = contextEpoch;
    if (!force && inFlightOverview && inFlightOverview.epoch === reqEpoch) {
      return inFlightOverview.promise;
    }

    const reqId = ++reqSeq;
    latestOverviewReqId = reqId;
    set({
      overviewLoading: !hasOverview,
      overviewError: null,
      privacyLoading: state.privacy === null,
      privacyError: null,
    });

    const promise = (async () => {
      try {
        const headers = { "X-Identity-Context": handle };
        const [sRes, aRes, pRes] = await Promise.all([
          fetch("/api/identity/sessions", { credentials: "include", headers }),
          fetch("/api/identity/apps", { credentials: "include", headers }),
          fetch("/api/identity/privacy", { credentials: "include", headers }),
        ]);
        if (!isCurrent(reqEpoch, handle) || reqId !== latestOverviewReqId) return;

        if ([sRes, aRes, pRes].some((r) => r.status === 401 || r.status === 403)) {
          clearOwnerContextHandle();
          get().reset();
          return;
        }

        const anyFailed = !sRes.ok || !aRes.ok || !pRes.ok;
        const next: Partial<AccountStoreState> = {
          overviewLoading: false,
          privacyLoading: false,
          ...(anyFailed ? { overviewError: "Some account activity could not be refreshed right now." } : { overviewLastFetched: Date.now(), overviewError: null }),
        };

        if (sRes.ok) {
          const sJson = await sRes.json();
          const list: OwnerSession[] = Array.isArray(sJson.sessions) ? sJson.sessions : [];
          next.sessions = list;
          next.sessionsActiveCount = typeof sJson.activeCount === "number"
            ? sJson.activeCount
            : list.filter((s) => s.status === "active").length;
          next.sessionsTotalCount = typeof sJson.totalCount === "number" ? sJson.totalCount : list.length;
          next.sessionsPage = typeof sJson.page === "number" ? sJson.page : 1;
          next.sessionsTotalPages = typeof sJson.totalPages === "number" ? sJson.totalPages : 1;
        }
        if (aRes.ok) {
          const aJson = await aRes.json();
          next.apps = Array.isArray(aJson.apps) ? aJson.apps : [];
        }
        if (pRes.ok) {
          const pJson = await pRes.json();
          if (typeof pJson.shareEmail === "boolean" && typeof pJson.shareProfile === "boolean") {
            next.privacy = {
              userId: typeof pJson.userId === "string" ? pJson.userId : get().account?.userId || "",
              shareEmail: pJson.shareEmail,
              shareProfile: pJson.shareProfile,
              privacyVersion: typeof pJson.privacyVersion === "number" ? pJson.privacyVersion : 1,
            };
            next.privacyLastFetched = Date.now();
            next.privacyError = null;
          }
        }
        if (!isCurrent(reqEpoch, handle) || reqId !== latestOverviewReqId) return;
        set(next);
      } catch {
        if (isCurrent(reqEpoch, handle) && reqId === latestOverviewReqId) {
          set({
            overviewLoading: false,
            privacyLoading: false,
            overviewError: "Unable to refresh account activity right now.",
          });
        }
      } finally {
        if (inFlightOverview && inFlightOverview.id === reqId) {
          inFlightOverview = null;
        }
      }
    })();

    inFlightOverview = { id: reqId, epoch: reqEpoch, promise };
    return promise;
  },

  fetchSessionsPage: async (page: number) => {
    const handle = get().syncContext();
    if (!handle) return;
    const reqEpoch = contextEpoch;
    const reqId = ++reqSeq;
    latestOverviewReqId = reqId;
    const safePage = Math.max(1, Math.floor(page));
    set({ overviewLoading: true, overviewError: null });
    try {
      const res = await fetch(`/api/identity/sessions?page=${safePage}&limit=100`, {
        credentials: "include",
        headers: { "X-Identity-Context": handle },
      });
      if (!isCurrent(reqEpoch, handle) || reqId !== latestOverviewReqId) return;
      if (res.status === 401 || res.status === 403) {
        clearOwnerContextHandle();
        get().reset();
        return;
      }
      if (!res.ok) {
        set({ overviewLoading: false, overviewError: "Failed to load sessions page." });
        return;
      }
      const sJson = await res.json();
      if (!isCurrent(reqEpoch, handle) || reqId !== latestOverviewReqId) return;
      const list: OwnerSession[] = Array.isArray(sJson.sessions) ? sJson.sessions : [];
      set({
        sessions: list,
        sessionsActiveCount: typeof sJson.activeCount === "number" ? sJson.activeCount : list.filter((s) => s.status === "active").length,
        sessionsTotalCount: typeof sJson.totalCount === "number" ? sJson.totalCount : list.length,
        sessionsPage: typeof sJson.page === "number" ? sJson.page : safePage,
        sessionsTotalPages: typeof sJson.totalPages === "number" ? sJson.totalPages : 1,
        overviewLoading: false,
        overviewError: null,
      });
    } catch {
      if (isCurrent(reqEpoch, handle) && reqId === latestOverviewReqId) {
        set({ overviewLoading: false, overviewError: "Failed to load sessions page." });
      }
    }
  },
}));
