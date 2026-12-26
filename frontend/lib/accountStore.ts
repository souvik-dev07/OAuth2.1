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
  expiresAt?: string | null;
  status: string;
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
}

let inFlightAccount: Promise<AccountSummary | null> | null = null;
let inFlightProfile: Promise<ProfileData | null> | null = null;
let inFlightOverview: Promise<void> | null = null;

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
    apps: null,
    overviewLastFetched: 0,
    overviewLoading: false,
    overviewError: null,
  };
}

function isFresh(lastFetched: number, hasData: boolean): boolean {
  return hasData && lastFetched > 0 && Date.now() - lastFetched < ACCOUNT_CACHE_TTL_MS;
}

/**
 * In-memory Zustand store for the active tab-scoped owner account.
 * Bound strictly to the current X-Identity-Context handle: switching accounts,
 * signing out, or deleting clears all cached slices immediately.
 * Never persisted to localStorage or sessionStorage.
 */
export const useAccountStore = create<AccountStoreState>((set, get) => ({
  contextHandle: null,
  ...initialSlices(),

  syncContext: () => {
    const handle = getOwnerContextHandle();
    if (handle !== get().contextHandle) {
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
    set({
      privacy,
      privacyLastFetched: Date.now(),
      privacyError: null,
    });
  },

  reset: () => {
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
    if (inFlightAccount) return inFlightAccount;

    set({ accountLoading: state.account === null });
    inFlightAccount = (async () => {
      try {
        const me = await fetchOwnerContextMe();
        if (getOwnerContextHandle() !== handle) return null;
        set({
          contextHandle: handle,
          account: me,
          accountLastFetched: Date.now(),
          accountLoading: false,
        });
        return me;
      } catch {
        if (getOwnerContextHandle() === handle) {
          set({ account: null, accountLoading: false });
        }
        return null;
      } finally {
        inFlightAccount = null;
      }
    })();

    return inFlightAccount;
  },

  fetchProfile: async (force = false) => {
    const handle = get().syncContext();
    if (!handle) return null;

    const state = get();
    if (!force && isFresh(state.profileLastFetched, state.profile !== null)) {
      return state.profile;
    }
    if (inFlightProfile) return inFlightProfile;

    set({ profileLoading: state.profile === null, profileError: null });
    inFlightProfile = (async () => {
      try {
        const res = await fetch("/api/identity/me", {
          credentials: "include",
          headers: { "X-Identity-Context": handle },
        });
        if (getOwnerContextHandle() !== handle) return null;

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
        if (getOwnerContextHandle() !== handle) return null;
        set({
          profile: data,
          profileLastFetched: Date.now(),
          profileLoading: false,
          profileError: null,
        });
        return data;
      } catch {
        if (getOwnerContextHandle() === handle) {
          set({
            profileLoading: false,
            profileError: "Profile service is temporarily unreachable. Please retry.",
          });
        }
        return null;
      } finally {
        inFlightProfile = null;
      }
    })();

    return inFlightProfile;
  },

  fetchOverview: async (force = false) => {
    const handle = get().syncContext();
    if (!handle) return;

    const state = get();
    const hasOverview = state.sessions !== null && state.apps !== null && state.privacy !== null;
    if (!force && isFresh(state.overviewLastFetched, hasOverview)) {
      return;
    }
    if (inFlightOverview) return inFlightOverview;

    set({
      overviewLoading: !hasOverview,
      overviewError: null,
      privacyLoading: state.privacy === null,
      privacyError: null,
    });

    inFlightOverview = (async () => {
      try {
        const headers = { "X-Identity-Context": handle };
        const [sRes, aRes, pRes] = await Promise.all([
          fetch("/api/identity/sessions", { credentials: "include", headers }),
          fetch("/api/identity/apps", { credentials: "include", headers }),
          fetch("/api/identity/privacy", { credentials: "include", headers }),
        ]);
        if (getOwnerContextHandle() !== handle) return;

        const next: Partial<AccountStoreState> = {
          overviewLastFetched: Date.now(),
          overviewLoading: false,
          privacyLoading: false,
        };

        if (sRes.ok) {
          const sJson = await sRes.json();
          next.sessions = Array.isArray(sJson.sessions) ? sJson.sessions : [];
        }
        if (aRes.ok) {
          const aJson = await aRes.json();
          next.apps = Array.isArray(aJson.apps) ? aJson.apps : [];
        }
        if (pRes.ok) {
          const pJson = await pRes.json();
          if (typeof pJson.shareEmail === "boolean" && typeof pJson.shareProfile === "boolean") {
            next.privacy = {
              userId: typeof pJson.userId === "string" ? pJson.userId : state.account?.userId || "",
              shareEmail: pJson.shareEmail,
              shareProfile: pJson.shareProfile,
              privacyVersion: typeof pJson.privacyVersion === "number" ? pJson.privacyVersion : 1,
            };
            next.privacyLastFetched = Date.now();
            next.privacyError = null;
          }
        }
        set(next);
      } catch {
        if (getOwnerContextHandle() === handle) {
          set({
            overviewLoading: false,
            privacyLoading: false,
            overviewError: "Unable to refresh account activity right now.",
          });
        }
      } finally {
        inFlightOverview = null;
      }
    })();

    return inFlightOverview;
  },
}));
