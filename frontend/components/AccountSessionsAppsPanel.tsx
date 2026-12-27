import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AppWindow, ChevronDown, ChevronRight, Globe, Laptop, RefreshCw, ShieldCheck, Smartphone } from "lucide-react";
import { clearOwnerContextHandle, getContextVersion, getOwnerContextHandle } from "@/lib/identityContext";
import { getCsrfToken } from "@/lib/csrf";
import { useAccountStore } from "@/lib/accountStore";
import { summarizeUserAgent } from "@/lib/userAgent";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";

function headersForHandle(handle: string | null): Record<string, string> {
  return handle ? { "X-Identity-Context": handle } : {};
}

function formatTimestamp(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function statusLabel(status: string): string {
  switch (status) {
    case "active": return "Active";
    case "expired": return "Expired";
    case "revoked": return "Revoked";
    default: return "Invalid";
  }
}

export function AccountSessionsAppsPanel() {
  const sessions = useAccountStore((s) => s.sessions) ?? [];
  const sessionsActiveCount = useAccountStore((s) => s.sessionsActiveCount);
  const sessionsTotalCount = useAccountStore((s) => s.sessionsTotalCount);
  const apps = useAccountStore((s) => s.apps) ?? [];
  const privacy = useAccountStore((s) => s.privacy);
  const overviewError = useAccountStore((s) => s.overviewError);
  const overviewLoading = useAccountStore((s) => s.overviewLoading);
  const fetchOverview = useAccountStore((s) => s.fetchOverview);
  const fetchSessionsPage = useAccountStore((s) => s.fetchSessionsPage);
  const sessionsPage = useAccountStore((s) => s.sessionsPage);
  const sessionsTotalPages = useAccountStore((s) => s.sessionsTotalPages);
  const resetStore = useAccountStore((s) => s.reset);

  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [stepUpTarget, setStepUpTarget] = useState<{ sessionId: string; isCurrent: boolean } | null>(null);
  const [stepUpPassword, setStepUpPassword] = useState("");
  const [stepUpBusy, setStepUpBusy] = useState(false);

  const loadData = useCallback(async (force = false) => {
    setError(null);
    if (force) setRefreshing(true);
    try {
      await fetchOverview(force);
    } finally {
      if (force) setRefreshing(false);
    }
  }, [fetchOverview]);

  useEffect(() => {
    void loadData(false);
  }, [loadData]);

  async function revokeSession(sessionId: string, isCurrent: boolean) {
    const reqHandle = getOwnerContextHandle();
    const reqVersion = getContextVersion();
    setBusyId(sessionId);
    setError(null);
    try {
      const csrf = await getCsrfToken();
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
      const res = await fetch(`/api/identity/sessions/${encodeURIComponent(sessionId)}/revoke`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrf || "", ...headersForHandle(reqHandle) },
      });
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
        if (body?.error === "recent_auth_required") {
          setStepUpTarget({ sessionId, isCurrent });
          setStepUpPassword("");
          setError("Confirm your current password to continue revoking this session.");
        } else {
          setError(body?.message || "Failed to revoke session");
        }
        return;
      }
      setStepUpTarget(null);
      if (isCurrent) {
        clearOwnerContextHandle();
        resetStore();
        window.location.assign("/account");
        return;
      }
      await loadData(true);
    } finally {
      if (getContextVersion() === reqVersion) {
        setBusyId(null);
      }
    }
  }

  async function submitStepUpConfirm(e: React.FormEvent) {
    e.preventDefault();
    if (!stepUpTarget || !stepUpPassword) return;
    const reqHandle = getOwnerContextHandle();
    const reqVersion = getContextVersion();
    const target = stepUpTarget;
    setStepUpBusy(true);
    setError(null);
    try {
      const csrf = await getCsrfToken();
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
      const res = await fetch("/api/identity/sessions/confirm-auth", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrf || "", ...headersForHandle(reqHandle) },
        body: JSON.stringify({ password: stepUpPassword }),
      });
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        setError(body?.message || "Password confirmation failed.");
        return;
      }
      setStepUpPassword("");
      setStepUpTarget(null);
      await revokeSession(target.sessionId, target.isCurrent);
    } finally {
      if (getContextVersion() === reqVersion) {
        setStepUpBusy(false);
      }
    }
  }

  async function disconnectApp(clientId: string) {
    const reqHandle = getOwnerContextHandle();
    const reqVersion = getContextVersion();
    setBusyId(clientId);
    setError(null);
    try {
      const csrf = await getCsrfToken();
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
      const res = await fetch(`/api/identity/apps/${encodeURIComponent(clientId)}/disconnect`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrf || "", ...headersForHandle(reqHandle) },
      });
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== reqHandle) return;
        setError(body?.message || "Failed to disconnect app");
        return;
      }
      await loadData(true);
    } finally {
      if (getContextVersion() === reqVersion) {
        setBusyId(null);
      }
    }
  }

  const activeSessions = sessions.filter((s) => s.status === "active");
  const inactiveSessions = sessions.filter((s) => s.status !== "active");
  const displayError = error || overviewError;
  const activeCountDisplay = sessionsActiveCount ?? activeSessions.length;

  return (
    <div className="space-y-6">
      {displayError && (
        <div
          role="alert"
          data-testid="portal-error"
          className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-xs text-destructive"
        >
          {displayError}
        </div>
      )}

      {stepUpTarget && (
        <form
          onSubmit={(e) => void submitStepUpConfirm(e)}
          data-testid="session-step-up-form"
          className="rounded-lg border border-border bg-card px-4 py-3 flex flex-col sm:flex-row sm:items-center gap-2.5"
        >
          <input
            type="password"
            value={stepUpPassword}
            onChange={(e) => setStepUpPassword(e.target.value)}
            placeholder="Current password"
            autoComplete="current-password"
            required
            className="h-8 flex-1 rounded-md border border-input bg-background px-2.5 text-xs text-foreground"
          />
          <div className="flex items-center gap-2">
            <Button type="submit" size="sm" className="h-8 text-xs" disabled={stepUpBusy}>
              {stepUpBusy ? "Verifying..." : "Confirm & revoke"}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-8 text-xs"
              disabled={stepUpBusy}
              onClick={() => { setStepUpTarget(null); setStepUpPassword(""); setError(null); }}
            >
              Cancel
            </Button>
          </div>
        </form>
      )}

      {privacy && (
        <section
          aria-labelledby="privacy-posture-heading"
          className="rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-3"
          data-testid="owner-privacy-summary"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="size-4 text-muted-foreground" />
              <h2 id="privacy-posture-heading" className="text-sm font-medium text-foreground">
                Data sharing privacy
              </h2>
            </div>
            <Link to="/account/privacy" className="text-xs font-medium text-primary hover:underline">
              Manage privacy
            </Link>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            <div className="rounded-lg border border-border bg-secondary/20 px-3.5 py-2.5">
              <p className="text-xs text-muted-foreground">Email claim to apps</p>
              <p className="text-sm font-medium text-foreground mt-0.5">
                {privacy.shareEmail ? "Allowed when requested" : "Blocked for all apps"}
              </p>
            </div>
            <div className="rounded-lg border border-border bg-secondary/20 px-3.5 py-2.5">
              <p className="text-xs text-muted-foreground">Profile claim to apps</p>
              <p className="text-sm font-medium text-foreground mt-0.5">
                {privacy.shareProfile ? "Allowed when requested" : "Blocked for all apps"}
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Active Sessions & Browser History */}
      <section
        aria-labelledby="sessions-heading"
        className="rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-4"
        data-testid="owner-sessions-section"
      >
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <Globe className="size-4 text-muted-foreground" />
            <h2 id="sessions-heading" className="text-sm font-medium text-foreground">
              Active browser sessions
            </h2>
          </div>
          <div className="flex items-center gap-2.5">
            <span className="font-mono text-xs text-muted-foreground tabular-nums" data-testid="active-sessions-count">
              {activeCountDisplay} active{sessionsTotalCount > sessions.length ? ` · ${sessionsTotalCount} total` : ""}
            </span>
            {sessionsTotalPages > 1 && (
              <div className="inline-flex items-center gap-1" data-testid="sessions-pagination">
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 px-2 text-xs"
                  disabled={sessionsPage <= 1 || overviewLoading}
                  onClick={() => void fetchSessionsPage(sessionsPage - 1)}
                >
                  Prev
                </Button>
                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  {sessionsPage}/{sessionsTotalPages}
                </span>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 px-2 text-xs"
                  disabled={sessionsPage >= sessionsTotalPages || overviewLoading}
                  onClick={() => void fetchSessionsPage(sessionsPage + 1)}
                >
                  Next
                </Button>
              </div>
            )}
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground hover:text-foreground gap-1"
              disabled={refreshing || overviewLoading}
              onClick={() => void loadData(true)}
              aria-label="Refresh sessions"
            >
              <RefreshCw className={`size-3 ${refreshing ? "animate-spin" : ""}`} />
              Refresh
            </Button>
          </div>
        </div>

        {activeSessions.length === 0 ? (
          <p className="text-sm text-muted-foreground py-2">No active sessions found.</p>
        ) : (
          <ul className="divide-y divide-border rounded-lg border border-border overflow-hidden">
            {activeSessions.map((s) => {
              const device = summarizeUserAgent(s.label) ?? { title: "Browser session", isMobile: false };
              const created = formatTimestamp(s.createdAt);
              const lastActive = formatTimestamp(s.lastActiveAt);
              const expires = formatTimestamp(s.expiresAt);
              const DeviceIcon = device.isMobile ? Smartphone : Laptop;

              return (
                <li
                  key={s.sessionId}
                  data-testid={`session-row-${s.sessionId}`}
                  className="flex items-center justify-between gap-4 px-4 py-3 bg-card hover:bg-secondary/20 transition-colors"
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <DeviceIcon className="size-4 text-muted-foreground mt-0.5 shrink-0" />
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-sm font-medium text-foreground truncate">
                          {device.title}
                        </span>
                        {s.current && (
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-secondary px-2 py-0.5 text-[11px] font-medium text-foreground">
                            <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                            This session
                          </span>
                        )}
                      </div>
                      <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
                        {created ? `Signed in ${created}` : "Sign-in time not recorded"}
                        {lastActive ? ` · Last active ${lastActive}` : ""}
                        {expires ? ` · Expires ${expires}` : ""}
                      </p>
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={busyId === s.sessionId}
                    onClick={() => void revokeSession(s.sessionId, s.current)}
                    className="shrink-0 h-8 text-xs"
                    data-testid={`revoke-session-${s.sessionId}`}
                  >
                    {busyId === s.sessionId ? "Revoking..." : s.current ? "Sign out" : "Revoke"}
                  </Button>
                </li>
              );
            })}
          </ul>
        )}

        {inactiveSessions.length > 0 && (
          <div className="pt-1">
            <button
              type="button"
              onClick={() => setShowHistory((v) => !v)}
              aria-expanded={showHistory}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground transition-colors cursor-pointer"
            >
              {showHistory ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
              Inactive sessions ({inactiveSessions.length})
            </button>
            {showHistory && (
              <ul className="mt-2 divide-y divide-border rounded-lg border border-border overflow-hidden opacity-85">
                {inactiveSessions.map((s) => {
                  const device = summarizeUserAgent(s.label) ?? { title: "Browser session", isMobile: false };
                  const created = formatTimestamp(s.createdAt);
                  const expires = formatTimestamp(s.expiresAt);
                  return (
                    <li
                      key={s.sessionId}
                      data-testid={`session-history-row-${s.sessionId}`}
                      className="flex items-center justify-between gap-3 px-4 py-2.5 bg-background/60 text-xs"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <p className="font-medium text-muted-foreground truncate">{device.title}</p>
                        <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
                          {created ? `Signed in ${created}` : "Sign-in time not recorded"}
                          {expires ? ` · Expired ${expires}` : ""}
                        </p>
                      </div>
                      <Badge variant={s.status === "revoked" ? "destructive" : "outline"} className="text-[10px] shrink-0">
                        {statusLabel(s.status)}
                      </Badge>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}
      </section>

      {/* Connected Apps & Granted Scopes */}
      <section
        aria-labelledby="apps-heading"
        className="rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-4"
        data-testid="owner-apps-section"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AppWindow className="size-4 text-muted-foreground" />
            <h2 id="apps-heading" className="text-sm font-medium text-foreground">
              Connected apps
            </h2>
          </div>
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {apps.length} {apps.length === 1 ? "app" : "apps"}
          </span>
        </div>

        {apps.length === 0 ? (
          <p className="text-sm text-muted-foreground py-2">
            No third-party apps currently have access to this account.
          </p>
        ) : (
          <ul className="divide-y divide-border rounded-lg border border-border overflow-hidden">
            {apps.map((a) => (
              <li
                key={a.clientId}
                data-testid={`app-row-${a.clientId}`}
                className="flex items-center justify-between gap-4 px-4 py-3 bg-card hover:bg-secondary/20 transition-colors"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-medium text-foreground truncate">{a.name}</span>
                    <span className="text-xs text-muted-foreground">({a.status})</span>
                  </div>
                  <p className="font-mono text-[11px] text-muted-foreground truncate">
                    Client ID: {a.clientId}
                  </p>
                  {a.scopes.length > 0 && (
                    <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
                      {a.scopes.map((scope) => (
                        <span
                          key={scope}
                          className="rounded-md border border-border bg-secondary/40 px-2 py-0.5 font-mono text-[11px] text-muted-foreground"
                        >
                          {scope}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={busyId === a.clientId}
                  onClick={() => void disconnectApp(a.clientId)}
                  className="shrink-0 h-8 text-xs hover:text-destructive"
                  data-testid={`disconnect-app-${a.clientId}`}
                >
                  {busyId === a.clientId ? "Disconnecting..." : "Disconnect"}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
