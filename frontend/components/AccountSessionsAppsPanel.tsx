import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AppWindow, Globe, Laptop, ShieldCheck, Smartphone } from "lucide-react";
import { getOwnerContextHandle } from "@/lib/identityContext";
import { getCsrfToken } from "@/lib/csrf";
import { Button } from "@/components/ui/button";

function contextHeaders(): Record<string, string> {
  const h = getOwnerContextHandle();
  return h ? { "X-Identity-Context": h } : {};
}

interface OwnerSession {
  sessionId: string;
  current: boolean;
  label: string;
  createdAt: string | null;
  expiresAt?: string | null;
  status: string;
}

interface ConnectedApp {
  clientId: string;
  name: string;
  scopes: string[];
  status: string;
}

interface PrivacySummary {
  shareEmail: boolean;
  shareProfile: boolean;
  privacyVersion: number;
}

function summarizeDevice(userAgent: string): { title: string; isMobile: boolean } {
  const ua = userAgent.toLowerCase();
  const isMobile = /iphone|ipad|android|mobile/.test(ua);
  let browser = "Browser session";
  if (ua.includes("edg/")) browser = "Microsoft Edge";
  else if (ua.includes("chrome/") && !ua.includes("chromium")) browser = "Google Chrome";
  else if (ua.includes("firefox/")) browser = "Mozilla Firefox";
  else if (ua.includes("safari/") && !ua.includes("chrome")) browser = "Safari";

  let os = "";
  if (ua.includes("windows")) os = "Windows";
  else if (ua.includes("mac os") || ua.includes("macintosh")) os = "macOS";
  else if (ua.includes("android")) os = "Android";
  else if (ua.includes("iphone") || ua.includes("ipad")) os = "iOS";
  else if (ua.includes("linux")) os = "Linux";

  if (browser === "Browser session" && !os) {
    return { title: userAgent || "Browser session", isMobile };
  }
  return { title: os ? `${browser} on ${os}` : browser, isMobile };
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

export function AccountSessionsAppsPanel() {
  const [sessions, setSessions] = useState<OwnerSession[]>([]);
  const [apps, setApps] = useState<ConnectedApp[]>([]);
  const [privacy, setPrivacy] = useState<PrivacySummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setError(null);
    const headers = contextHeaders();
    const [sRes, aRes, pRes] = await Promise.all([
      fetch("/api/identity/sessions", { credentials: "include", headers }),
      fetch("/api/identity/apps", { credentials: "include", headers }),
      fetch("/api/identity/privacy", { credentials: "include", headers }),
    ]);
    if (sRes.ok) {
      const sJson = await sRes.json();
      setSessions(Array.isArray(sJson.sessions) ? sJson.sessions : []);
    }
    if (aRes.ok) {
      const aJson = await aRes.json();
      setApps(Array.isArray(aJson.apps) ? aJson.apps : []);
    }
    if (pRes.ok) {
      const pJson = await pRes.json();
      if (typeof pJson.shareEmail === "boolean" && typeof pJson.shareProfile === "boolean") {
        setPrivacy({
          shareEmail: pJson.shareEmail,
          shareProfile: pJson.shareProfile,
          privacyVersion: typeof pJson.privacyVersion === "number" ? pJson.privacyVersion : 1,
        });
      }
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function revokeSession(sessionId: string) {
    setBusyId(sessionId);
    setError(null);
    try {
      const csrf = await getCsrfToken();
      const res = await fetch(`/api/identity/sessions/${encodeURIComponent(sessionId)}/revoke`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrf || "", ...contextHeaders() },
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        setError(body?.message || "Failed to revoke session");
        return;
      }
      await loadData();
    } finally {
      setBusyId(null);
    }
  }

  async function disconnectApp(clientId: string) {
    setBusyId(clientId);
    setError(null);
    try {
      const csrf = await getCsrfToken();
      const res = await fetch(`/api/identity/apps/${encodeURIComponent(clientId)}/disconnect`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrf || "", ...contextHeaders() },
      });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        setError(body?.message || "Failed to disconnect app");
        return;
      }
      await loadData();
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div
          role="alert"
          data-testid="portal-error"
          className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-xs text-destructive"
        >
          {error}
        </div>
      )}

      {/* Privacy & Claim Sharing Posture */}
      {privacy && (
        <section
          aria-labelledby="privacy-posture-heading"
          className="rounded-xl border border-border bg-card p-5 space-y-3"
          data-testid="owner-privacy-summary"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="size-4 text-muted-foreground" />
              <h2 id="privacy-posture-heading" className="text-sm font-medium text-foreground">
                Data sharing privacy
              </h2>
            </div>
            <Link
              to="/account/privacy"
              className="text-xs font-medium text-primary hover:underline"
            >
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

      {/* Signed-in Devices & Sessions */}
      <section
        aria-labelledby="sessions-heading"
        className="rounded-xl border border-border bg-card p-5 space-y-4"
        data-testid="owner-sessions-section"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Globe className="size-4 text-muted-foreground" />
            <h2 id="sessions-heading" className="text-sm font-medium text-foreground">
              Signed-in devices &amp; sessions
            </h2>
          </div>
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {sessions.length} {sessions.length === 1 ? "session" : "sessions"}
          </span>
        </div>

        {sessions.length === 0 ? (
          <p className="text-sm text-muted-foreground py-2">No active sessions found.</p>
        ) : (
          <ul className="divide-y divide-border rounded-lg border border-border overflow-hidden">
            {sessions.map((s) => {
              const device = summarizeDevice(s.label);
              const created = formatTimestamp(s.createdAt);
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
                        {s.current ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-secondary px-2 py-0.5 text-xs font-medium text-foreground">
                            <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                            This device
                          </span>
                        ) : (
                          <span className="text-xs text-muted-foreground">({s.status})</span>
                        )}
                      </div>
                      <p className="text-xs text-muted-foreground truncate" title={s.label}>
                        {s.label}
                      </p>
                      {(created || expires) && (
                        <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
                          {created ? `Signed in ${created}` : ""}
                          {created && expires ? " · " : ""}
                          {expires ? `Expires ${expires}` : ""}
                        </p>
                      )}
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={busyId === s.sessionId}
                    onClick={() => void revokeSession(s.sessionId)}
                    className="shrink-0 h-9"
                    data-testid={`revoke-session-${s.sessionId}`}
                  >
                    {busyId === s.sessionId ? "Revoking..." : "Revoke"}
                  </Button>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {/* Connected Apps & Granted Scopes */}
      <section
        aria-labelledby="apps-heading"
        className="rounded-xl border border-border bg-card p-5 space-y-4"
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
                  className="shrink-0 h-9 hover:text-destructive"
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
