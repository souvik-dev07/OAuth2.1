import React, { useEffect, useState } from 'react';
import { NavLink } from 'react-router-dom';
import { Activity, AppWindow, ArrowRight, RefreshCw, ShieldCheck, Users, CheckCircle2 } from 'lucide-react';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { useAdminStore } from '@/lib/adminStore';
import { summarizeUserAgent } from '@/lib/userAgent';
import { usePageTitle } from '@/hooks/usePageTitle';
import { toast } from 'sonner';

function formatRelativeTime(dateString?: string | null): string {
  if (!dateString) return '—';
  const date = new Date(dateString);
  const now = new Date();
  const diffSec = Math.floor((now.getTime() - date.getTime()) / 1000);
  if (diffSec < 0 || diffSec < 60) return 'Just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) return `${diffHour}h ago`;
  const diffDay = Math.floor(diffHour / 24);
  return `${diffDay}d ago`;
}

const StatCard = React.memo(
  ({ 
    label, 
    value, 
    loading, 
    icon, 
    helperText,
    accent = 'none',
  }: { 
    label: string; 
    value: number | null; 
    loading: boolean; 
    icon: React.ReactNode;
    helperText: string;
    accent?: 'none' | 'motorsport';
  }) => (
    <Card accent={accent} className="transition-colors duration-150 hover:border-primary/35 relative overflow-hidden">
      <CardContent className="p-5 sm:p-6">
        <div className="flex items-center justify-between mb-3">
          <span className="font-sans text-xs font-medium text-muted-foreground">
            {label}
          </span>
          <div className="size-8 rounded-lg bg-secondary border border-border flex items-center justify-center text-muted-foreground">
            {icon}
          </div>
        </div>

        {loading ? (
          <div className="h-8 w-20 rounded-md bg-secondary animate-pulse mt-1" />
        ) : (
          <div className="font-heading text-3xl leading-tight font-semibold text-foreground tracking-tight tabular-nums">
            {value ?? '—'}
          </div>
        )}

        <div className="mt-2 font-sans text-xs text-muted-foreground tabular-nums">
          {helperText}
        </div>
      </CardContent>
    </Card>
  )
);

export const AdminDashboard: React.FC = () => {
  usePageTitle('Overview');

  const { data: stats, loading: statsLoading } = useAdminStore((state) => state.stats);
  const { data: clients } = useAdminStore((state) => state.clients);
  const fetchStats = useAdminStore((state) => state.fetchStats);
  const fetchClients = useAdminStore((state) => state.fetchClients);

  const [copiedEndpoint, setCopiedEndpoint] = useState<string | null>(null);
  const copyTimeoutRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    void fetchStats();
    void fetchClients();
    return () => {
      if (copyTimeoutRef.current) clearTimeout(copyTimeoutRef.current);
    };
  }, [fetchStats, fetchClients]);

  const copyToClipboard = async (text: string, label: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
    } catch {
      // Headless / unprivileged clipboard write fallback
    }
    setCopiedEndpoint(label);
    toast.success(`${label} copied to clipboard`);
    if (copyTimeoutRef.current) clearTimeout(copyTimeoutRef.current);
    copyTimeoutRef.current = setTimeout(() => setCopiedEndpoint(null), 1600);
  };

  const recentActivity = stats?.recentActivity || [];
  const clientList = (clients || []).slice(0, 3);

  return (
    <div className="flex flex-col gap-6 sm:gap-8">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-heading text-2xl sm:text-3xl font-semibold text-foreground tracking-tight leading-tight">
            Overview
          </h1>
          <p className="mt-1 font-sans text-sm text-muted-foreground max-w-2xl">
            Monitor registered applications, user accounts, and authentication protocol settings.
          </p>
        </div>

        <div className="flex items-center gap-2.5 self-start sm:self-auto shrink-0">
          <NavLink to="/admin/setup">
            <Button variant="outline" size="sm" className="h-9 px-3.5 text-xs">
              Setup guide
            </Button>
          </NavLink>
          <Button 
            variant="outline" 
            size="sm" 
            onClick={() => {
              void fetchStats(true);
              void fetchClients(true);
            }} 
            disabled={statsLoading}
            className="h-9 px-3.5 self-start sm:self-auto shrink-0 gap-1.5"
          >
            <RefreshCw className={`size-3.5 ${statsLoading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </div>
      </div>

      {/* 4 KPI Metrics Row */}
      <div className="grid gap-4 sm:gap-5 grid-cols-1 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Applications"
          value={stats?.totalClients ?? null}
          loading={statsLoading && !stats}
          helperText={`${stats?.activeClients ?? 0} active`}
          accent="motorsport"
          icon={<AppWindow className="size-4" />}
        />
        <StatCard
          label="Users"
          value={stats?.totalUsers ?? null}
          loading={statsLoading && !stats}
          helperText="Enrolled platform accounts"
          icon={<Users className="size-4" />}
        />
        <StatCard
          label="New sessions (24h)"
          value={stats?.recentLogins ?? null}
          loading={statsLoading && !stats}
          helperText="Created in the last 24 hours"
          icon={<Activity className="size-4" />}
        />
        <StatCard
          label="Active sessions"
          value={stats?.activeSessions ?? null}
          loading={statsLoading && !stats}
          helperText="Currently valid sessions"
          icon={<CheckCircle2 className="size-4" />}
        />
      </div>

      {/* Cockpit Layout: Left Main Column & Right Architecture Column */}
      <div className="grid gap-6 grid-cols-1 lg:grid-cols-12 items-start">
        {/* Left Column (7 cols): Recent Authentication Activity & Registered Apps */}
        <div className="lg:col-span-7 flex flex-col gap-6">
          {/* Recent Sign-Ins Ledger */}
          <Card className="flex flex-col flex-1">
            <CardContent className="p-5 sm:p-6 flex flex-col flex-1">
              <div className="flex items-center justify-between pb-3.5 border-b border-border/60">
                <div>
                  <h2 className="font-heading text-base sm:text-lg font-medium text-foreground">
                    Recent sign ins
                  </h2>
                  <p className="font-sans text-xs text-muted-foreground mt-0.5">
                    Most recent user authentication sessions
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs text-muted-foreground">
                    {recentActivity.length} logged
                  </span>
                  <NavLink
                    to="/admin/logs"
                    className="inline-flex items-center gap-1 font-sans text-xs text-primary hover:underline font-medium"
                  >
                    View audit logs
                    <ArrowRight className="size-3" />
                  </NavLink>
                </div>
              </div>

              {recentActivity.length === 0 ? (
                <div className="py-12 my-auto text-center font-sans text-sm text-muted-foreground flex flex-col items-center justify-center flex-1">
                  <div className="size-10 rounded-full bg-secondary border border-border flex items-center justify-center text-muted-foreground mb-3">
                    <ShieldCheck className="size-4" />
                  </div>
                  <span>No recent sign-ins recorded.</span>
                </div>
              ) : (
                <div className="divide-y divide-border/40 pt-1 flex-1">
                  {recentActivity.map((activity, idx) => {
                    const date = activity.timestamp ? new Date(activity.timestamp) : null;
                    const absoluteTime = date ? `${date.toISOString()} (${date.toUTCString()})` : '';
                    const device = summarizeUserAgent(activity.userAgent);
                    return (
                      <div key={activity.id || idx} className="py-3 px-2 rounded-md hover:bg-secondary/40 transition-colors duration-120 flex items-center justify-between gap-3 text-xs font-sans">
                        <div className="flex items-center gap-3 min-w-0">
                          <div className="size-2 rounded-full bg-success shrink-0" />
                          <div className="min-w-0">
                            <span className="font-mono font-medium text-foreground block truncate tabular-nums">
                              {activity.ipAddress || 'IP unavailable'}
                            </span>
                            <span className="text-muted-foreground text-xs block truncate" title={activity.userAgent || undefined}>
                              {device ? device.title : 'Browser not recorded'}
                            </span>
                          </div>
                        </div>

                        <div className="flex items-center gap-3 shrink-0">
                          <time 
                            dateTime={activity.timestamp || undefined} 
                            title={absoluteTime}
                            className="text-muted-foreground font-mono text-xs shrink-0 tabular-nums"
                          >
                            {formatRelativeTime(activity.timestamp)}
                          </time>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Registered Applications Quick-Matrix */}
          <Card className="mt-auto">
            <CardContent className="p-5 sm:p-6">
              <div className="flex items-center justify-between pb-3.5 border-b border-border/60">
                <div>
                  <h2 className="font-heading text-base sm:text-lg font-medium text-foreground">
                    Registered applications
                  </h2>
                  <p className="font-sans text-xs text-muted-foreground mt-0.5">
                    Active client identity and permission profiles
                  </p>
                </div>
                <NavLink
                  to="/admin/clients"
                  className="inline-flex items-center gap-1 font-sans text-xs text-primary hover:underline font-medium"
                >
                  Manage all ({clients?.length ?? 0})
                  <ArrowRight className="size-3" />
                </NavLink>
              </div>

              {clientList.length === 0 ? (
                <div className="py-8 text-center font-sans text-sm text-muted-foreground">
                  No applications registered yet.
                </div>
              ) : (
                <div className="divide-y divide-border/40 pt-1">
                  {clientList.map((client) => {
                    const isDev = Boolean(client.is_dev || client.isDev);
                    const isPublic = client.is_public !== false && client.isPublic !== false;
                    return (
                      <div key={client.client_id} className="py-3 px-2 rounded-md hover:bg-secondary/40 transition-colors duration-120 flex items-center justify-between gap-3 text-xs font-sans">
                        <div className="flex items-center gap-3 min-w-0">
                          <div className="size-8 rounded-md bg-secondary border border-border flex items-center justify-center font-mono text-xs font-semibold text-foreground uppercase shrink-0">
                            {client.client_name.substring(0, 2)}
                          </div>
                          <div className="min-w-0">
                            <span className="font-sans font-medium text-foreground text-sm block truncate">
                              {client.client_name}
                            </span>
                            <code className="font-mono text-[11px] text-muted-foreground block truncate">
                              {client.client_id}
                            </code>
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <Badge variant={isDev ? 'warning' : 'secondary'} className="text-[10px]">
                            {isDev ? 'Development' : 'Production'}
                          </Badge>
                          <Badge variant="outline" className="text-[10px] hidden sm:inline-flex">
                            {isPublic ? 'Public' : 'Private'}
                          </Badge>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        {/* Right Column (5 cols): Protocol & Cryptographic Architecture */}
        <div className="lg:col-span-5 flex flex-col gap-6">
          {/* OAuth 2.1 Specification Cockpit Card */}
          <Card className="flex flex-col">
            <CardContent className="p-5 sm:p-6 flex flex-col gap-3">
              <div>
                <div className="flex items-center gap-3 pb-3.5 border-b border-border/60">
                  <div className="size-8 rounded-lg border border-border bg-secondary flex items-center justify-center text-primary shrink-0">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                      <path d="m9 12 2 2 4-4" />
                    </svg>
                  </div>
                  <div className="min-w-0">
                    <h3 className="font-heading text-base font-medium text-foreground tracking-tight truncate">
                      OAuth 2.1 Specification
                    </h3>
                    <p className="font-sans text-xs text-muted-foreground truncate">
                      RFC 6749 · RFC 7636 Protocol Standards
                    </p>
                  </div>
                </div>

                <div className="divide-y divide-border/40 font-sans text-xs pt-1">
                  <div className="flex items-center justify-between py-2.5">
                    <span className="text-muted-foreground">Grant Flow</span>
                    <span className="font-mono font-medium text-foreground">Authorization Code</span>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <span className="text-muted-foreground">PKCE Method</span>
                    <span className="font-mono font-medium text-foreground">S256 (SHA-256)</span>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <span className="text-muted-foreground">Token Security</span>
                    <span className="font-mono font-medium text-foreground">Family Rotation & Reuse Protection</span>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <span className="text-muted-foreground">Client Profiles</span>
                    <span className="font-mono font-medium text-foreground">Public & Confidential</span>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Keys & Discovery Cockpit Card */}
          <Card className="flex flex-col">
            <CardContent className="p-5 sm:p-6 flex flex-col gap-3">
              <div>
                <div className="flex items-center gap-3 pb-3.5 border-b border-border/60">
                  <div className="size-8 rounded-lg border border-border bg-secondary flex items-center justify-center text-primary shrink-0">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <circle cx="7.5" cy="15.5" r="5.5" />
                      <path d="m21 2-9.6 9.6" />
                      <path d="m15.5 7.5 3 3" />
                      <path d="M18.5 4.5 20 6" />
                    </svg>
                  </div>
                  <div className="min-w-0">
                    <h3 className="font-heading text-base font-medium text-foreground tracking-tight truncate">
                      Keys & Token Discovery
                    </h3>
                    <p className="font-sans text-xs text-muted-foreground truncate">
                      Asymmetric Signing & Keystore Endpoints
                    </p>
                  </div>
                </div>

                <div className="divide-y divide-border/40 font-sans text-xs pt-1">
                  <div className="flex items-center justify-between py-2.5">
                    <span className="text-muted-foreground">Signing Algorithm</span>
                    <span className="font-mono font-medium text-foreground">RS256</span>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <span className="text-muted-foreground">Key Format</span>
                    <span className="font-mono font-medium text-foreground">2048-bit RSA</span>
                  </div>
                  <div className="flex items-center justify-between py-2.5">
                    <span className="text-muted-foreground">JWKS Verification</span>
                    <span className="font-mono font-medium text-foreground">Offline RS256</span>
                  </div>
                </div>
              </div>

              <div className="pt-3 border-t border-border/40 space-y-2 mt-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted-foreground text-[11px] font-medium">Metadata Discovery URL</span>
                  <button
                    type="button"
                    onClick={() => void copyToClipboard('/.well-known/openid-configuration', 'Metadata URL')}
                    className="text-primary hover:underline font-mono text-[11px] font-medium cursor-pointer"
                  >
                    {copiedEndpoint === 'Metadata URL' ? 'Copied!' : 'Copy'}
                  </button>
                </div>
                <div className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-secondary/50 border border-border/70 font-mono text-[11px] text-foreground">
                  <span className="text-muted-foreground/80 select-none text-[10px] font-semibold">GET</span>
                  <span className="truncate flex-1">/.well-known/openid-configuration</span>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
};
