import React, { useEffect, useRef, useState, useMemo, useCallback } from 'react';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useAdminStore, type LogEntry, type LogsQuery } from '@/lib/adminStore';
import { usePageTitle } from '@/hooks/usePageTitle';
import { AlertCircle, Check, ChevronDown, ChevronRight, Copy, RefreshCw, RotateCcw, Search, Settings, X } from 'lucide-react';
import { summarizeUserAgent } from '@/lib/userAgent';
import { toast } from 'sonner';

type LogDensity = 'compact' | 'default';
const LOG_DENSITY_KEY = 'mauth.ui.logs.density';

function readLogDensity(): LogDensity {
  try {
    return localStorage.getItem(LOG_DENSITY_KEY) === 'compact' ? 'compact' : 'default';
  } catch {
    return 'default';
  }
}

function ipStatusBadge(status?: string): { label: string; variant: 'success' | 'warning' | 'secondary' | 'outline' } {
  switch (status) {
    case 'verified':
      return { label: 'Verified IP', variant: 'success' };
    case 'unverified_proxy':
      return { label: 'Unverified proxy', variant: 'warning' };
    case 'redacted':
      return { label: 'Redacted', variant: 'secondary' };
    default:
      return { label: 'Not recorded', variant: 'outline' };
  }
}

function formatDate(iso: string | null | undefined): { local: string; utc: string } {
  if (!iso) return { local: 'Unknown', utc: '' };
  try {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return { local: 'Unknown', utc: '' };
    const local = d.toLocaleString('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      timeZoneName: 'short',
    });
    return { local, utc: d.toUTCString() };
  } catch {
    return { local: 'Unknown', utc: '' };
  }
}

function getActionVariant(action: string): 'destructive' | 'secondary' {
  const lower = action.toLowerCase();
  if (lower.includes('fail') || lower.includes('error') || lower.includes('denied') || lower.includes('revoke')) {
    return 'destructive';
  }
  return 'secondary';
}

function formatActionLabel(action: string): string {
  switch (action) {
    case 'two_factor_challenge':
      return 'MFA Challenge';
    case 'two_factor_verify':
      return 'MFA Verification';
    case 'recovery_code_verify':
      return 'Recovery Code Verification';
    case 'sign_in':
      return 'Sign In';
    case 'user_sign_in':
      return 'Session Created';
    case 'session_revoked':
      return 'Session Revoked';
    case 'token_family_revoked_on_replay':
      return 'Token Replay Revoked';
    default:
      return action
        .replace(/_/g, ' ')
        .toLowerCase()
        .replace(/\b\w/g, (c) => c.toUpperCase());
  }
}

function getEventOutcome(log: LogEntry): { label: string; variant: 'success' | 'destructive' | 'outline' } {
  if (log.outcome) {
    const lower = log.outcome.toLowerCase().trim();
    if (lower === 'success') {
      return { label: 'Success', variant: 'success' };
    }
    if (lower === 'denied') {
      return { label: 'Denied', variant: 'destructive' };
    }
    if (lower === 'failed' || lower === 'failure' || lower === 'error') {
      return { label: 'Failed', variant: 'destructive' };
    }
    return { label: 'Unknown', variant: 'outline' };
  }
  return { label: 'Unknown', variant: 'outline' };
}

function getEventContext(log: LogEntry, isSystem: boolean): string {
  if (log.appName) return log.appName;
  if (log.applicationName) return log.applicationName;
  if (log.clientId) return log.clientId;
  if (isSystem || log.action.includes('admin') || log.action.includes('system')) {
    return 'Platform Console';
  }
  return 'Unknown application';
}

const COMMON_ACTIONS = [
  'all',
  'sign_in',
  'two_factor_challenge',
  'two_factor_verify',
  'recovery_code_verify',
  'user_sign_in',
  'session_revoked',
  'token_family_revoked_on_replay',
  'admin_login',
];

export const AdminLogs: React.FC = () => {
  usePageTitle('Audit logs');

  const { data, loading, error, totalCount, totalPages } = useAdminStore((state) => state.logs);
  const fetchLogs = useAdminStore((state) => state.fetchLogs);
  
  const logs: LogEntry[] = useMemo(() => {
    if (Array.isArray(data)) return data;
    return [];
  }, [data]);
  
  const [searchTerm, setSearchTerm] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [actionFilter, setActionFilter] = useState('all');
  const [outcomeFilter, setOutcomeFilter] = useState('all');
  const [density, setDensity] = useState<LogDensity>(readLogDensity);
  const [expandedRow, setExpandedRow] = useState<string | null>(null);
  const [copiedRow, setCopiedRow] = useState<string | null>(null);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const updateDensity = (next: LogDensity) => {
    setDensity(next);
    try { localStorage.setItem(LOG_DENSITY_KEY, next); } catch { /* ignore */ }
  };

  const copyPayload = async (rowKey: string, log: LogEntry) => {
    const safePayload = {
      eventId: log.eventId || null,
      source: log.source || 'auth_events',
      action: log.action,
      outcome: log.outcome || 'unknown',
      clientId: log.clientId || null,
      ipStatus: log.ipStatus || 'not_recorded',
      reason: log.reason || null,
      details: log.details || null,
    };
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(JSON.stringify(safePayload, null, 2));
    } catch { /* ignore */ }
    setCopiedRow(rowKey);
    toast.success('Event JSON copied');
    setTimeout(() => setCopiedRow((prev) => (prev === rowKey ? null : prev)), 1500);
  };

  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedSearch(searchTerm);
      setPage(1);
    }, 250);
    return () => clearTimeout(t);
  }, [searchTerm]);

  const loadData = useCallback((force = false) => {
    const query: LogsQuery = {
      page,
      limit: pageSize,
      search: debouncedSearch.trim() || undefined,
      action: actionFilter !== 'all' ? actionFilter : undefined,
      outcome: outcomeFilter !== 'all' ? outcomeFilter : undefined,
    };
    void fetchLogs(query, force);
  }, [page, pageSize, debouncedSearch, actionFilter, outcomeFilter, fetchLogs]);

  useEffect(() => {
    loadData();

    const startInterval = () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
      intervalRef.current = setInterval(() => {
        if (document.visibilityState !== 'hidden') {
          loadData(true);
        }
      }, 30_000);
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        loadData(true);
        startInterval();
      } else if (intervalRef.current) {
        clearInterval(intervalRef.current);
      }
    };

    startInterval();
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [loadData]);

  useEffect(() => {
    if (totalPages > 0 && page > totalPages) {
      setPage(totalPages);
    }
  }, [totalPages, page]);

  const actionTypes = useMemo(() => {
    const dynamicActions = logs.map((l) => l.action).filter(Boolean);
    return Array.from(new Set([...COMMON_ACTIONS, ...dynamicActions]));
  }, [logs]);

  const startEntry = totalCount === 0 ? 0 : (page - 1) * pageSize + 1;
  const endEntry = Math.min(page * pageSize, totalCount);

  return (
    <div className="flex flex-col flex-1">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-6 sm:mb-8">
        <div>
          <h1 className="font-heading text-2xl sm:text-3xl font-semibold text-foreground tracking-tight leading-tight">
            Audit logs
          </h1>
          <p className="mt-1 font-sans text-sm text-muted-foreground">
            Review sign in attempts, authorization events, and administrative security actions.
          </p>
        </div>
        
        <div className="flex items-center gap-2.5 self-start sm:self-auto flex-wrap">
          <Select value={density} onValueChange={(v) => updateDensity(v as LogDensity)}>
            <SelectTrigger className="h-9 w-[112px] text-xs" aria-label="Log row density">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="default" className="text-xs">Default</SelectItem>
              <SelectItem value="compact" className="text-xs">Compact</SelectItem>
            </SelectContent>
          </Select>

          <span className="hidden md:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-sans text-muted-foreground bg-secondary/40 border border-border">
            <RotateCcw className="size-3 text-muted-foreground" />
            30s auto refresh
          </span>

          <Button 
            variant="outline" 
            size="icon" 
            onClick={() => loadData(true)} 
            disabled={loading} 
            className="h-9 w-9 rounded-md shrink-0"
            aria-label="Refresh logs"
          >
            <RefreshCw className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />
          </Button>
        </div>
      </div>

      {/* Visible Error & Retry Banner */}
      {error && (
        <div className="mb-4 p-4 rounded-xl border border-destructive/30 bg-destructive/10 flex items-center justify-between gap-3 text-destructive">
          <div className="flex items-center gap-2.5 min-w-0">
            <AlertCircle className="size-5 shrink-0" />
            <p className="font-sans text-xs sm:text-sm font-medium truncate">
              {error}
            </p>
          </div>
          <Button 
            variant="outline" 
            size="sm" 
            onClick={() => loadData(true)}
            className="shrink-0 h-8 text-xs border-destructive/40 hover:bg-destructive/15 text-destructive"
          >
            Retry
          </Button>
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 p-3 rounded-xl bg-card border border-border shadow-2xs mb-4">
        <div className="flex flex-1 flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 size-4 text-muted-foreground pointer-events-none" />
            <Input
              type="text"
              placeholder="Search user, client, application, IP..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="pl-8.5 pr-8 h-9 text-xs"
              aria-label="Search audit logs"
            />
            {searchTerm && (
              <button
                type="button"
                onClick={() => setSearchTerm('')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground p-0.5 rounded cursor-pointer"
                aria-label="Clear search"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>

          <Select value={actionFilter} onValueChange={(val) => { setActionFilter(val); setPage(1); }}>
            <SelectTrigger className="w-full sm:w-[180px] h-9 text-xs">
              <SelectValue placeholder="All actions" />
            </SelectTrigger>
            <SelectContent>
              {actionTypes.map((a) => (
                <SelectItem key={a} value={a} className="text-xs">
                  {a === 'all' ? 'All actions' : formatActionLabel(a)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Select value={outcomeFilter} onValueChange={(val) => { setOutcomeFilter(val); setPage(1); }}>
            <SelectTrigger className="w-full sm:w-[130px] h-9 text-xs">
              <SelectValue placeholder="All outcomes" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all" className="text-xs">All outcomes</SelectItem>
              <SelectItem value="success" className="text-xs">Success</SelectItem>
              <SelectItem value="denied" className="text-xs">Denied</SelectItem>
              <SelectItem value="failure" className="text-xs">Failed</SelectItem>
              <SelectItem value="unknown" className="text-xs">Unknown</SelectItem>
            </SelectContent>
          </Select>

          <Select value={String(pageSize)} onValueChange={(val) => { setPageSize(Number(val)); setPage(1); }}>
            <SelectTrigger className="w-full sm:w-[110px] h-9 text-xs">
              <SelectValue placeholder="Page size" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="10" className="text-xs">10 rows</SelectItem>
              <SelectItem value="20" className="text-xs">20 rows</SelectItem>
              <SelectItem value="50" className="text-xs">50 rows</SelectItem>
              <SelectItem value="100" className="text-xs">100 rows</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <span className="font-mono text-xs text-muted-foreground text-right shrink-0">
          {totalCount} event{totalCount === 1 ? '' : 's'}
        </span>
      </div>

      {loading && logs.length === 0 ? (
        <div className="p-16 text-center flex flex-col items-center justify-center text-muted-foreground">
          <div className="size-7 animate-spin rounded-full border-2 border-primary border-t-transparent mb-3" />
          <span className="font-sans text-xs text-muted-foreground">Loading audit logs...</span>
        </div>
      ) : logs.length === 0 ? (
        <Card className="w-full">
          <CardContent className="p-12 text-center flex flex-col items-center justify-center">
            <p className="font-sans text-sm text-muted-foreground">No events match this filter.</p>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          {/* Mobile Events List (< md) */}
          <div className="md:hidden space-y-3">
            {logs.map((log, index) => {
              const { local, utc } = formatDate(log.createdAt);
              const isSystemAccount = !log.userEmail || log.userEmail.toLowerCase().includes('system') || log.userEmail.toLowerCase().includes('engine');
              const outcome = getEventOutcome(log);
              const context = getEventContext(log, isSystemAccount);

              return (
                <Card key={index} className="border border-border bg-card">
                  <CardContent className="p-4 space-y-2.5">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-muted-foreground" title={utc}>
                        {local}
                      </span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <Badge variant={outcome.variant === 'success' ? 'success' : outcome.variant === 'destructive' ? 'destructive' : 'outline'} className="text-[10px]">
                          {outcome.label}
                        </Badge>
                        <Badge variant={getActionVariant(log.action)} className="text-[10px]">
                          {formatActionLabel(log.action)}
                        </Badge>
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-1 text-xs">
                      <div className="flex items-center gap-2 min-w-0">
                        <div className="size-6 rounded-full bg-secondary border border-border flex items-center justify-center font-mono text-[10px] font-semibold text-foreground uppercase shrink-0">
                          {isSystemAccount ? 'S' : (log.userEmail ? log.userEmail.charAt(0) : 'U')}
                        </div>
                        <span className="font-medium text-foreground truncate">
                          {log.userEmail || log.userId || 'Unknown'}
                        </span>
                      </div>
                      <span className="text-muted-foreground shrink-0">{context}</span>
                    </div>

                    <div className="flex items-center justify-between pt-1 border-t border-border text-[11px] font-mono text-muted-foreground tabular-nums">
                      <span>IP address</span>
                      <span>{log.ipAddress && log.ipAddress.toLowerCase() !== 'unknown' ? log.ipAddress : 'Not recorded'}</span>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>

          {/* Desktop Table (>= md) with inline expandable inspector */}
          <div className="hidden md:block border border-border rounded-xl overflow-hidden bg-card">
            <Table>
              <TableHeader className="bg-secondary/40 border-b border-border">
                <TableRow>
                  <TableHead scope="col" className="w-[36px]" />
                  <TableHead scope="col" className="w-[196px] text-xs font-medium text-muted-foreground">Timestamp</TableHead>
                  <TableHead scope="col" className="text-xs font-medium text-muted-foreground">Subject</TableHead>
                  <TableHead scope="col" className="w-[168px] text-xs font-medium text-muted-foreground">Event</TableHead>
                  <TableHead scope="col" className="w-[144px] text-xs font-medium text-muted-foreground">Browser / OS</TableHead>
                  <TableHead scope="col" className="w-[100px] text-xs font-medium text-muted-foreground">Outcome</TableHead>
                  <TableHead scope="col" className="w-[148px] text-right text-xs font-medium text-muted-foreground">Network</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {logs.map((log, index) => {
                  const rowKey = log.eventId || `${log.action}-${log.createdAt || index}-${index}`;
                  const isOpen = expandedRow === rowKey;
                  const { local, utc } = formatDate(log.createdAt);
                  const isSystemAccount = !log.userEmail || log.userEmail.toLowerCase().includes('system') || log.userEmail.toLowerCase().includes('engine');
                  const outcome = getEventOutcome(log);
                  const context = getEventContext(log, isSystemAccount);
                  const device = summarizeUserAgent(log.userAgent);
                  const ipMeta = ipStatusBadge(log.ipStatus || (log.ipAddress ? 'verified' : 'not_recorded'));
                  const padY = density === 'compact' ? 'py-2' : 'py-3';

                  return (
                    <React.Fragment key={rowKey}>
                      <TableRow
                        tabIndex={0}
                        aria-expanded={isOpen}
                        onClick={() => setExpandedRow((prev) => (prev === rowKey ? null : rowKey))}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setExpandedRow((prev) => (prev === rowKey ? null : rowKey));
                          }
                        }}
                        className={`cursor-pointer transition-colors border-b border-border/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring ${isOpen ? 'bg-secondary/45' : 'hover:bg-secondary/30'}`}
                      >
                        <TableCell className={`${padY} pr-0 text-muted-foreground`}>
                          {isOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                        </TableCell>
                        <TableCell className={`font-mono text-xs text-muted-foreground ${padY} tabular-nums`} title={utc}>
                          {local}
                        </TableCell>
                        <TableCell className={padY}>
                          {log.userEmail ? (
                            <div className="flex items-center gap-2.5 min-w-0">
                              {isSystemAccount ? (
                                <div className="size-6 rounded-full bg-secondary border border-border flex items-center justify-center text-muted-foreground shrink-0">
                                  <Settings className="size-3" />
                                </div>
                              ) : (
                                <div className="size-6 rounded-full bg-secondary border border-border flex items-center justify-center font-mono text-[10px] font-semibold text-foreground uppercase shrink-0">
                                  {log.userEmail.charAt(0)}
                                </div>
                              )}
                              <span className="font-sans text-sm font-medium text-foreground truncate">{log.userEmail}</span>
                            </div>
                          ) : (
                            <div className="flex items-center gap-2.5">
                              <div className="size-6 rounded-full bg-secondary border border-border flex items-center justify-center text-muted-foreground shrink-0">
                                <Settings className="size-3" />
                              </div>
                              <code className="font-mono text-xs bg-secondary px-2 py-0.5 rounded border border-border text-muted-foreground truncate tabular-nums">
                                {log.userId ? `${log.userId.slice(0, 16)}…` : 'Redacted'}
                              </code>
                            </div>
                          )}
                        </TableCell>
                        <TableCell className={padY}>
                          <Badge variant={getActionVariant(log.action)}>
                            {formatActionLabel(log.action)}
                          </Badge>
                        </TableCell>
                        <TableCell className={`${padY} text-xs text-muted-foreground truncate max-w-[144px]`} title={log.userAgent || undefined}>
                          {device ? device.title : 'Not recorded'}
                        </TableCell>
                        <TableCell className={padY}>
                          <Badge
                            variant={outcome.variant === 'success' ? 'success' : outcome.variant === 'destructive' ? 'destructive' : 'outline'}
                            className="text-[11px]"
                          >
                            {outcome.label}
                          </Badge>
                        </TableCell>
                        <TableCell className={`text-right ${padY}`}>
                          {log.ipAddress && log.ipAddress.toLowerCase() !== 'unknown' ? (
                            <code className="font-mono text-xs text-muted-foreground tabular-nums">{log.ipAddress}</code>
                          ) : (
                            <Badge variant={ipMeta.variant} className="text-[10px]">{ipMeta.label}</Badge>
                          )}
                        </TableCell>
                      </TableRow>

                      {isOpen && (
                        <TableRow className="bg-background/70 hover:bg-background/70 border-b border-border">
                          <TableCell colSpan={7} className="p-4 sm:p-5">
                            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                              <div className="rounded-xl border border-border bg-card p-3.5 space-y-2 text-xs">
                                <p className="font-medium text-foreground pb-1 border-b border-border/60">Event provenance</p>
                                <div className="flex justify-between gap-3"><span className="text-muted-foreground">Event ID</span><code className="font-mono text-[11px] text-foreground truncate">{log.eventId || 'Not recorded'}</code></div>
                                <div className="flex justify-between gap-3"><span className="text-muted-foreground">Source</span><code className="font-mono text-[11px] text-foreground">{log.source || 'auth_events'}</code></div>
                                <div className="flex justify-between gap-3"><span className="text-muted-foreground">Context</span><span className="text-foreground truncate">{context}</span></div>
                                <div className="flex justify-between gap-3"><span className="text-muted-foreground">Timestamp (UTC)</span><code className="font-mono text-[11px] text-foreground tabular-nums">{utc || 'Not recorded'}</code></div>
                                <div className="flex justify-between gap-3"><span className="text-muted-foreground">IP provenance</span><Badge variant={ipMeta.variant} className="text-[10px]">{ipMeta.label}</Badge></div>
                                {log.reason && (
                                  <div className="flex justify-between gap-3"><span className="text-muted-foreground">Reason</span><code className="font-mono text-[11px] text-warning">{log.reason}</code></div>
                                )}
                              </div>
                              <div className="space-y-2">
                                <div className="flex items-center justify-between">
                                  <span className="text-xs font-medium text-foreground">Allowlisted event metadata</span>
                                  <Button type="button" size="sm" variant="outline" className="h-7 px-2.5 text-[11px] gap-1" onClick={(e) => { e.stopPropagation(); void copyPayload(rowKey, log); }}>
                                    {copiedRow === rowKey ? <Check className="size-3 text-success" /> : <Copy className="size-3" />}
                                    {copiedRow === rowKey ? 'Copied' : 'Copy JSON'}
                                  </Button>
                                </div>
                                <pre className="rounded-xl border border-border bg-card p-3.5 font-mono text-[11px] leading-relaxed text-foreground overflow-x-auto max-h-44">
                                  {JSON.stringify(
                                    {
                                      eventId: log.eventId || null,
                                      source: log.source || 'auth_events',
                                      action: log.action,
                                      outcome: log.outcome || 'unknown',
                                      clientId: log.clientId || null,
                                      ipStatus: log.ipStatus || (log.ipAddress ? 'verified' : 'not_recorded'),
                                      reason: log.reason || null,
                                      details: log.details || null,
                                    },
                                    null,
                                    2
                                  )}
                                </pre>
                              </div>
                            </div>
                          </TableCell>
                        </TableRow>
                      )}
                    </React.Fragment>
                  );
                })}
              </TableBody>
            </Table>
          </div>

          {/* Network provenance legend */}
          <div className="hidden md:flex items-center gap-3 flex-wrap rounded-xl border border-border bg-card px-4 py-2.5 text-[11px] text-muted-foreground">
            <span>Network legend:</span>
            <Badge variant="success" className="text-[10px]">Verified IP</Badge>
            <Badge variant="warning" className="text-[10px]">Unverified proxy (no TRUSTED_PROXY_CIDRS)</Badge>
            <Badge variant="secondary" className="text-[10px]">Redacted (privacy policy)</Badge>
            <Badge variant="outline" className="text-[10px]">Not recorded (legacy row)</Badge>
          </div>

          {/* Server-Side Pagination */}
          <div className="flex flex-col sm:flex-row items-center justify-between gap-3 border border-border rounded-xl bg-card px-5 py-3">
            <span className="font-sans text-xs text-muted-foreground">
              Showing <span className="text-foreground font-medium">{startEntry}</span> to <span className="text-foreground font-medium">{endEntry}</span> of <span className="text-foreground font-medium">{totalCount}</span> events
            </span>
            <div className="flex items-center gap-2">
              <span className="font-sans text-xs text-muted-foreground mr-1">
                Page {page} of {Math.max(1, totalPages)}
              </span>
              <Button 
                size="sm" 
                variant="outline" 
                className="h-8 px-3 text-xs rounded-md"
                disabled={page <= 1 || loading} 
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <Button 
                size="sm" 
                variant="outline" 
                className="h-8 px-3 text-xs rounded-md"
                disabled={page >= totalPages || loading} 
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
