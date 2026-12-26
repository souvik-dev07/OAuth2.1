import React, { useMemo, useState } from 'react';
import { Check, Columns3, Copy, ShieldCheck, ArrowUpDown } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Pagination, PaginationContent, PaginationEllipsis, PaginationItem, PaginationLink, PaginationNext, PaginationPrevious } from '@/components/ui/pagination';
import type { OAuthClient } from '@/lib/adminStore-types';
import { ClientPolicyBadges } from './ClientPolicyBadges';
import { ClientDetailDrawer } from './ClientDetailDrawer';

type TableDensity = 'compact' | 'default' | 'comfortable';
type SortMode = 'newest' | 'name' | 'status';

interface ColumnPrefs {
  clientId: boolean;
  policy: boolean;
  created: boolean;
}

const DENSITY_KEY = 'mauth.ui.clients.density';
const COLUMNS_KEY = 'mauth.ui.clients.columns';

function readDensity(): TableDensity {
  try {
    const v = localStorage.getItem(DENSITY_KEY);
    if (v === 'compact' || v === 'default' || v === 'comfortable') return v;
  } catch { /* ignore */ }
  return 'default';
}

function readColumns(): ColumnPrefs {
  try {
    const raw = localStorage.getItem(COLUMNS_KEY);
    if (raw) {
      const p = JSON.parse(raw) as Partial<ColumnPrefs>;
      return {
        clientId: p.clientId !== false,
        policy: p.policy !== false,
        created: p.created !== false,
      };
    }
  } catch { /* ignore */ }
  return { clientId: true, policy: true, created: true };
}

function formatAppDate(isoString?: string | Date) {
  if (!isoString) return { dateStr: '—', timeStr: '', fullIso: '' };
  try {
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return { dateStr: '—', timeStr: '', fullIso: '' };
    return {
      dateStr: d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }),
      timeStr: d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }),
      fullIso: d.toISOString(),
    };
  } catch {
    return { dateStr: '—', timeStr: '', fullIso: '' };
  }
}

interface AdminClientsTableProps {
  clients: OAuthClient[];
  totalItems: number;
  currentPage: number;
  setCurrentPage: React.Dispatch<React.SetStateAction<number>>;
  pageSize: number;
  setPageSize: (n: number) => void;
  totalPages: number;
  selectedClient: OAuthClient | null;
  setSelectedClient: React.Dispatch<React.SetStateAction<OAuthClient | null>>;
  copiedId: string | null;
  copyClientId: (id: string, e: React.MouseEvent) => void;
  onEdit: (client: OAuthClient) => void;
  onDelete: (client: OAuthClient) => void;
}

export const AdminClientsTable: React.FC<AdminClientsTableProps> = ({
  clients, totalItems, currentPage, setCurrentPage, pageSize, setPageSize, totalPages,
  selectedClient, setSelectedClient, copiedId, copyClientId, onEdit, onDelete,
}) => {
  const [density, setDensity] = useState<TableDensity>(readDensity);
  const [columns, setColumns] = useState<ColumnPrefs>(readColumns);
  const [sortMode, setSortMode] = useState<SortMode>('newest');
  const [showColMenu, setShowColMenu] = useState(false);

  const updateDensity = (next: TableDensity) => {
    setDensity(next);
    try { localStorage.setItem(DENSITY_KEY, next); } catch { /* ignore */ }
  };

  const toggleColumn = (key: keyof ColumnPrefs) => {
    setColumns((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      try { localStorage.setItem(COLUMNS_KEY, JSON.stringify(next)); } catch { /* ignore */ }
      return next;
    });
  };

  const sortedClients = useMemo(() => {
    const copy = [...clients];
    if (sortMode === 'name') {
      copy.sort((a, b) => a.client_name.localeCompare(b.client_name));
    } else if (sortMode === 'status') {
      copy.sort((a, b) => Number(Boolean(a.disabled)) - Number(Boolean(b.disabled)));
    }
    return copy;
  }, [clients, sortMode]);

  const cellPad = density === 'compact' ? 'py-2' : density === 'comfortable' ? 'py-4.5' : 'py-3.5';

  const getPageNumbers = () => {
    if (totalPages <= 5) return Array.from({ length: totalPages }, (_, i) => i + 1);
    const pages: (number | 'ellipsis')[] = [1];
    if (currentPage > 3) pages.push('ellipsis');
    for (let i = Math.max(2, currentPage - 1); i <= Math.min(totalPages - 1, currentPage + 1); i++) pages.push(i);
    if (currentPage < totalPages - 2) pages.push('ellipsis');
    pages.push(totalPages);
    return pages;
  };

  return (
    <div className="space-y-4">
      {/* View controls: Sort, Columns, Density */}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <p className="text-xs text-muted-foreground">
          Click any application to open its integration drawer.
        </p>
        <div className="flex items-center gap-2 relative">
          <Select value={sortMode} onValueChange={(v) => setSortMode(v as SortMode)}>
            <SelectTrigger className="h-8 w-[140px] text-xs" aria-label="Sort applications">
              <ArrowUpDown className="size-3 mr-1.5 text-muted-foreground" />
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="newest" className="text-xs">Newest first</SelectItem>
              <SelectItem value="name" className="text-xs">Name (A–Z)</SelectItem>
              <SelectItem value="status" className="text-xs">Active first</SelectItem>
            </SelectContent>
          </Select>

          <Select value={density} onValueChange={(v) => updateDensity(v as TableDensity)}>
            <SelectTrigger className="h-8 w-[124px] text-xs" aria-label="Table density">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="compact" className="text-xs">Compact</SelectItem>
              <SelectItem value="default" className="text-xs">Default</SelectItem>
              <SelectItem value="comfortable" className="text-xs">Comfortable</SelectItem>
            </SelectContent>
          </Select>

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 text-xs gap-1.5"
            aria-expanded={showColMenu}
            onClick={() => setShowColMenu((v) => !v)}
          >
            <Columns3 className="size-3.5" />
            Columns
          </Button>
          {showColMenu && (
            <div className="absolute right-0 top-9 z-30 w-44 rounded-lg border border-border bg-popover p-2 shadow-[var(--shadow-floating)] space-y-1">
              {([
                ['clientId', 'Client ID'],
                ['policy', 'Policy & status'],
                ['created', 'Created date'],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => toggleColumn(key)}
                  className="w-full flex items-center justify-between px-2 py-1.5 rounded text-xs text-foreground hover:bg-secondary cursor-pointer"
                >
                  <span>{label}</span>
                  {columns[key] && <Check className="size-3.5 text-primary" />}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Mobile Cards */}
      <div className="md:hidden space-y-3">
        {sortedClients.map((c) => {
          const isSelected = selectedClient?.client_id === c.client_id;
          const { dateStr, timeStr } = formatAppDate(c.createdAt || c.created_at);
          return (
            <Card key={c.client_id} className={`transition-colors border border-border cursor-pointer ${isSelected ? 'bg-secondary/40 ring-1 ring-primary/40' : 'bg-card'}`} onClick={() => setSelectedClient(c)}>
              <CardContent className="p-4 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1.5">
                    <h3 className="font-sans font-medium text-foreground text-sm truncate">{c.client_name}</h3>
                    <ClientPolicyBadges client={c} />
                  </div>
                  <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${c.disabled ? 'text-destructive' : 'text-success'}`}>
                    <span className={`size-1.5 rounded-full ${c.disabled ? 'bg-destructive' : 'bg-success'}`} />
                    {c.disabled ? 'Disabled' : 'Active'}
                  </span>
                </div>
                <div className="flex items-center justify-between pt-1 text-xs text-muted-foreground">
                  <span className="tabular-nums">{dateStr} {timeStr}</span>
                  <div className="flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                    <Button size="sm" variant="outline" className="h-8 px-2.5 text-xs rounded-md" onClick={() => onEdit(c)}>Edit</Button>
                    <Button size="sm" variant="ghost" className="h-8 px-2.5 text-xs rounded-md text-destructive hover:bg-destructive/10" onClick={() => onDelete(c)}>Revoke</Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Desktop Table */}
      <div className="hidden md:block border border-border rounded-xl overflow-hidden bg-card">
        <Table>
          <TableHeader className="bg-secondary/40 border-b border-border">
            <TableRow>
              <TableHead scope="col" className="text-xs font-medium text-muted-foreground">Application</TableHead>
              {columns.clientId && <TableHead scope="col" className="text-xs font-medium text-muted-foreground">Client ID</TableHead>}
              {columns.policy && <TableHead scope="col" className="text-xs font-medium text-muted-foreground">Policy & status</TableHead>}
              {columns.created && <TableHead scope="col" className="text-xs font-medium text-muted-foreground">Created</TableHead>}
              <TableHead scope="col" className="text-right text-xs font-medium text-muted-foreground">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {sortedClients.map((c) => {
              const isSelected = selectedClient?.client_id === c.client_id;
              const { dateStr, timeStr, fullIso } = formatAppDate(c.createdAt || c.created_at);
              return (
                <TableRow
                  key={c.client_id}
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedClient(c);
                    }
                  }}
                  className={`cursor-pointer transition-colors border-b border-border/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring ${isSelected ? 'bg-secondary/60' : 'hover:bg-secondary/30'}`}
                  onClick={() => setSelectedClient(c)}
                >
                  <TableCell className={`font-medium ${cellPad}`}>
                    <div className="flex items-center gap-3">
                      <div className="size-9 rounded-lg bg-secondary border border-border flex items-center justify-center font-mono text-xs text-foreground font-semibold uppercase shrink-0">
                        {c.client_name.substring(0, 2)}
                      </div>
                      <div className="min-w-0">
                        <span className="font-sans font-medium text-foreground text-sm block truncate">{c.client_name}</span>
                        <span className={`inline-flex items-center gap-1 text-[11px] font-medium ${c.disabled ? 'text-destructive' : 'text-success'}`}>
                          <span className={`size-1.5 rounded-full ${c.disabled ? 'bg-destructive' : 'bg-success'}`} />
                          {c.disabled ? 'Disabled' : 'Active'}
                        </span>
                      </div>
                    </div>
                  </TableCell>
                  {columns.clientId && (
                    <TableCell className={cellPad}>
                      <div className="flex items-center gap-1.5">
                        <code className="font-mono text-xs bg-secondary/70 px-2 py-1 rounded-md text-muted-foreground border border-border tabular-nums">
                          {c.client_id.slice(0, 8)}…{c.client_id.slice(-4)}
                        </code>
                        <Button variant="ghost" size="icon" className="size-7 rounded-md text-muted-foreground hover:text-foreground" onClick={(e) => copyClientId(c.client_id, e)} aria-label="Copy Client ID">
                          {copiedId === c.client_id ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                        </Button>
                      </div>
                    </TableCell>
                  )}
                  {columns.policy && (
                    <TableCell className={cellPad}>
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <ClientPolicyBadges client={c} />
                        {Boolean(c.has_custom_admins || c.hasCustomAdmins || c.adminEmail || c.adminUserId) && (
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <span className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-[11px] text-muted-foreground">
                                <ShieldCheck className="size-3" /> Admins
                              </span>
                            </TooltipTrigger>
                            <TooltipContent side="top">Assigned custom app admins</TooltipContent>
                          </Tooltip>
                        )}
                      </div>
                    </TableCell>
                  )}
                  {columns.created && (
                    <TableCell className={cellPad}>
                      {dateStr === '—' ? <span className="text-muted-foreground text-xs">—</span> : (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <div className="flex flex-col text-xs cursor-default tabular-nums">
                              <span className="font-medium text-foreground whitespace-nowrap">{dateStr}</span>
                              <span className="text-[11px] text-muted-foreground whitespace-nowrap">{timeStr}</span>
                            </div>
                          </TooltipTrigger>
                          <TooltipContent side="top" className="text-xs">Registered: {fullIso}</TooltipContent>
                        </Tooltip>
                      )}
                    </TableCell>
                  )}
                  <TableCell className={`text-right ${cellPad}`} onClick={(e) => e.stopPropagation()}>
                    <div className="flex justify-end gap-1.5">
                      <Button size="sm" variant="outline" className="h-8 px-2.5 text-xs rounded-md" onClick={() => onEdit(c)}>Edit</Button>
                      <Button size="sm" variant="ghost" className="h-8 px-2.5 text-xs rounded-md text-destructive hover:bg-destructive/10" onClick={() => onDelete(c)}>Revoke</Button>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>

      {/* Pagination */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-4 border border-border rounded-xl bg-card px-5 py-3">
        <div className="flex items-center gap-4 text-xs text-muted-foreground flex-wrap">
          <span className="tabular-nums">
            Showing <span className="text-foreground font-medium">{totalItems === 0 ? 0 : (currentPage - 1) * pageSize + 1}</span>–<span className="text-foreground font-medium">{Math.min(currentPage * pageSize, totalItems)}</span> of <span className="text-foreground font-medium">{totalItems}</span>
          </span>
          <Select value={String(pageSize)} onValueChange={(v) => setPageSize(Number(v))}>
            <SelectTrigger className="h-7 w-[92px] text-xs"><SelectValue /></SelectTrigger>
            <SelectContent>
              {[10, 20, 50].map((n) => <SelectItem key={n} value={String(n)} className="text-xs">{n} rows</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
        <Pagination className="w-auto mx-0">
          <PaginationContent>
            <PaginationItem>
              <PaginationPrevious onClick={() => setCurrentPage((p) => Math.max(1, p - 1))} className={currentPage <= 1 ? 'pointer-events-none opacity-40' : 'cursor-pointer'} />
            </PaginationItem>
            {getPageNumbers().map((page, i) => (
              <PaginationItem key={`${page}-${i}`}>
                {page === 'ellipsis' ? <PaginationEllipsis /> : (
                  <PaginationLink isActive={currentPage === page} onClick={() => setCurrentPage(page)} className="cursor-pointer tabular-nums">
                    {page}
                  </PaginationLink>
                )}
              </PaginationItem>
            ))}
            <PaginationItem>
              <PaginationNext onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))} className={currentPage >= totalPages ? 'pointer-events-none opacity-40' : 'cursor-pointer'} />
            </PaginationItem>
          </PaginationContent>
        </Pagination>
      </div>

      {/* Right-side Slide-Over Detail Drawer */}
      <ClientDetailDrawer
        client={selectedClient}
        onClose={() => setSelectedClient(null)}
        onEdit={onEdit}
        onDelete={onDelete}
      />
    </div>
  );
};
