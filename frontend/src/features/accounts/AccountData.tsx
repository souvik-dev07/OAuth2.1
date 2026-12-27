import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AccountChooser, type BrowserAccountEntry } from "@/components/AccountChooser";
import { AccountShell, AccountCenteredFrame } from "@/components/AccountShell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { csrfHeaders } from "@/lib/csrf";
import {
  clearOwnerContextHandle,
  getOwnerContextHandle,
  issueOwnerContext,
} from "@/lib/identityContext";
import { useAccountStore } from "@/lib/accountStore";

interface ExportStatus {
  jobId: string;
  status: string;
  expiresAt: string;
  downloadExpiresAt?: string | null;
  downloadAvailable?: boolean;
  errorCode?: string | null;
}

interface DeletionStatus {
  operationId: string;
  status: string;
  committedAt: string;
  updatedAt?: string;
}

export default function AccountData() {
  const account = useAccountStore((s) => s.account);
  const fetchAccount = useAccountStore((s) => s.fetchAccount);
  const resetStore = useAccountStore((s) => s.reset);
  const ownerLabel = account?.label ?? null;

  const [accounts, setAccounts] = useState<BrowserAccountEntry[]>([]);
  const [loading, setLoading] = useState(() => !useAccountStore.getState().account);
  const [error, setError] = useState<string | null>(null);

  const [exportJob, setExportJob] = useState<ExportStatus | null>(null);
  const [exportBusy, setExportBusy] = useState(false);

  const [confirmText, setConfirmText] = useState("");
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deletionReceipt, setDeletionReceipt] = useState<DeletionStatus | null>(null);

  const loadAccounts = useCallback(async () => {
    const res = await fetch("/api/identity/accounts", { credentials: "include" });
    const data = await res.json().catch(() => ({}));
    if (res.ok && Array.isArray(data.accounts)) setAccounts(data.accounts);
  }, []);

  const verifyContext = useCallback(async () => {
    if (useAccountStore.getState().account) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const me = await fetchAccount(false);
      if (!me) await loadAccounts();
    } finally {
      setLoading(false);
    }
  }, [fetchAccount, loadAccounts]);

  useEffect(() => {
    void verifyContext();
  }, [verifyContext]);

  const refreshExportStatus = useCallback(async (jobId: string) => {
    const handle = getOwnerContextHandle();
    if (!handle) return;
    const res = await fetch(`/api/identity/me/export/${encodeURIComponent(jobId)}`, {
      credentials: "include",
      headers: { "X-Identity-Context": handle },
    });
    if (res.ok) {
      setExportJob((await res.json()) as ExportStatus);
    }
  }, []);

  useEffect(() => {
    if (!exportJob || (exportJob.status !== "queued" && exportJob.status !== "processing")) {
      return;
    }
    const id = setInterval(() => {
      void refreshExportStatus(exportJob.jobId);
    }, 1500);
    return () => clearInterval(id);
  }, [exportJob, refreshExportStatus]);

  async function handleSelectAccount(entryId: string) {
    setError(null);
    try {
      const issued = await issueOwnerContext(entryId);
      if (!issued.applied) return;
      resetStore();
      await fetchAccount(true);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to select account");
    }
  }

  async function handleRequestExport() {
    const handle = getOwnerContextHandle();
    if (!handle) return;
    setExportBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/identity/me/export", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-Identity-Context": handle, ...csrfHeaders() },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.message || data.error || "Failed to request export");
      }
      setExportJob(data as ExportStatus);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to request export");
    } finally {
      setExportBusy(false);
    }
  }

  async function handleDownloadExport() {
    const handle = getOwnerContextHandle();
    if (!handle || !exportJob) return;
    setError(null);
    const res = await fetch(`/api/identity/me/export/${encodeURIComponent(exportJob.jobId)}/download`, {
      credentials: "include",
      headers: { "X-Identity-Context": handle },
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      setError(data.message || data.error || "Export download unavailable");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `swyra-account-export-${exportJob.jobId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleRequestDeletion() {
    const handle = getOwnerContextHandle();
    if (!handle) return;
    setDeleteBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/identity/me/deletion", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-Identity-Context": handle, ...csrfHeaders() },
        body: JSON.stringify({ confirmation: confirmText.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.message || data.error || "Failed to initiate account deletion");
      }
      clearOwnerContextHandle();
      resetStore();
      setDeletionReceipt(data as DeletionStatus);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to initiate account deletion");
    } finally {
      setDeleteBusy(false);
    }
  }

  async function handleRefreshDeletionStatus() {
    setError(null);
    const res = await fetch("/api/identity/deletion/status", { credentials: "include" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.message || "Deletion status unavailable");
      return;
    }
    setDeletionReceipt(data as DeletionStatus);
  }

  if (loading) {
    return (
      <AccountShell activeSection="data">
        <div className="w-full space-y-6">
          <div className="h-40 rounded-2xl border border-border bg-card animate-pulse" />
          <div className="h-44 rounded-2xl border border-border bg-card animate-pulse" />
        </div>
      </AccountShell>
    );
  }

  if (deletionReceipt) {
    return (
      <AccountCenteredFrame>
        <div className="rounded-2xl border border-border bg-card p-6 sm:p-7 space-y-5 shadow-[var(--shadow-card)]">
          <div className="space-y-1.5">
            <h1 className="font-heading text-xl font-semibold tracking-tight text-foreground">
              Account deletion accepted
            </h1>
            <p className="text-xs text-muted-foreground">
              Your sessions have been revoked and deletion is now processing.
            </p>
          </div>
          <div className="rounded-xl border border-border bg-secondary/25 p-4 space-y-2 text-xs" data-testid="deletion-receipt-card">
            <p className="text-muted-foreground">
              Operation ID: <span className="font-mono text-foreground">{deletionReceipt.operationId}</span>
            </p>
            <p className="text-muted-foreground">
              Status: <span className="font-semibold text-foreground" data-testid="deletion-status-value">{deletionReceipt.status}</span>
            </p>
            <p className="text-muted-foreground tabular-nums">
              Committed: {deletionReceipt.committedAt}
            </p>
          </div>
          <div className="flex items-center gap-3 flex-wrap">
            <Button
              type="button"
              variant="outline"
              onClick={() => void handleRefreshDeletionStatus()}
              data-testid="refresh-deletion-status-btn"
              className="h-9 text-xs"
            >
              Refresh status
            </Button>
            <Link
              to="/account"
              className="inline-flex h-9 items-center justify-center rounded-md bg-primary px-4 text-xs font-medium text-primary-foreground hover:bg-primary/90 transition-colors"
            >
              Return to account chooser
            </Link>
          </div>
        </div>
      </AccountCenteredFrame>
    );
  }

  if (!ownerLabel) {
    return (
      <AccountCenteredFrame>
        <div className="rounded-2xl border border-border bg-card p-6 sm:p-7 shadow-[var(--shadow-card)]">
          <AccountChooser
            accounts={accounts}
            selectingEntryId={null}
            signingOutEntryId={null}
            error={error}
            onSelectAccount={handleSelectAccount}
            onSignOutAccount={async () => {}}
            onSignInAgain={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fdata&prompt=login"; }}
            onUseAnotherAccount={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fdata&prompt=login"; }}
          />
        </div>
      </AccountCenteredFrame>
    );
  }

  return (
    <AccountShell
      activeSection="data"
      title="Export & delete"
      subtitle="Export your encrypted identity records or permanently delete this account"
      accountLabel={ownerLabel}
    >
      <div className="w-full space-y-6">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-xs sm:text-sm text-destructive"
            data-testid="account-data-error"
          >
            {error}
          </div>
        )}

        <section className="rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-4">
          <div className="space-y-1.5">
            <h2 className="font-heading text-base font-semibold text-foreground">Export your data</h2>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Prepare an encrypted export of your profile, privacy preferences, app grants, and security history. Artifacts expire after 24 hours; downloads are valid for 5 minutes once ready.
            </p>
          </div>
          <div className="flex items-center gap-3 flex-wrap pt-1">
            <Button
              type="button"
              disabled={exportBusy}
              onClick={() => void handleRequestExport()}
              data-testid="request-export-btn"
              className="h-9 text-xs"
            >
              {exportBusy ? "Requesting..." : "Request data export"}
            </Button>
            {exportJob && (
              <Button
                type="button"
                variant="outline"
                onClick={() => void refreshExportStatus(exportJob.jobId)}
                data-testid="refresh-export-btn"
                className="h-9 text-xs"
              >
                Refresh status
              </Button>
            )}
          </div>
          {exportJob && (
            <div className="rounded-xl border border-border bg-muted/40 p-4 text-xs space-y-2" data-testid="export-job-card">
              <p className="text-muted-foreground">
                Job ID: <span className="font-mono text-foreground">{exportJob.jobId}</span>
              </p>
              <p className="text-muted-foreground">
                Status: <span className="font-semibold text-foreground" data-testid="export-job-status">{exportJob.status}</span>
              </p>
              {exportJob.downloadAvailable && (
                <Button
                  type="button"
                  size="sm"
                  onClick={() => void handleDownloadExport()}
                  data-testid="download-export-btn"
                >
                  Download export JSON
                </Button>
              )}
            </div>
          )}
        </section>

        <section className="rounded-2xl border border-destructive/40 bg-card p-5 sm:p-6 space-y-4">
          <div className="space-y-1.5">
            <h2 className="font-heading text-base font-semibold text-destructive">Delete account</h2>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Deleting this account immediately revokes its sessions and OAuth tokens, suppresses pending exports, and schedules irreversible key destruction. Other accounts in this browser stay active.
            </p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="delete-confirm-input">Type DELETE to confirm</Label>
            <Input
              id="delete-confirm-input"
              type="text"
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              placeholder="DELETE"
              data-testid="delete-confirm-input"
              className="h-10 max-w-xs"
            />
          </div>
          <Button
            type="button"
            variant="destructive"
            disabled={deleteBusy || confirmText.trim() !== "DELETE"}
            onClick={() => void handleRequestDeletion()}
            data-testid="confirm-delete-btn"
            className="h-9 text-xs"
          >
            {deleteBusy ? "Deleting..." : "Delete account permanently"}
          </Button>
        </section>
      </div>
    </AccountShell>
  );
}
