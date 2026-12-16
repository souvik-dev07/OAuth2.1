import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AccountChooser, type BrowserAccountEntry } from "@/components/AccountChooser";
import { AccountShell } from "@/components/AccountShell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { csrfHeaders } from "@/lib/csrf";
import {
  clearOwnerContextHandle,
  fetchOwnerContextMe,
  getOwnerContextHandle,
  issueOwnerContext,
} from "@/lib/identityContext";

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
  const [accounts, setAccounts] = useState<BrowserAccountEntry[]>([]);
  const [ownerLabel, setOwnerLabel] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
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
    setLoading(true);
    try {
      const me = await fetchOwnerContextMe();
      setOwnerLabel(me.label);
    } catch {
      setOwnerLabel(null);
      await loadAccounts();
    } finally {
      setLoading(false);
    }
  }, [loadAccounts]);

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
      setOwnerLabel(issued.account.label);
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
      <div className="max-w-2xl mx-auto p-6">
        <p className="text-sm text-muted-foreground">Loading account data controls...</p>
      </div>
    );
  }

  if (deletionReceipt) {
    return (
      <div className="max-w-xl mx-auto p-6 space-y-4">
        <h1 className="text-2xl font-semibold">Account Deletion Accepted</h1>
        <div className="rounded-lg border p-4 space-y-2 text-sm" data-testid="deletion-receipt-card">
          <p>Operation ID: <span className="font-mono">{deletionReceipt.operationId}</span></p>
          <p>Status: <span className="font-semibold" data-testid="deletion-status-value">{deletionReceipt.status}</span></p>
          <p>Committed: {deletionReceipt.committedAt}</p>
        </div>
        <div className="flex gap-3">
          <button
            type="button"
            className="px-4 py-2 rounded border text-sm"
            onClick={() => void handleRefreshDeletionStatus()}
            data-testid="refresh-deletion-status-btn"
          >
            Refresh status
          </button>
          <Link to="/account" className="px-4 py-2 rounded bg-primary text-primary-foreground text-sm">
            Return to Account Chooser
          </Link>
        </div>
      </div>
    );
  }

  if (!ownerLabel) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4 bg-background">
        <div className="w-full max-w-md space-y-3">
          <AccountChooser
            accounts={accounts}
            selectingEntryId={null}
            signingOutEntryId={null}
            error={error}
            onSelectAccount={handleSelectAccount}
            onSignOutAccount={async () => {}}
            onSignInAgain={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fdata"; }}
            onUseAnotherAccount={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fdata"; }}
          />
        </div>
      </div>
    );
  }

  return (
    <AccountShell
      activeSection="data"
      title="Data Export & Account Deletion"
      subtitle="Export your encrypted identity records or permanently delete this account"
      accountLabel={ownerLabel}
    >
      <div className="max-w-2xl space-y-6">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
            data-testid="account-data-error"
          >
            {error}
          </div>
        )}

        <section className="rounded-xl border border-border bg-card p-6 space-y-4">
          <div className="space-y-1">
            <h2 className="font-heading text-base font-semibold text-foreground">Export Your Data</h2>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Prepare an encrypted export of your profile, privacy preferences, app grants, and security history. Artifacts expire after 24 hours; downloads are valid for 5 minutes once ready.
            </p>
          </div>
          <div className="flex items-center gap-3 flex-wrap">
            <Button
              type="button"
              disabled={exportBusy}
              onClick={() => void handleRequestExport()}
              data-testid="request-export-btn"
            >
              {exportBusy ? "Requesting..." : "Request Data Export"}
            </Button>
            {exportJob && (
              <Button
                type="button"
                variant="outline"
                onClick={() => void refreshExportStatus(exportJob.jobId)}
                data-testid="refresh-export-btn"
              >
                Refresh Status
              </Button>
            )}
          </div>
          {exportJob && (
            <div className="rounded-lg border border-border bg-muted/40 p-4 text-xs space-y-2" data-testid="export-job-card">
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
                  Download Export JSON
                </Button>
              )}
            </div>
          )}
        </section>

        <section className="rounded-xl border border-destructive/40 bg-card p-6 space-y-4">
          <div className="space-y-1">
            <h2 className="font-heading text-base font-semibold text-destructive">Delete Account</h2>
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
            />
          </div>
          <Button
            type="button"
            variant="destructive"
            disabled={deleteBusy || confirmText.trim() !== "DELETE"}
            onClick={() => void handleRequestDeletion()}
            data-testid="confirm-delete-btn"
          >
            {deleteBusy ? "Deleting..." : "Delete Account Permanently"}
          </Button>
        </section>
      </div>
    </AccountShell>
  );
}
