import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowLeftRight, Database, Lock, Shield, User } from "lucide-react";
import { AccountChooser, type BrowserAccountEntry } from "@/components/AccountChooser";
import { AccountTotpPanel } from "@/components/AccountTotpPanel";
import { AccountSessionsAppsPanel } from "@/components/AccountSessionsAppsPanel";
import { AccountTrustedDevicesPanel } from "@/components/AccountTrustedDevicesPanel";
import { Button } from "@/components/ui/button";
import { csrfHeaders } from "@/lib/csrf";
import { clearOwnerContextHandle, fetchOwnerContextMe, issueOwnerContext } from "@/lib/identityContext";

export default function AccountDashboard() {
  const [account, setAccount] = useState<{
    entryId: string;
    userId: string;
    label: string;
    expiresAt: string;
    totpEnabled?: boolean;
  } | null>(null);
  const [accounts, setAccounts] = useState<BrowserAccountEntry[]>([]);
  const [selectingEntryId, setSelectingEntryId] = useState<string | null>(null);
  const [signingOutEntryId, setSigningOutEntryId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadAccounts = useCallback(async () => {
    const res = await fetch("/api/identity/accounts", { credentials: "include" });
    const data = await res.json().catch(() => ({}));
    if (res.ok && Array.isArray(data.accounts)) setAccounts(data.accounts);
  }, []);

  useEffect(() => {
    fetchOwnerContextMe()
      .then((me) => setAccount(me))
      .catch(() => {
        setAccount(null);
        void loadAccounts();
      });
  }, [loadAccounts]);

  async function handleSelect(entryId: string) {
    setError(null);
    setSelectingEntryId(entryId);
    try {
      await issueOwnerContext(entryId);
      const me = await fetchOwnerContextMe();
      setAccount(me);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to open account dashboard");
    } finally {
      setSelectingEntryId(null);
    }
  }

  async function handleSignOut(entryId: string) {
    setSigningOutEntryId(entryId);
    try {
      await fetch("/api/identity/accounts/sign-out", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", ...csrfHeaders() },
        body: JSON.stringify({ entryId }),
      });
      await loadAccounts();
    } finally {
      setSigningOutEntryId(null);
    }
  }

  if (!account) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4 bg-background">
        <div className="w-full max-w-md rounded-2xl border border-border bg-card p-6">
          <AccountChooser
            accounts={accounts}
            selectingEntryId={selectingEntryId}
            signingOutEntryId={signingOutEntryId}
            error={error}
            onSelectAccount={handleSelect}
            onSignOutAccount={handleSignOut}
            onSignInAgain={() => {
              window.location.href = "/auth?callbackURL=%2Faccount";
            }}
            onUseAnotherAccount={() => {
              window.location.href = "/auth?callbackURL=%2Faccount";
            }}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      <header className="border-b border-border bg-card">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <h1 className="font-heading text-xl font-semibold tracking-tight text-foreground">
                Account Dashboard
              </h1>
            </div>
            <div className="flex items-center gap-3 flex-wrap text-xs text-muted-foreground">
              <span data-testid="dashboard-account-label">
                Signed in as <span className="font-medium text-foreground">{account.label}</span>
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono text-[11px]" data-testid="dashboard-user-id">
                Subject: {account.userId}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 self-start sm:self-auto">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-9"
              onClick={() => {
                clearOwnerContextHandle();
                setAccount(null);
                void loadAccounts();
              }}
            >
              <ArrowLeftRight className="size-3.5 mr-1.5" />
              Switch account in this tab
            </Button>
          </div>
        </div>

        <nav
          aria-label="Account sections"
          className="max-w-5xl mx-auto px-4 sm:px-6 flex items-center gap-1 overflow-x-auto border-t border-border/60"
        >
          <span className="inline-flex items-center gap-2 px-3 py-2.5 text-xs font-medium text-foreground border-b-2 border-primary">
            <Shield className="size-3.5" />
            Security &amp; Activity
          </span>
          <Link
            to="/account/profile"
            data-testid="edit-profile-link"
            className="inline-flex items-center gap-2 px-3 py-2.5 text-xs font-medium text-muted-foreground hover:text-foreground transition-colors"
          >
            <User className="size-3.5" />
            Profile
          </Link>
          <Link
            to="/account/privacy"
            data-testid="privacy-link"
            className="inline-flex items-center gap-2 px-3 py-2.5 text-xs font-medium text-muted-foreground hover:text-foreground transition-colors"
          >
            <Lock className="size-3.5" />
            Privacy
          </Link>
          <Link
            to="/account/data"
            data-testid="data-link"
            className="inline-flex items-center gap-2 px-3 py-2.5 text-xs font-medium text-muted-foreground hover:text-foreground transition-colors"
          >
            <Database className="size-3.5" />
            Data &amp; Export
          </Link>
        </nav>
      </header>

      <main className="max-w-5xl mx-auto px-4 sm:px-6 py-8">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 rounded-xl border border-border bg-card p-5 space-y-4">
            <AccountTotpPanel
              totpEnabled={Boolean(account.totpEnabled)}
              onCompleted={() => {
                clearOwnerContextHandle();
                setAccount(null);
                void loadAccounts();
              }}
            />
          </div>

          <div className="lg:col-span-7 space-y-6">
            <AccountSessionsAppsPanel />
            <AccountTrustedDevicesPanel />
          </div>
        </div>
      </main>
    </div>
  );
}
