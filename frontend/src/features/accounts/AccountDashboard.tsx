import { useCallback, useEffect, useState } from "react";
import { AccountChooser, type BrowserAccountEntry } from "@/components/AccountChooser";
import { AccountShell } from "@/components/AccountShell";
import { AccountTotpPanel } from "@/components/AccountTotpPanel";
import { AccountSessionsAppsPanel } from "@/components/AccountSessionsAppsPanel";
import { AccountTrustedDevicesPanel } from "@/components/AccountTrustedDevicesPanel";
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
    <AccountShell
      activeSection="security"
      title="Account Dashboard"
      accountLabel={account.label}
      userId={account.userId}
      onSwitchAccount={() => {
        clearOwnerContextHandle();
        setAccount(null);
        void loadAccounts();
      }}
    >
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
    </AccountShell>
  );
}
