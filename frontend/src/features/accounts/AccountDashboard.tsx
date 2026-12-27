import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ArrowRight, CheckCircle2, Database, Fingerprint, KeyRound, Lock, ShieldAlert, User } from "lucide-react";
import { AccountChooser, type BrowserAccountEntry } from "@/components/AccountChooser";
import { AccountShell, AccountCenteredFrame } from "@/components/AccountShell";
import { AccountTotpPanel } from "@/components/AccountTotpPanel";
import { AccountSessionsAppsPanel } from "@/components/AccountSessionsAppsPanel";
import { AccountTrustedDevicesPanel } from "@/components/AccountTrustedDevicesPanel";
import { AccountProfileSection } from "@/components/AccountProfileSection";
import { AccountPrivacySection } from "@/components/AccountPrivacySection";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { csrfHeaders } from "@/lib/csrf";
import { clearOwnerContextHandle, issueOwnerContext, renewOwnerContext } from "@/lib/identityContext";
import { useAccountStore } from "@/lib/accountStore";

function getInitials(label: string): string {
  const clean = label.trim();
  if (!clean) return "?";
  const local = clean.split("@")[0] || clean;
  const parts = local.split(/[._\s-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return local.slice(0, 2).toUpperCase();
}

function DashboardSkeleton() {
  return (
    <AccountShell activeSection="security">
      <div className="space-y-6">
        <div className="rounded-2xl border border-border bg-card px-6 py-5 flex items-center gap-4">
          <div className="size-14 rounded-2xl bg-muted animate-pulse shrink-0" />
          <div className="space-y-2">
            <div className="h-5 w-40 rounded bg-muted animate-pulse" />
            <div className="h-3.5 w-52 rounded bg-muted animate-pulse" />
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-32 rounded-2xl border border-border bg-card animate-pulse" />
          ))}
        </div>
      </div>
    </AccountShell>
  );
}

export default function AccountDashboard() {
  const navigate = useNavigate();
  const account = useAccountStore((s) => s.account);
  const fetchAccount = useAccountStore((s) => s.fetchAccount);
  const fetchOverview = useAccountStore((s) => s.fetchOverview);
  const resetStore = useAccountStore((s) => s.reset);

  const [loading, setLoading] = useState(() => !useAccountStore.getState().account);
  const [accounts, setAccounts] = useState<BrowserAccountEntry[]>([]);
  const [selectingEntryId, setSelectingEntryId] = useState<string | null>(null);
  const [signingOutEntryId, setSigningOutEntryId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [securityDialog, setSecurityDialog] = useState<"totp" | "passkeys" | "profile" | "privacy" | null>(null);

  const loadAccounts = useCallback(async () => {
    const res = await fetch("/api/identity/accounts", { credentials: "include" });
    const data = await res.json().catch(() => ({}));
    if (res.ok && Array.isArray(data.accounts)) setAccounts(data.accounts);
  }, []);

  useEffect(() => {
    let active = true;
    const cached = useAccountStore.getState().account;
    if (cached) {
      setLoading(false);
      void fetchOverview(false);
      return () => {
        active = false;
      };
    }

    fetchAccount(false)
      .then((me) => {
        if (!active) return;
        if (me) {
          void fetchOverview(false);
        } else {
          void loadAccounts();
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [fetchAccount, fetchOverview, loadAccounts]);

  // Keep the tab-scoped owner context renewed while the portal is open and focused.
  useEffect(() => {
    if (!account) return;
    let active = true;
    const renew = () => {
      if (!active) return;
      renewOwnerContext().catch(() => {});
    };
    const timer = window.setInterval(renew, 10 * 60 * 1000);
    window.addEventListener("focus", renew);
    return () => {
      active = false;
      window.clearInterval(timer);
      window.removeEventListener("focus", renew);
    };
  }, [account]);

  async function handleSelect(entryId: string) {
    setError(null);
    setSelectingEntryId(entryId);
    try {
      const issued = await issueOwnerContext(entryId);
      if (!issued.applied) return;
      resetStore();
      const me = await fetchAccount(true);
      if (me) void fetchOverview(true);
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

  if (loading) {
    return <DashboardSkeleton />;
  }

  if (!account) {
    return (
      <AccountCenteredFrame>
        <div className="rounded-2xl border border-border bg-card p-6 sm:p-7 shadow-[var(--shadow-card)]">
          <AccountChooser
            accounts={accounts}
            selectingEntryId={selectingEntryId}
            signingOutEntryId={signingOutEntryId}
            error={error}
            onSelectAccount={handleSelect}
            onSignOutAccount={handleSignOut}
            onSignInAgain={() => navigate("/auth?callbackURL=%2Faccount&prompt=login")}
            onUseAnotherAccount={() => navigate("/auth?callbackURL=%2Faccount&prompt=login")}
          />
        </div>
      </AccountCenteredFrame>
    );
  }

  const totpOn = Boolean(account.totpEnabled);

  return (
    <AccountShell
      activeSection="security"
      accountLabel={account.label}
      userId={account.userId}
      onSwitchAccount={() => {
        clearOwnerContextHandle();
        resetStore();
        void loadAccounts();
      }}
    >
      <div className="space-y-6">
        {/* Horizontal identity header */}
        <section className="rounded-2xl border border-border bg-card px-5 py-4 sm:px-6 sm:py-5 flex items-center gap-4">
          <div className="size-14 rounded-2xl bg-primary/12 border border-primary/25 text-primary flex items-center justify-center font-heading text-lg font-semibold tracking-tight select-none shrink-0">
            {getInitials(account.label)}
          </div>
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2.5 flex-wrap">
              <h1 className="font-heading text-xl font-semibold tracking-tight text-foreground truncate">
                {account.label}
              </h1>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium border ${
                  totpOn
                    ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-400"
                    : "border-amber-500/25 bg-amber-500/10 text-amber-400"
                }`}
              >
                {totpOn ? (
                  <>
                    <CheckCircle2 className="size-3" />
                    2FA on
                  </>
                ) : (
                  <>
                    <ShieldAlert className="size-3" />
                    2FA off
                  </>
                )}
              </span>
            </div>
            <p className="text-xs text-muted-foreground">
              Security, connected apps, and privacy for this account
            </p>
          </div>
        </section>

        {/* Primary 2x2 Account Home action grid */}
        <section className="grid grid-cols-1 md:grid-cols-2 gap-4 items-stretch">
          <div className="rounded-2xl border border-border bg-card p-5 sm:p-6 flex flex-col justify-between gap-5 transition-colors hover:border-primary/40">
            <div className="space-y-2.5">
              <div className="size-9 rounded-xl bg-primary/10 text-primary flex items-center justify-center">
                <KeyRound className="size-4" />
              </div>
              <h2 className="font-heading text-base font-semibold text-foreground">Sign-in & security</h2>
              <p className="text-xs text-muted-foreground leading-relaxed">
                {totpOn
                  ? "Your account is protected with an authenticator app. Add a passkey for faster sign-in."
                  : "Turn on two-factor authentication and passkeys to protect your account."}
              </p>
            </div>
            <div className="flex items-center gap-2 pt-3 border-t border-border/60 mt-auto">
              <Button type="button" size="sm" variant={totpOn ? "outline" : "default"} className="h-8 text-xs" onClick={() => setSecurityDialog("totp")}>
                {totpOn ? "Manage 2FA" : "Enable 2FA"}
              </Button>
              <Button type="button" size="sm" variant="ghost" className="h-8 text-xs" onClick={() => setSecurityDialog("passkeys")}>
                <Fingerprint className="size-3.5 mr-1.5" />
                Passkeys
              </Button>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setSecurityDialog("profile")}
            className="group text-left rounded-2xl border border-border bg-card p-5 sm:p-6 flex flex-col justify-between gap-5 transition-colors hover:border-primary/40 cursor-pointer"
          >
            <div className="space-y-2.5">
              <div className="size-9 rounded-xl bg-primary/10 text-primary flex items-center justify-center">
                <User className="size-4" />
              </div>
              <h2 className="font-heading text-base font-semibold text-foreground">Personal info</h2>
              <p className="text-xs text-muted-foreground leading-relaxed">
                Update your display name, public handle, and verified account details.
              </p>
            </div>
            <div className="flex items-center justify-between pt-3 border-t border-border/60 text-xs font-medium text-foreground mt-auto">
              <span>Edit personal info</span>
              <ArrowRight className="size-3.5 text-muted-foreground transition-transform group-hover:translate-x-0.5" />
            </div>
          </button>

          <button
            type="button"
            data-testid="privacy-link"
            onClick={() => setSecurityDialog("privacy")}
            className="group text-left rounded-2xl border border-border bg-card p-5 sm:p-6 flex flex-col justify-between gap-5 transition-colors hover:border-primary/40 cursor-pointer"
          >
            <div className="space-y-2.5">
              <div className="size-9 rounded-xl bg-primary/10 text-primary flex items-center justify-center">
                <Lock className="size-4" />
              </div>
              <h2 className="font-heading text-base font-semibold text-foreground">Data & privacy</h2>
              <p className="text-xs text-muted-foreground leading-relaxed">
                Control whether connected apps receive your email address and profile name.
              </p>
            </div>
            <div className="flex items-center justify-between pt-3 border-t border-border/60 text-xs font-medium text-foreground mt-auto">
              <span>Review privacy choices</span>
              <ArrowRight className="size-3.5 text-muted-foreground transition-transform group-hover:translate-x-0.5" />
            </div>
          </button>

          <Link
            to="/account/data"
            data-testid="data-link"
            className="group rounded-2xl border border-border bg-card p-5 sm:p-6 flex flex-col justify-between gap-5 transition-colors hover:border-primary/40"
          >
            <div className="space-y-2.5">
              <div className="size-9 rounded-xl bg-primary/10 text-primary flex items-center justify-center">
                <Database className="size-4" />
              </div>
              <h2 className="font-heading text-base font-semibold text-foreground">Export & delete</h2>
              <p className="text-xs text-muted-foreground leading-relaxed">
                Download an encrypted copy of your account data or permanently delete it.
              </p>
            </div>
            <div className="flex items-center justify-between pt-3 border-t border-border/60 text-xs font-medium text-foreground mt-auto">
              <span>Open data controls</span>
              <ArrowRight className="size-3.5 text-muted-foreground transition-transform group-hover:translate-x-0.5" />
            </div>
          </Link>
        </section>

        {/* Live devices, sessions & connected apps */}
        <AccountSessionsAppsPanel />
      </div>

      {/* Focused dialogs */}
      <Dialog open={securityDialog === "totp"} onOpenChange={(open) => !open && setSecurityDialog(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Two-factor authentication</DialogTitle>
            <DialogDescription>Use an authenticator app to verify sign-ins.</DialogDescription>
          </DialogHeader>
          <AccountTotpPanel
            totpEnabled={totpOn}
            onCompleted={() => {
              setSecurityDialog(null);
              clearOwnerContextHandle();
              resetStore();
              void loadAccounts();
            }}
          />
        </DialogContent>
      </Dialog>

      <Dialog open={securityDialog === "passkeys"} onOpenChange={(open) => !open && setSecurityDialog(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Trusted devices & passkeys</DialogTitle>
            <DialogDescription>Manage hardware keys and recognized devices.</DialogDescription>
          </DialogHeader>
          <AccountTrustedDevicesPanel />
        </DialogContent>
      </Dialog>

      <Dialog open={securityDialog === "profile"} onOpenChange={(open) => !open && setSecurityDialog(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Personal info</DialogTitle>
            <DialogDescription>Update your display name and username.</DialogDescription>
          </DialogHeader>
          <AccountProfileSection />
        </DialogContent>
      </Dialog>

      <Dialog open={securityDialog === "privacy"} onOpenChange={(open) => !open && setSecurityDialog(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Data & privacy</DialogTitle>
            <DialogDescription>Control which identity claims connected apps receive.</DialogDescription>
          </DialogHeader>
          <AccountPrivacySection />
        </DialogContent>
      </Dialog>
    </AccountShell>
  );
}
