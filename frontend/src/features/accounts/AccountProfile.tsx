import { useCallback, useEffect, useState } from "react";
import { AccountChooser, type BrowserAccountEntry } from "@/components/AccountChooser";
import { AccountShell, AccountCenteredFrame } from "@/components/AccountShell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getContextVersion, getOwnerContextHandle, issueOwnerContext } from "@/lib/identityContext";
import { getCsrfToken } from "@/lib/csrf";
import { useAccountStore } from "@/lib/accountStore";

export default function AccountProfile() {
  const profile = useAccountStore((s) => s.profile);
  const storeError = useAccountStore((s) => s.profileError);
  const fetchProfile = useAccountStore((s) => s.fetchProfile);
  const setProfile = useAccountStore((s) => s.setProfile);
  const resetStore = useAccountStore((s) => s.reset);

  const [accounts, setAccounts] = useState<BrowserAccountEntry[]>([]);
  const [name, setName] = useState(profile?.name || "");
  const [username, setUsername] = useState(profile?.username || "");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [loading, setLoading] = useState(() => !useAccountStore.getState().profile);
  const [saving, setSaving] = useState(false);

  const init = useCallback(async (force = false) => {
    const cached = !force ? useAccountStore.getState().profile : null;
    if (cached) {
      setName(cached.name || "");
      setUsername(cached.username || "");
      setLoading(false);
      return;
    }

    setLoading(true);
    try {
      const loaded = await fetchProfile(force);
      if (loaded) {
        setName(loaded.name || "");
        setUsername(loaded.username || "");
        return;
      }
      if (getOwnerContextHandle() && useAccountStore.getState().profileError) {
        return;
      }
      const res = await fetch("/api/identity/accounts", { credentials: "include" });
      if (res.ok) {
        const data = await res.json();
        setAccounts(Array.isArray(data.accounts) ? data.accounts : []);
      }
    } finally {
      setLoading(false);
    }
  }, [fetchProfile]);

  useEffect(() => {
    void init(false);
  }, [init]);

  async function handleSelectAccount(entryId: string) {
    setError(null);
    const issued = await issueOwnerContext(entryId);
    if (!issued) {
      setError("Failed to select account");
      return;
    }
    if (!issued.applied) return;
    resetStore();
    await init(true);
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    const handle = getOwnerContextHandle();
    const reqVersion = getContextVersion();
    setSaving(true);
    setSaved(false);
    setError(null);
    try {
      const csrf = await getCsrfToken();
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== handle) return;
      const res = await fetch("/api/identity/me", {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrf || "",
          ...(handle ? { "X-Identity-Context": handle } : {}),
        },
        body: JSON.stringify({ name, username }),
      });
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== handle) return;
      const body = await res.json().catch(() => null);
      if (getContextVersion() !== reqVersion || getOwnerContextHandle() !== handle) return;
      if (!res.ok) {
        setError(body?.message || "Failed to update profile");
        return;
      }
      setProfile(body);
      setName(body.name || "");
      setUsername(body.username || "");
      setSaved(true);
    } finally {
      if (getContextVersion() === reqVersion) {
        setSaving(false);
      }
    }
  }

  if (loading) {
    return (
      <AccountShell activeSection="profile">
        <div className="w-full rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-4">
          <div className="h-5 w-32 rounded bg-muted animate-pulse" />
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="h-10 w-full rounded-lg bg-muted animate-pulse" />
            <div className="h-10 w-full rounded-lg bg-muted animate-pulse" />
          </div>
          <div className="h-9 w-28 rounded-lg bg-muted animate-pulse" />
        </div>
      </AccountShell>
    );
  }

  const displayError = error || storeError;

  if (!profile) {
    if (displayError && getOwnerContextHandle()) {
      return (
        <AccountCenteredFrame>
          <div className="rounded-2xl border border-border bg-card p-6 sm:p-7 space-y-4 shadow-[var(--shadow-card)]">
            <h1 className="font-heading text-lg font-semibold text-foreground">Profile temporarily unavailable</h1>
            <p role="alert" className="text-xs text-destructive leading-relaxed">{displayError}</p>
            <Button type="button" onClick={() => void init(true)} className="w-full h-10">
              Retry
            </Button>
          </div>
        </AccountCenteredFrame>
      );
    }
    return (
      <AccountCenteredFrame>
        <div className="rounded-2xl border border-border bg-card p-6 sm:p-7 shadow-[var(--shadow-card)]">
          <AccountChooser
            accounts={accounts}
            selectingEntryId={null}
            signingOutEntryId={null}
            error={displayError}
            onSelectAccount={handleSelectAccount}
            onSignOutAccount={async () => {}}
            onSignInAgain={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fprofile&prompt=login"; }}
            onUseAnotherAccount={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fprofile&prompt=login"; }}
          />
        </div>
      </AccountCenteredFrame>
    );
  }

  return (
    <AccountShell
      activeSection="profile"
      title="Personal info"
      subtitle="Manage your display name and public handle"
      accountLabel={profile.email}
      userId={profile.userId}
    >
      <div className="w-full rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-6">
        <div className="rounded-xl border border-border/70 bg-secondary/20 px-4 py-3 space-y-1 text-xs text-muted-foreground">
          <p data-testid="profile-email">
            Email: <span className="font-medium text-foreground">{profile.email}</span>{" "}
            <span className="text-muted-foreground">
              ({profile.emailVerified ? "verified" : "unverified"})
            </span>
          </p>
          <p data-testid="profile-user-id" className="font-mono text-[11px] tabular-nums">
            Subject: {profile.userId}
          </p>
        </div>

        <form onSubmit={handleSave} className="space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="profile-name">Display name</Label>
              <Input
                id="profile-name"
                data-testid="profile-name-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="h-10"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="profile-username">Username</Label>
              <Input
                id="profile-username"
                data-testid="profile-username-input"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="h-10"
              />
            </div>
          </div>
          {displayError && (
            <p className="rounded-lg border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs text-destructive" data-testid="profile-error">
              {displayError}
            </p>
          )}
          {saved && (
            <p className="rounded-lg border border-border bg-secondary px-3.5 py-2.5 text-xs text-success" data-testid="profile-saved">
              Profile saved.
            </p>
          )}
          <div className="pt-1">
            <Button type="submit" disabled={saving} data-testid="profile-save-btn" className="h-10">
              {saving ? "Saving..." : "Save changes"}
            </Button>
          </div>
        </form>
      </div>
    </AccountShell>
  );
}
