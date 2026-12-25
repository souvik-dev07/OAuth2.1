import { useCallback, useEffect, useState } from "react";
import { AccountChooser, type BrowserAccountEntry } from "@/components/AccountChooser";
import { AccountShell } from "@/components/AccountShell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getOwnerContextHandle, issueOwnerContext, clearOwnerContextHandle } from "@/lib/identityContext";
import { getCsrfToken } from "@/lib/csrf";

interface ProfileData {
  userId: string;
  username: string | null;
  name: string;
  email: string;
  emailVerified: boolean;
}

export default function AccountProfile() {
  const [accounts, setAccounts] = useState<BrowserAccountEntry[]>([]);
  const [profile, setProfile] = useState<ProfileData | null>(null);
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const loadProfile = useCallback(async () => {
    const handle = getOwnerContextHandle();
    if (!handle) return false;
    let res: Response;
    try {
      res = await fetch("/api/identity/me", {
        credentials: "include",
        headers: { "X-Identity-Context": handle },
      });
    } catch {
      setError("Profile service is temporarily unreachable. Please retry.");
      return true;
    }
    if (res.status === 401 || res.status === 403) {
      clearOwnerContextHandle();
      return false;
    }
    if (!res.ok) {
      setError(
        res.status === 503
          ? "Profile is temporarily unavailable (provider outage). Your session is preserved — please retry shortly."
          : `Unable to load profile right now (HTTP ${res.status}). Your session is preserved — please retry.`
      );
      return true;
    }
    const data: ProfileData = await res.json();
    setError(null);
    setProfile(data);
    setName(data.name || "");
    setUsername(data.username || "");
    return true;
  }, []);

  const init = useCallback(async () => {
    setLoading(true);
    try {
      if (await loadProfile()) return;
      const res = await fetch("/api/identity/accounts", { credentials: "include" });
      if (res.ok) {
        const data = await res.json();
        setAccounts(Array.isArray(data.accounts) ? data.accounts : []);
      }
    } finally {
      setLoading(false);
    }
  }, [loadProfile]);

  useEffect(() => {
    void init();
  }, [init]);

  async function handleSelectAccount(entryId: string) {
    setError(null);
    const issued = await issueOwnerContext(entryId);
    if (!issued) {
      setError("Failed to select account");
      return;
    }
    await loadProfile();
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSaved(false);
    setError(null);
    try {
      const handle = getOwnerContextHandle();
      const csrf = await getCsrfToken();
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
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        setError(body?.message || "Failed to update profile");
        return;
      }
      setProfile(body);
      setName(body.name || "");
      setUsername(body.username || "");
      setSaved(true);
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return (
      <AccountShell activeSection="profile">
        <div className="max-w-2xl rounded-xl border border-border bg-card p-6 space-y-4">
          <div className="h-5 w-32 rounded bg-muted animate-pulse" />
          <div className="h-10 w-full rounded-lg bg-muted animate-pulse" />
          <div className="h-10 w-full rounded-lg bg-muted animate-pulse" />
          <div className="h-9 w-28 rounded-lg bg-muted animate-pulse" />
        </div>
      </AccountShell>
    );
  }

  if (!profile) {
    if (error && getOwnerContextHandle()) {
      return (
        <div className="min-h-screen flex items-center justify-center p-4 bg-background">
          <div className="w-full max-w-md rounded-lg border bg-card p-6 space-y-4">
            <h1 className="text-lg font-semibold">Profile temporarily unavailable</h1>
            <p role="alert" className="text-xs text-destructive">{error}</p>
            <Button type="button" onClick={() => void init()} className="w-full">
              Retry
            </Button>
          </div>
        </div>
      );
    }
    return (
      <div className="min-h-screen flex items-center justify-center p-4 bg-background">
        <div className="w-full max-w-md rounded-lg border bg-card p-6 space-y-4">
          <h1 className="text-lg font-semibold">Select Account</h1>
          <AccountChooser
            accounts={accounts}
            selectingEntryId={null}
            signingOutEntryId={null}
            error={error}
            onSelectAccount={handleSelectAccount}
            onSignOutAccount={async () => {}}
            onSignInAgain={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fprofile"; }}
            onUseAnotherAccount={() => { window.location.href = "/auth?callbackURL=%2Faccount%2Fprofile"; }}
          />
        </div>
      </div>
    );
  }

  return (
    <AccountShell
      activeSection="profile"
      title="Edit Profile"
      subtitle="Manage your display name and public handle"
      accountLabel={profile.email}
      userId={profile.userId}
    >
      <div className="max-w-xl rounded-xl border border-border bg-card p-6 space-y-5">
        <div className="space-y-1 text-xs text-muted-foreground">
          <p data-testid="profile-user-id" className="font-mono text-[11px]">
            Subject: {profile.userId}
          </p>
          <p data-testid="profile-email">
            Email: <span className="font-medium text-foreground">{profile.email}</span> (
            {profile.emailVerified ? "verified" : "unverified"})
          </p>
        </div>

        <form onSubmit={handleSave} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="profile-name">Display Name</Label>
            <Input
              id="profile-name"
              data-testid="profile-name-input"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="profile-username">Username</Label>
            <Input
              id="profile-username"
              data-testid="profile-username-input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>
          {error && (
            <p className="text-xs text-destructive" data-testid="profile-error">
              {error}
            </p>
          )}
          {saved && (
            <p className="text-xs text-success" data-testid="profile-saved">
              Profile saved.
            </p>
          )}
          <div className="pt-1">
            <Button type="submit" disabled={saving} data-testid="profile-save-btn">
              {saving ? "Saving..." : "Save Profile"}
            </Button>
          </div>
        </form>
      </div>
    </AccountShell>
  );
}
