import { useEffect, useState } from "react";
import { Loader2, Check } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getOwnerContextHandle } from "@/lib/identityContext";
import { getCsrfToken } from "@/lib/csrf";
import { useAccountStore } from "@/lib/accountStore";

export function AccountProfileSection() {
  const profile = useAccountStore((s) => s.profile);
  const profileLoading = useAccountStore((s) => s.profileLoading);
  const storeError = useAccountStore((s) => s.profileError);
  const fetchProfile = useAccountStore((s) => s.fetchProfile);
  const setProfile = useAccountStore((s) => s.setProfile);

  const [name, setName] = useState(profile?.name || "");
  const [username, setUsername] = useState(profile?.username || "");
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void fetchProfile(false);
  }, [fetchProfile]);

  useEffect(() => {
    if (profile) {
      setName(profile.name || "");
      setUsername(profile.username || "");
    }
  }, [profile]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    const handle = getOwnerContextHandle();
    if (!handle) return;
    setSaving(true);
    setSaved(false);
    setError(null);
    try {
      const csrf = await getCsrfToken();
      const res = await fetch("/api/identity/me", {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrf || "",
          "X-Identity-Context": handle,
        },
        body: JSON.stringify({ name, username }),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) throw new Error(body?.message || "Failed to save profile");
      setProfile(body);
      setName(body.name || "");
      setUsername(body.username || "");
      setSaved(true);
      setTimeout(() => setSaved(false), 2500);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save profile");
    } finally {
      setSaving(false);
    }
  }

  if (profileLoading && !profile) {
    return (
      <div className="space-y-4">
        <div className="h-9 w-full rounded-lg bg-muted animate-pulse" />
        <div className="h-9 w-full rounded-lg bg-muted animate-pulse" />
      </div>
    );
  }

  const displayError = error || storeError;

  return (
    <form onSubmit={handleSave} className="space-y-4">
      {displayError && (
        <p role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {displayError}
        </p>
      )}
      {profile && (
        <p className="text-xs text-muted-foreground">
          {profile.email} {profile.emailVerified ? "(verified)" : "(unverified)"}
        </p>
      )}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div className="space-y-1.5">
          <Label htmlFor="inline-profile-name" className="text-xs font-medium">Display name</Label>
          <Input
            id="inline-profile-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="h-9 text-sm"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="inline-profile-username" className="text-xs font-medium">Username</Label>
          <Input
            id="inline-profile-username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="h-9 text-sm"
          />
        </div>
      </div>
      <div className="flex items-center gap-3">
        <Button type="submit" size="sm" disabled={saving || !profile} className="h-9 transition-[background-color,opacity,transform] duration-150 active:scale-[0.99]">
          {saving ? (
            <span className="inline-flex items-center gap-1.5"><Loader2 className="size-3.5 animate-spin" />Saving</span>
          ) : "Save profile"}
        </Button>
        {saved && (
          <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
            <Check className="size-3.5" />Saved
          </span>
        )}
      </div>
    </form>
  );
}
