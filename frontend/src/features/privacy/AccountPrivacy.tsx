import { useEffect, useState } from "react";
import { AccountShell } from "@/components/AccountShell";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { getOwnerContextHandle } from "@/lib/identityContext";
import { csrfHeaders } from "@/lib/csrf";
import { useAccountStore } from "@/lib/accountStore";

export default function AccountPrivacy() {
  const storedPrivacy = useAccountStore((s) => s.privacy);
  const privacyLoading = useAccountStore((s) => s.privacyLoading);
  const fetchOverview = useAccountStore((s) => s.fetchOverview);
  const setPrivacyStore = useAccountStore((s) => s.setPrivacy);

  const [shareEmail, setShareEmail] = useState(storedPrivacy?.shareEmail ?? true);
  const [shareProfile, setShareProfile] = useState(storedPrivacy?.shareProfile ?? true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    void fetchOverview(false);
  }, [fetchOverview]);

  useEffect(() => {
    if (storedPrivacy) {
      setShareEmail(Boolean(storedPrivacy.shareEmail));
      setShareProfile(Boolean(storedPrivacy.shareProfile));
    }
  }, [storedPrivacy]);

  const handleSave = async () => {
    const ownerContext = getOwnerContextHandle();
    setSaving(true);
    setError(null);
    setSavedMsg(null);
    try {
      const res = await fetch("/api/identity/privacy", {
        method: "PATCH",
        credentials: "include",
        headers: {
          ...(ownerContext ? { "X-Identity-Context": ownerContext } : {}),
          "Content-Type": "application/json",
          ...csrfHeaders(),
        },
        body: JSON.stringify({ shareEmail, shareProfile }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.message || "Failed to save privacy settings");
      }
      const updated = await res.json();
      setPrivacyStore(updated);
      setSavedMsg("Privacy preferences saved.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save privacy settings");
    } finally {
      setSaving(false);
    }
  };

  if (privacyLoading && !storedPrivacy) {
    return (
      <AccountShell activeSection="privacy">
        <div className="w-full rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-5">
          <div className="h-14 w-full rounded-lg bg-muted animate-pulse" />
          <div className="h-14 w-full rounded-lg bg-muted animate-pulse" />
          <div className="h-10 w-40 rounded-lg bg-muted animate-pulse" />
        </div>
      </AccountShell>
    );
  }

  return (
    <AccountShell
      activeSection="privacy"
      title="Data & privacy"
      subtitle="Control which identity claims connected OAuth apps receive"
      userId={storedPrivacy?.userId}
    >
      <div className="w-full space-y-5">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-xs sm:text-sm text-destructive"
          >
            {error}
          </div>
        )}
        {savedMsg && (
          <div
            role="status"
            className="rounded-lg border border-border bg-secondary px-4 py-3 text-xs sm:text-sm text-foreground"
          >
            {savedMsg}
          </div>
        )}

        {storedPrivacy && (
          <div className="rounded-2xl border border-border bg-card p-5 sm:p-6 space-y-5">
            <label className="flex items-start gap-3 cursor-pointer">
              <Checkbox
                checked={shareEmail}
                onCheckedChange={(checked) => setShareEmail(checked === true)}
                aria-label="Share email address with connected apps"
                className="mt-0.5"
              />
              <div className="space-y-1">
                <div className="text-sm font-medium text-foreground">
                  Share email address with connected apps
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  When disabled, connected apps will not receive your email or email_verified claims even if they request the email scope. Your own account and security emails are unaffected.
                </p>
              </div>
            </label>

            <div className="border-t border-border" />

            <label className="flex items-start gap-3 cursor-pointer">
              <Checkbox
                checked={shareProfile}
                onCheckedChange={(checked) => setShareProfile(checked === true)}
                aria-label="Share profile details with connected apps"
                className="mt-0.5"
              />
              <div className="space-y-1">
                <div className="text-sm font-medium text-foreground">
                  Share profile details with connected apps
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  When disabled, connected apps will not receive your display name or profile claims even if they request the profile scope.
                </p>
              </div>
            </label>

            <div className="pt-1">
              <Button
                type="button"
                onClick={handleSave}
                disabled={saving}
                className="h-10"
              >
                {saving ? "Saving..." : "Save privacy settings"}
              </Button>
            </div>
          </div>
        )}
      </div>
    </AccountShell>
  );
}
