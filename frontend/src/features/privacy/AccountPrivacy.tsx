import { useEffect, useState } from "react";
import { AccountShell } from "@/components/AccountShell";
import { Button } from "@/components/ui/button";
import { getOwnerContextHandle } from "@/lib/identityContext";
import { csrfHeaders } from "@/lib/csrf";

interface PrivacyState {
  userId: string;
  privacyVersion: number;
  shareEmail: boolean;
  shareProfile: boolean;
}

export default function AccountPrivacy() {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [privacy, setPrivacy] = useState<PrivacyState | null>(null);

  const ownerContext = getOwnerContextHandle();

  const buildHeaders = (extra: Record<string, string> = {}) => ({
    ...(ownerContext ? { "X-Identity-Context": ownerContext } : {}),
    ...extra,
  });

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch("/api/identity/privacy", {
          credentials: "include",
          headers: ownerContext ? { "x-identity-context": ownerContext } : {},
        });
        if (!res.ok) {
          throw new Error("Failed to load privacy settings");
        }
        const data = (await res.json()) as PrivacyState;
        if (active) setPrivacy(data);
      } catch (err: unknown) {
        if (active) {
          setError(err instanceof Error ? err.message : "Failed to load privacy settings");
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [ownerContext]);

  const handleSave = async () => {
    if (!privacy) return;
    setSaving(true);
    setError(null);
    setSavedMsg(null);
    try {
      const res = await fetch("/api/identity/privacy", {
        method: "PATCH",
        credentials: "include",
        headers: buildHeaders({ "Content-Type": "application/json", ...csrfHeaders() }),
        body: JSON.stringify({
          shareEmail: privacy.shareEmail,
          shareProfile: privacy.shareProfile,
        }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.message || "Failed to save privacy settings");
      }
      const updated = (await res.json()) as PrivacyState;
      setPrivacy(updated);
      setSavedMsg("Privacy preferences saved.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save privacy settings");
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <AccountShell activeSection="privacy">
        <div className="max-w-2xl rounded-xl border border-border bg-card p-6 space-y-5">
          <div className="h-14 w-full rounded-lg bg-muted animate-pulse" />
          <div className="h-14 w-full rounded-lg bg-muted animate-pulse" />
          <div className="h-9 w-40 rounded-lg bg-muted animate-pulse" />
        </div>
      </AccountShell>
    );
  }

  return (
    <AccountShell
      activeSection="privacy"
      title="Privacy Settings"
      subtitle="Control which identity claims connected OAuth apps receive"
      userId={privacy?.userId}
    >
      <div className="max-w-2xl space-y-5">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive"
          >
            {error}
          </div>
        )}
        {savedMsg && (
          <div
            role="status"
            className="rounded-lg border border-border bg-secondary px-4 py-3 text-sm text-foreground"
          >
            {savedMsg}
          </div>
        )}

        {privacy && (
          <div className="rounded-xl border border-border bg-card p-6 space-y-5">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={privacy.shareEmail}
                onChange={(e) =>
                  setPrivacy({ ...privacy, shareEmail: e.target.checked })
                }
                aria-label="Share email address with connected apps"
                className="mt-1 size-4 accent-primary"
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
              <input
                type="checkbox"
                checked={privacy.shareProfile}
                onChange={(e) =>
                  setPrivacy({ ...privacy, shareProfile: e.target.checked })
                }
                aria-label="Share profile details with connected apps"
                className="mt-1 size-4 accent-primary"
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

            <div className="pt-2">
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
