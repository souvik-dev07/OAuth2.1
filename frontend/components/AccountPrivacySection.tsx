import { useEffect, useState } from "react";
import { Loader2, Check } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { getOwnerContextHandle } from "@/lib/identityContext";
import { csrfHeaders } from "@/lib/csrf";

interface PrivacyState {
  shareEmail: boolean;
  shareProfile: boolean;
}

export function AccountPrivacySection() {
  const [privacy, setPrivacy] = useState<PrivacyState>({ shareEmail: true, shareProfile: true });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const handle = getOwnerContextHandle();
    if (!handle) {
      setLoading(false);
      return;
    }
    let active = true;
    fetch("/api/identity/me/privacy", {
      credentials: "include",
      headers: { "X-Identity-Context": handle },
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data) {
          setPrivacy({ shareEmail: Boolean(data.shareEmail), shareProfile: Boolean(data.shareProfile) });
        }
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSave() {
    const handle = getOwnerContextHandle();
    if (!handle) return;
    setSaving(true);
    setSaved(false);
    setError(null);
    try {
      const res = await fetch("/api/identity/me/privacy", {
        method: "PATCH",
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-Identity-Context": handle, ...csrfHeaders() },
        body: JSON.stringify(privacy),
      });
      if (!res.ok) throw new Error("Failed to save privacy preferences");
      setSaved(true);
      setTimeout(() => setSaved(false), 2500);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save privacy preferences");
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return (
      <div className="space-y-3">
        <div className="h-12 w-full rounded-lg bg-muted animate-pulse" />
        <div className="h-12 w-full rounded-lg bg-muted animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {error && (
        <p role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </p>
      )}
      <label className="flex items-start gap-3 cursor-pointer">
        <Checkbox
          checked={privacy.shareEmail}
          onCheckedChange={(checked) => setPrivacy((p) => ({ ...p, shareEmail: checked === true }))}
          className="mt-0.5"
        />
        <span className="space-y-0.5">
          <span className="block text-sm font-medium text-foreground">Share email address with apps</span>
          <span className="block text-xs text-muted-foreground">When off, connected apps never receive your email claim even if requested.</span>
        </span>
      </label>
      <label className="flex items-start gap-3 cursor-pointer">
        <Checkbox
          checked={privacy.shareProfile}
          onCheckedChange={(checked) => setPrivacy((p) => ({ ...p, shareProfile: checked === true }))}
          className="mt-0.5"
        />
        <span className="space-y-0.5">
          <span className="block text-sm font-medium text-foreground">Share profile details with apps</span>
          <span className="block text-xs text-muted-foreground">When off, connected apps never receive your display name.</span>
        </span>
      </label>
      <div className="flex items-center gap-3 pt-1">
        <Button type="button" size="sm" onClick={() => void handleSave()} disabled={saving} className="h-9 transition-[background-color,opacity,transform] duration-150 active:scale-[0.99]">
          {saving ? (
            <span className="inline-flex items-center gap-1.5"><Loader2 className="size-3.5 animate-spin" />Saving</span>
          ) : "Save privacy settings"}
        </Button>
        {saved && (
          <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
            <Check className="size-3.5" />Saved
          </span>
        )}
      </div>
    </div>
  );
}
