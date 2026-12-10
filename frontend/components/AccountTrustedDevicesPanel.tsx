import { useCallback, useEffect, useState } from "react";
import { KeyRound, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { csrfHeaders } from "@/lib/csrf";
import { getOwnerContextHandle } from "@/lib/identityContext";
import { isWebAuthnSupported, registerBrowserPasskey } from "@/lib/webauthn";

interface TrustedDeviceItem {
  deviceId: string;
  label: string;
  uaFamily: string;
  ipPrefix: string;
  status: string;
  lastSeenAt?: string;
}

interface WebAuthnCredItem {
  credentialId: string;
  deviceName: string;
  isSyncedPasskey: boolean;
  status: string;
  createdAt?: string;
}

function contextHeaders(): Record<string, string> {
  const h = getOwnerContextHandle();
  return h ? { "X-Identity-Context": h } : {};
}

export function AccountTrustedDevicesPanel() {
  const [devices, setDevices] = useState<TrustedDeviceItem[]>([]);
  const [credentials, setCredentials] = useState<WebAuthnCredItem[]>([]);
  const [deviceName, setDeviceName] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const webAuthnOk = isWebAuthnSupported();

  const loadDevices = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/identity/devices", {
        credentials: "include",
        headers: contextHeaders(),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || data.error || "Unable to load trusted devices");
      setDevices(Array.isArray(data.devices) ? data.devices : []);
      setCredentials(Array.isArray(data.webauthnCredentials) ? data.webauthnCredentials : []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to load trusted devices");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDevices();
  }, [loadDevices]);

  async function handleEnrollPasskey() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await registerBrowserPasskey(deviceName);
      setDeviceName("");
      setNotice(
        res.isSyncedPasskey
          ? "Synced passkey enrolled and bound to your account."
          : "Device passkey enrolled and bound to your account."
      );
      await loadDevices();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Passkey enrollment failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeDevice(deviceId: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch(`/api/identity/devices/${encodeURIComponent(deviceId)}/revoke`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", ...csrfHeaders(), ...contextHeaders() },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || data.error || "Unable to revoke device");
      setNotice("Trusted device revoked. Future logins from that device will require step-up verification.");
      await loadDevices();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Unable to revoke device");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-xl border border-border bg-card p-5 space-y-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="font-heading text-sm font-semibold text-foreground flex items-center gap-2">
            <KeyRound className="size-4 text-primary" />
            Trusted Devices &amp; Passkeys
          </h2>
          <p className="text-xs text-muted-foreground mt-1">
            Cryptographic passkeys protect your account against unknown-device sign-ins and credential stuffing.
          </p>
        </div>
      </div>

      {!webAuthnOk && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200 flex items-center gap-2">
          <ShieldAlert className="size-4 shrink-0" />
          Passkeys (WebAuthn) are not supported by this browser. Use a modern browser or TOTP authenticator.
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive">
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300 flex items-center gap-2">
          <ShieldCheck className="size-4 shrink-0" />
          {notice}
        </div>
      )}

      <div className="flex flex-col sm:flex-row gap-2">
        <Input
          value={deviceName}
          onChange={(e) => setDeviceName(e.target.value)}
          placeholder="Device label (e.g. Work Laptop)"
          className="h-9 text-xs"
          disabled={!webAuthnOk || busy}
        />
        <Button
          type="button"
          size="sm"
          className="h-9 shrink-0"
          disabled={!webAuthnOk || busy}
          onClick={() => void handleEnrollPasskey()}
          data-testid="enroll-passkey-btn"
        >
          {busy ? "Working..." : "Add Passkey"}
        </Button>
      </div>

      {loading ? (
        <p className="text-xs text-muted-foreground">Loading trusted devices...</p>
      ) : (
        <div className="space-y-2">
          {devices.length === 0 && credentials.length === 0 ? (
            <p className="text-xs text-muted-foreground">No trusted devices or passkeys recorded yet.</p>
          ) : (
            devices.map((d) => (
              <div
                key={d.deviceId}
                className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-background/50 px-3 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="font-medium text-foreground truncate">
                    {d.label || d.uaFamily || "Trusted Device"}
                    <span className="ml-2 text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                      {d.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    {d.uaFamily} · {d.ipPrefix}
                  </div>
                </div>
                {d.status === "trusted" && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 px-2 text-xs"
                    disabled={busy}
                    onClick={() => void handleRevokeDevice(d.deviceId)}
                    data-testid={`revoke-device-${d.deviceId}`}
                  >
                    <Trash2 className="size-3.5 mr-1" />
                    Revoke
                  </Button>
                )}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
