import { csrfHeaders } from "./csrf";
import { getOwnerContextHandle } from "./identityContext";

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    Boolean(navigator.credentials)
  );
}

function b64urlToUint8Array(b64url: string): Uint8Array<ArrayBuffer> {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(b64);
  const buf = new ArrayBuffer(raw.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < raw.length; i += 1) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
}

function arrayBufferToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function registerBrowserPasskey(deviceName?: string): Promise<{
  credentialId: string;
  isSyncedPasskey: boolean;
}> {
  if (!isWebAuthnSupported()) {
    throw new Error("Passkeys / WebAuthn are not supported in this browser.");
  }
  const handle = getOwnerContextHandle();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...csrfHeaders(),
    ...(handle ? { "X-Identity-Context": handle } : {}),
  };

  const optRes = await fetch("/api/identity/devices/webauthn/register/options", {
    method: "POST",
    credentials: "include",
    headers,
    body: JSON.stringify({}),
  });
  const opt = await optRes.json().catch(() => ({}));
  if (!optRes.ok || !opt.challenge) {
    throw new Error(opt.message || opt.error || "Unable to start passkey registration");
  }

  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: b64urlToUint8Array(opt.challenge),
      rp: { name: "SWYRA Auth", id: opt.rpId },
      user: {
        id: b64urlToUint8Array(opt.user.id),
        name: opt.user.name,
        displayName: opt.user.displayName,
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: {
        userVerification: "preferred",
      },
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error("Passkey creation was cancelled");
  }
  const resp = cred.response as AuthenticatorAttestationResponse;

  const verifyRes = await fetch("/api/identity/devices/webauthn/register/verify", {
    method: "POST",
    credentials: "include",
    headers,
    body: JSON.stringify({
      challengeId: opt.challengeId,
      clientDataJSON: arrayBufferToB64url(resp.clientDataJSON),
      attestationObject: arrayBufferToB64url(resp.attestationObject),
      deviceName: deviceName?.trim() || undefined,
    }),
  });
  const verifyData = await verifyRes.json().catch(() => ({}));
  if (!verifyRes.ok) {
    throw new Error(verifyData.message || verifyData.error || "Passkey verification failed");
  }
  return verifyData;
}

export async function assertBrowserPasskey(stepUpChallengeId: string): Promise<{
  challengeId: string;
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}> {
  if (!isWebAuthnSupported()) {
    throw new Error("Passkeys / WebAuthn are not supported in this browser.");
  }
  const optRes = await fetch("/api/identity/devices/webauthn/assert/options", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json", ...csrfHeaders() },
    body: JSON.stringify({ stepUpChallengeId }),
  });
  const opt = await optRes.json().catch(() => ({}));
  if (!optRes.ok || !opt.challenge) {
    throw new Error(opt.message || opt.error || "Unable to start passkey verification");
  }

  const allowCredentials = Array.isArray(opt.allowCredentials)
    ? opt.allowCredentials.map((c: { id: string }) => ({
        type: "public-key" as const,
        id: b64urlToUint8Array(c.id),
      }))
    : undefined;

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: b64urlToUint8Array(opt.challenge),
      rpId: opt.rpId,
      allowCredentials,
      userVerification: "required",
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Passkey verification was cancelled");
  }
  const resp = assertion.response as AuthenticatorAssertionResponse;
  return {
    challengeId: opt.challengeId,
    credentialId: arrayBufferToB64url(assertion.rawId),
    clientDataJSON: arrayBufferToB64url(resp.clientDataJSON),
    authenticatorData: arrayBufferToB64url(resp.authenticatorData),
    signature: arrayBufferToB64url(resp.signature),
  };
}
