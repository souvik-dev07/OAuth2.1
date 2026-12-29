import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp';
import { AlertCircle, ShieldCheck } from 'lucide-react';
import { toast } from 'sonner';
import { apiFetch } from '@/lib/api';
import { csrfHeaders } from '@/lib/csrf';
import { useSession } from '@/lib/auth-client';

interface PendingStepUp {
  actorUserId: string;
  actorSessionId: string;
  actionLabel: string;
  resolve: (binding: { userId: string; sessionId: string } | null) => void;
}

interface AdminMfaStepUpContextValue {
  adminMutationFetch: (path: string, init: RequestInit, actionLabel?: string) => Promise<Response>;
}

const AdminMfaStepUpContext = createContext<AdminMfaStepUpContextValue | null>(null);

export const AdminMfaStepUpProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { data: session } = useSession();
  const currentUserId = (session as { user?: { id?: string } } | null)?.user?.id || '';
  const currentSessionId = (session as { session?: { id?: string } } | null)?.session?.id || '';

  const [pending, setPending] = useState<PendingStepUp | null>(null);
  const [code, setCode] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const pendingRef = useRef<PendingStepUp | null>(null);
  const submittingRef = useRef(false);
  const currentUserIdRef = useRef(currentUserId);
  const currentSessionIdRef = useRef(currentSessionId);
  useEffect(() => {
    currentUserIdRef.current = currentUserId;
    currentSessionIdRef.current = currentSessionId;
  }, [currentUserId, currentSessionId]);

  const closePending = useCallback((binding: { userId: string; sessionId: string } | null) => {
    const active = pendingRef.current;
    pendingRef.current = null;
    submittingRef.current = false;
    setPending(null);
    setCode('');
    setError(null);
    setVerifying(false);
    if (active) active.resolve(binding);
  }, []);

  const requestStepUp = useCallback(
    (actionLabel: string, fallbackUserId?: string, fallbackSessionId?: string): Promise<{ userId: string; sessionId: string } | null> => {
      if (pendingRef.current) {
        toast.error('Finish the active verification dialog before retrying.');
        return Promise.resolve(null);
      }
      const actorUserId = currentUserIdRef.current || fallbackUserId || '';
      const actorSessionId = currentSessionIdRef.current || fallbackSessionId || '';
      if (!actorUserId || !actorSessionId) {
        toast.error('Session expired. Please sign in again.');
        return Promise.resolve(null);
      }
      return new Promise((resolve) => {
        const entry: PendingStepUp = { actorUserId, actorSessionId, actionLabel, resolve };
        pendingRef.current = entry;
        setCode('');
        setError(null);
        setPending(entry);
      });
    },
    [],
  );

  const adminMutationFetch = useCallback(
    async (path: string, init: RequestInit, actionLabel = 'complete this change'): Promise<Response> => {
      // Capture intended actor and session BEFORE dispatching the initial mutation.
      const intendedUserId = currentUserIdRef.current;
      const intendedSessionId = currentSessionIdRef.current;
      const initialHeaders = new Headers(init.headers);
      if (intendedUserId && !initialHeaders.has('x-expected-admin-user-id')) {
        initialHeaders.set('x-expected-admin-user-id', intendedUserId);
      }
      if (intendedSessionId && !initialHeaders.has('x-expected-admin-session-id')) {
        initialHeaders.set('x-expected-admin-session-id', intendedSessionId);
      }

      const initialRes = await apiFetch(path, { ...init, headers: initialHeaders });
      if (initialRes.status !== 403) return initialRes;

      const cloned = await initialRes.clone().json().catch(() => null) as {
        code?: string;
        userId?: string;
        sessionId?: string;
      } | null;
      if (cloned?.code !== 'ERR_MFA_STEP_UP_REQUIRED') {
        return initialRes;
      }

      // Cancel if the authenticated actor or session changed while the initial request was in flight.
      if (
        (intendedUserId && cloned.userId && intendedUserId !== cloned.userId) ||
        (intendedSessionId && cloned.sessionId && intendedSessionId !== cloned.sessionId) ||
        (intendedUserId && currentUserIdRef.current && intendedUserId !== currentUserIdRef.current) ||
        (intendedSessionId && currentSessionIdRef.current && intendedSessionId !== currentSessionIdRef.current)
      ) {
        toast.error('Account or session changed. Action cancelled for safety.');
        return initialRes;
      }

      const binding = await requestStepUp(
        actionLabel,
        intendedUserId || cloned.userId,
        intendedSessionId || cloned.sessionId,
      );
      if (!binding) {
        return initialRes;
      }

      // Abort client-side retry if the authenticated account or session changed after verification.
      if (
        (intendedUserId && intendedUserId !== binding.userId) ||
        (intendedSessionId && intendedSessionId !== binding.sessionId) ||
        (currentUserIdRef.current && currentUserIdRef.current !== binding.userId) ||
        (currentSessionIdRef.current && currentSessionIdRef.current !== binding.sessionId)
      ) {
        toast.error('Account or session changed during verification. Action cancelled for safety.');
        return initialRes;
      }

      // Bind the retried mutation server-side to the exact verified actor and session while preserving CSRF/headers.
      const retryHeaders = new Headers(init.headers);
      retryHeaders.set('x-expected-admin-user-id', binding.userId);
      retryHeaders.set('x-expected-admin-session-id', binding.sessionId);
      return apiFetch(path, { ...init, headers: retryHeaders });
    },
    [requestStepUp],
  );

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    const active = pendingRef.current;
    if (!active || submittingRef.current) return;
    const trimmed = code.trim();
    if (!/^\d{6}$/.test(trimmed)) {
      setError('Enter the 6-digit code from your authenticator app.');
      return;
    }

    submittingRef.current = true;
    setVerifying(true);
    setError(null);
    try {
      const res = await apiFetch('/api/admin/mfa/step-up', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...csrfHeaders(),
          'x-expected-admin-user-id': active.actorUserId,
          'x-expected-admin-session-id': active.actorSessionId,
        },
        body: JSON.stringify({ code: trimmed }),
      });
      const body = await res.json().catch(() => ({})) as {
        verified?: boolean;
        userId?: string;
        sessionId?: string;
        message?: string;
        error?: string;
      };
      if (!res.ok) {
        setCode('');
        setError(body.message || body.error || 'Verification failed. Try again with a fresh code.');
        submittingRef.current = false;
        setVerifying(false);
        return;
      }

      if (
        body.verified !== true ||
        !body.userId ||
        !body.sessionId ||
        body.userId !== active.actorUserId ||
        body.sessionId !== active.actorSessionId
      ) {
        toast.error('Account or session changed during verification. Action cancelled for safety.');
        closePending(null);
        return;
      }

      closePending({ userId: body.userId, sessionId: body.sessionId });
    } catch (err: unknown) {
      setCode('');
      setError(err instanceof Error ? err.message : 'Verification failed.');
      submittingRef.current = false;
      setVerifying(false);
    }
  };

  return (
    <AdminMfaStepUpContext.Provider value={{ adminMutationFetch }}>
      {children}
      <Dialog open={pending !== null} onOpenChange={(open) => { if (!open && !verifying) closePending(null); }}>
        <DialogContent className="sm:max-w-[420px] w-full z-[100]" overlayClassName="z-[90]">
          <form onSubmit={handleVerify} className="space-y-4">
            <DialogHeader>
              <div className="flex items-center gap-2">
                <div className="size-8 rounded-lg bg-primary/10 text-primary flex items-center justify-center">
                  <ShieldCheck className="size-4" />
                </div>
                <DialogTitle>Confirm your identity</DialogTitle>
              </div>
              <DialogDescription>
                Enter your 6-digit authenticator code to {pending?.actionLabel || 'complete this change'}. Your form entries are preserved.
              </DialogDescription>
            </DialogHeader>

            {error && (
              <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                <AlertCircle className="size-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex justify-center py-2">
              <InputOTP
                autoFocus
                maxLength={6}
                value={code}
                onChange={(val) => {
                  setCode(val.replace(/\D/g, '').slice(0, 6));
                  if (error) setError(null);
                }}
                disabled={verifying}
                name="stepUpCode"
                inputMode="numeric"
                autoComplete="one-time-code"
              >
                <InputOTPGroup>
                  {[0, 1, 2, 3, 4, 5].map((i) => (
                    <InputOTPSlot key={i} index={i} />
                  ))}
                </InputOTPGroup>
              </InputOTP>
            </div>

            <DialogFooter className="gap-2 sm:gap-2">
              <Button type="button" variant="outline" onClick={() => closePending(null)} disabled={verifying}>
                Cancel
              </Button>
              <Button type="submit" disabled={verifying || code.length !== 6}>
                {verifying ? 'Verifying...' : 'Verify and continue'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </AdminMfaStepUpContext.Provider>
  );
};

export function useAdminMfaStepUp(): AdminMfaStepUpContextValue {
  const ctx = useContext(AdminMfaStepUpContext);
  if (!ctx) {
    return {
      adminMutationFetch: (path: string, init: RequestInit) => apiFetch(path, init),
    };
  }
  return ctx;
}
