import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AlertCircle, ArrowLeftRight, Check, Loader2, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { ThemeToggle } from '@/components/ThemeToggle';
import { toast } from 'sonner';
import { BrandMark } from '@/components/BrandMark';
import { usePageTitle } from '@/hooks/usePageTitle';
import { apiFetch } from '@/lib/api';
import { csrfHeaders } from '@/lib/csrf';

const SCOPE_COPY: Record<string, { label: string; detail: string }> = {
  openid: { label: 'Verify your identity', detail: 'Confirms you signed in and returns your account subject ID.' },
  profile: { label: 'View basic profile', detail: 'Reads your display name and username if sharing is enabled.' },
  email: { label: 'View email address', detail: 'Reads your verified email address if sharing is enabled.' },
  offline_access: { label: 'Stay signed in', detail: 'Lets the app refresh access when you are not actively using it.' },
};

interface ConsentContextData {
  transactionId: string;
  selectionRevision: number;
  expectedUserId?: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  redirectHost: string;
  scopes: string[];
  account: {
    displayName: string;
    email: string | null;
    initials: string;
  };
  switchAccountUrl: string;
  canSwitchAccount: boolean;
}

export const Consent: React.FC = () => {
  usePageTitle('Authorize application');
  const [searchParams] = useSearchParams();
  const [loadingAction, setLoadingAction] = useState<'allow' | 'deny' | null>(null);
  const transactionId = searchParams.get('transaction_id') || '';
  const [contextData, setContextData] = useState<ConsentContextData | null>(null);
  const [contextLoading, setContextLoading] = useState(Boolean(transactionId));
  const [contextError, setContextError] = useState<string | null>(null);
  const [contextReloadKey, setContextReloadKey] = useState(0);

  useEffect(() => {
    if (!transactionId) {
      setContextLoading(false);
      return;
    }
    const controller = new AbortController();
    setContextLoading(true);
    setContextError(null);
    apiFetch(`/api/identity/consent/context?transaction_id=${encodeURIComponent(transactionId)}`, {
      signal: controller.signal,
    })
      .then(async (res) => {
        const body = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(body?.message || body?.error_description || 'Your authorization session expired or is no longer valid.');
        }
        return body as ConsentContextData;
      })
      .then((data) => {
        if (!controller.signal.aborted) {
          setContextData(data);
        }
      })
      .catch((err: unknown) => {
        if (!controller.signal.aborted) {
          setContextData(null);
          setContextError(err instanceof Error ? err.message : 'Unable to verify authorization context.');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setContextLoading(false);
        }
      });
    return () => controller.abort();
  }, [transactionId, contextReloadKey]);

  const fallbackClientId = searchParams.get('client_id') || 'Application';
  const fallbackRawScope = searchParams.get('scope') || 'openid profile email';
  const fallbackRedirectUri = searchParams.get('redirect_uri') || '';

  const clientId = contextData?.clientId || fallbackClientId;
  const clientName = contextData?.clientName || clientId;
  const scopes = contextData?.scopes?.length ? contextData.scopes : fallbackRawScope.split(' ').filter(Boolean);
  const rawScope = scopes.join(' ');
  const redirectUri = contextData?.redirectUri || fallbackRedirectUri;

  let redirectHost = contextData?.redirectHost || '';
  if (!redirectHost && redirectUri) {
    try {
      redirectHost = new URL(redirectUri).host;
    } catch {
      redirectHost = '';
    }
  }

  const handleConsent = async (accept: boolean) => {
    setLoadingAction(accept ? 'allow' : 'deny');
    try {
      const oauth_query = searchParams.get('oauth_query') || window.location.search.slice(1) || undefined;
      const transaction_id = transactionId || undefined;
      const rawUrlRev = searchParams.get('selection_revision');
      const parsedUrlRev = rawUrlRev !== null && /^\d+$/.test(rawUrlRev) ? Number(rawUrlRev) : undefined;
      const expectedRevision = contextData
        ? contextData.selectionRevision
        : (parsedUrlRev !== undefined && Number.isSafeInteger(parsedUrlRev) ? parsedUrlRev : undefined);
      const res = await apiFetch('/api/auth/oauth2/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...csrfHeaders() },
        body: JSON.stringify({
          accept,
          scope: accept ? rawScope : undefined,
          oauth_query,
          transaction_id,
          ...(expectedRevision !== undefined ? { expectedRevision } : {}),
          ...(contextData?.expectedUserId ? { expectedUserId: contextData.expectedUserId } : {}),
        }),
      });
      const data = await res.json().catch(() => ({}));

      if (res.status === 409) {
        toast.error(data?.error_description || 'The selected account changed. Refreshing authorization details.');
        setContextReloadKey((k) => k + 1);
        setLoadingAction(null);
      } else if (!res.ok) {
        toast.error(data?.message || data?.error_description || 'Consent failed');
        setLoadingAction(null);
      } else if (data?.url) {
        window.location.assign(data.url);
      } else {
        setLoadingAction(null);
      }
    } catch {
      toast.error('Authorization failed. Please try again.');
      setLoadingAction(null);
    }
  };

  const canSwitch = Boolean(contextData?.canSwitchAccount && contextData?.switchAccountUrl?.startsWith('/api/auth/oauth2/authorize?'));

  return (
    <div className="min-h-dvh w-full flex flex-col bg-background text-foreground">
      <header className="w-full">
        <div className="w-full max-w-4xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <BrandMark />
          <ThemeToggle />
        </div>
      </header>

      <main className="flex-1 w-full flex items-center justify-center px-4 sm:px-6 pb-12 pt-4">
        <div className="w-full max-w-md mx-auto animate-content-reveal">
          <Card className="w-full border border-border bg-card rounded-2xl overflow-hidden shadow-[var(--shadow-card)]">
            <CardContent className="p-6 sm:p-7 space-y-5">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <h1 className="font-heading text-xl font-semibold tracking-tight text-foreground">
                    Authorize access
                  </h1>
                  <span className="font-mono text-[11px] text-muted-foreground border border-border px-2 py-0.5 rounded-md bg-secondary/40">
                    OAuth 2.1
                  </span>
                </div>
                <p className="text-xs sm:text-sm text-muted-foreground leading-relaxed">
                  <span className="font-medium text-foreground">{clientName}</span>
                  {clientName !== clientId && (
                    <> (<span className="font-mono text-xs text-muted-foreground">{clientId}</span>)</>
                  )}
                  {' '}is requesting access to your account
                  {redirectHost ? (
                    <> and will redirect back to <span className="font-mono text-foreground">{redirectHost}</span>.</>
                  ) : '.'}
                </p>
              </div>

              {contextError ? (
                <div role="alert" className="rounded-xl border border-destructive/30 bg-destructive/10 p-4 flex items-start gap-2.5 text-xs text-destructive">
                  <AlertCircle className="size-4 shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    <p className="font-medium">Authorization session invalid</p>
                    <p className="text-destructive/90 leading-relaxed">{contextError}</p>
                  </div>
                </div>
              ) : contextLoading ? (
                <div className="rounded-xl border border-border bg-secondary/25 px-3.5 py-3 flex items-center gap-3 animate-pulse" aria-busy="true">
                  <div className="size-9 rounded-full bg-secondary shrink-0" />
                  <div className="space-y-1.5 flex-1 min-w-0">
                    <div className="h-3 w-28 rounded bg-secondary" />
                    <div className="h-2.5 w-40 rounded bg-secondary" />
                  </div>
                </div>
              ) : contextData?.account ? (
                <div
                  data-testid="consent-selected-account"
                  className="rounded-xl border border-border bg-secondary/25 px-3.5 py-3 flex items-center justify-between gap-3"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div
                      aria-hidden="true"
                      className="size-9 rounded-full bg-primary/15 border border-primary/25 text-primary flex items-center justify-center font-heading text-xs font-semibold shrink-0"
                    >
                      {contextData.account.initials}
                    </div>
                    <div className="min-w-0">
                      <p className="text-xs sm:text-sm font-medium text-foreground truncate">
                        {contextData.account.displayName}
                      </p>
                      {contextData.account.email && (
                        <p className="font-mono text-[11px] text-muted-foreground truncate">
                          {contextData.account.email}
                        </p>
                      )}
                    </div>
                  </div>
                  {canSwitch && (
                    <a
                      href={contextData.switchAccountUrl}
                      className="inline-flex items-center gap-1 rounded-lg border border-border bg-card px-2.5 py-1.5 text-[11px] font-medium text-foreground hover:bg-secondary/60 transition-colors shrink-0"
                    >
                      <ArrowLeftRight className="size-3" />
                      Switch
                    </a>
                  )}
                </div>
              ) : null}

              <div className="rounded-xl border border-border bg-secondary/25 p-4 space-y-3">
                <p className="text-xs font-medium text-muted-foreground">
                  Requested permissions
                </p>
                <ul className="space-y-3">
                  {scopes.map((scope) => {
                    const info = SCOPE_COPY[scope] || {
                      label: scope,
                      detail: `Custom permission requested by this application.`,
                    };
                    return (
                      <li key={scope} className="flex items-start gap-3">
                        <span className="mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-sm bg-primary/12 text-primary border border-primary/25">
                          <Check className="size-2.5" strokeWidth={2.5} />
                        </span>
                        <div className="min-w-0 space-y-0.5">
                          <p className="text-xs font-medium text-foreground">{info.label}</p>
                          <p className="text-xs text-muted-foreground leading-relaxed">{info.detail}</p>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <Button
                  type="button"
                  variant="outline"
                  className="h-10 rounded-lg text-xs sm:text-sm font-medium"
                  onClick={() => void handleConsent(false)}
                  disabled={loadingAction !== null || Boolean(contextError)}
                >
                  {loadingAction === 'deny' ? (
                    <span className="inline-flex items-center gap-1.5">
                      <Loader2 className="size-3.5 animate-spin" />
                      Denying
                    </span>
                  ) : 'Deny'}
                </Button>
                <Button
                  type="button"
                  className="h-10 rounded-lg text-xs sm:text-sm font-medium"
                  onClick={() => void handleConsent(true)}
                  disabled={loadingAction !== null || contextLoading || Boolean(contextError)}
                >
                  {loadingAction === 'allow' ? (
                    <span className="inline-flex items-center gap-1.5">
                      <Loader2 className="size-3.5 animate-spin" />
                      Authorizing
                    </span>
                  ) : 'Authorize'}
                </Button>
              </div>

              <div className="flex items-center justify-center gap-1.5 text-xs text-muted-foreground pt-1">
                <ShieldCheck className="size-3.5 text-muted-foreground shrink-0" />
                <span>You can disconnect this app anytime from your account.</span>
              </div>
            </CardContent>
          </Card>
        </div>
      </main>
    </div>
  );
};
