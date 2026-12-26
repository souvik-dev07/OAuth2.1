import React, { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Check, Loader2, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { ThemeToggle } from '@/components/ThemeToggle';
import { toast } from 'sonner';
import { BrandMark } from '@/components/BrandMark';
import { usePageTitle } from '@/hooks/usePageTitle';
import { apiFetch } from '@/lib/api';
import { csrfHeaders } from '@/lib/csrf';

const SCOPE_COPY: Record<string, { label: string; detail: string }> = {
  openid: {
    label: 'Verify your identity',
    detail: 'Confirms you signed in and returns your account subject ID.',
  },
  profile: {
    label: 'View basic profile',
    detail: 'Reads your display name and username if sharing is enabled.',
  },
  email: {
    label: 'View email address',
    detail: 'Reads your verified email address if sharing is enabled.',
  },
  offline_access: {
    label: 'Stay signed in',
    detail: 'Lets the app refresh access when you are not actively using it.',
  },
};

export const Consent: React.FC = () => {
  usePageTitle('Authorize application');
  const [searchParams] = useSearchParams();
  const [loadingAction, setLoadingAction] = useState<'allow' | 'deny' | null>(null);

  const clientId = searchParams.get('client_id') || 'Application';
  const rawScope = searchParams.get('scope') || 'openid profile email';
  const scopes = rawScope.split(' ').filter(Boolean);
  const redirectUri = searchParams.get('redirect_uri') || '';

  let redirectHost = '';
  if (redirectUri) {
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
      const transaction_id = searchParams.get('transaction_id') || undefined;
      const res = await apiFetch('/api/auth/oauth2/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...csrfHeaders() },
        body: JSON.stringify({
          accept,
          scope: accept ? rawScope : undefined,
          oauth_query,
          transaction_id,
        }),
      });
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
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
            <CardContent className="p-6 sm:p-7 space-y-6">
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
                  <span className="font-mono font-medium text-foreground">{clientId}</span>
                  {' '}is requesting access to your account
                  {redirectHost ? (
                    <> and will redirect back to <span className="font-mono text-foreground">{redirectHost}</span>.</>
                  ) : '.'}
                </p>
              </div>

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
                  disabled={loadingAction !== null}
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
                  disabled={loadingAction !== null}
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
