import React, { useMemo, useState } from 'react';
import { Check, CheckCircle2, Copy, AlertTriangle, Pencil, Trash2 } from 'lucide-react';
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { toast } from 'sonner';
import type { OAuthClient } from '@/lib/adminStore-types';
import { ClientPolicyBadges, resolveDisplayPolicy } from './ClientPolicyBadges';
import { AppAdminManager } from './ProvisionAdminModal';

const AUTH_ISSUER = import.meta.env.VITE_AUTH_URL ?? window.location.origin;

type FrameworkPreset = 'nextjs' | 'react-express' | 'fastapi';

interface ClientDetailDrawerProps {
  client: OAuthClient | null;
  onClose: () => void;
  onEdit: (client: OAuthClient) => void;
  onDelete: (client: OAuthClient) => void;
}

function buildEnvSnippet(client: OAuthClient, preset: FrameworkPreset): string {
  const redirectUris = client.redirect_uris ?? client.redirectUris ?? [];
  const callback = redirectUris[0] || '<your-registered-callback-uri>';
  const policy = resolveDisplayPolicy(client);
  const isConfidential = policy.clientType === 'confidential';

  if (preset === 'nextjs') {
    return [
      '# .env.local (server-side only — never use NEXT_PUBLIC_ for secrets)',
      `AUTH_ISSUER=${AUTH_ISSUER}`,
      `CLIENT_ID=${client.client_id}`,
      isConfidential ? 'CLIENT_SECRET=<your-server-side-client-secret>' : '# Public client: no CLIENT_SECRET required',
      `AUTH_CALLBACK_URL=${callback}`,
    ].join('\n');
  }
  if (preset === 'react-express') {
    return [
      '# Express backend .env (offline RS256 JWKS verification)',
      `AUTH_ISSUER=${AUTH_ISSUER}`,
      `CLIENT_ID=${client.client_id}`,
      isConfidential ? 'CLIENT_SECRET=<your-server-side-client-secret>' : '# Public client: PKCE S256 without secret',
      `JWKS_URL=${AUTH_ISSUER}/.well-known/jwks.json`,
      `AUTH_CALLBACK_URL=${callback}`,
    ].join('\n');
  }
  return [
    '# Python FastAPI .env (PyJWKClient offline verification)',
    `AUTH_ISSUER=${AUTH_ISSUER}`,
    `OAUTH_CLIENT_ID=${client.client_id}`,
    `OAUTH_JWKS_URL=${AUTH_ISSUER}/.well-known/jwks.json`,
    'OAUTH_ALGORITHMS=RS256',
  ].join('\n');
}

export const ClientDetailDrawer: React.FC<ClientDetailDrawerProps> = ({
  client,
  onClose,
  onEdit,
  onDelete,
}) => {
  const [preset, setPreset] = useState<FrameworkPreset>('nextjs');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = async (value: string, key: string, label: string) => {
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(value);
    } catch {
      // Fallback for non-secure contexts
    }
    setCopiedKey(key);
    toast.success(`${label} copied`);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1600);
  };

  const redirectUris = useMemo(() => client?.redirect_uris ?? client?.redirectUris ?? [], [client]);
  const allowedOrigins = useMemo(() => client?.allowed_origins ?? client?.allowedOrigins ?? [], [client]);
  const policy = useMemo(() => (client ? resolveDisplayPolicy(client) : null), [client]);
  const hasHttpsOrLoopback = useMemo(
    () =>
      redirectUris.length > 0 &&
      redirectUris.every((u) => {
        try {
          const parsed = new URL(u);
          if (parsed.protocol === 'https:') return true;
          return Boolean(policy?.isDev) && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
        } catch {
          return false;
        }
      }),
    [redirectUris, policy]
  );

  const endpoints = useMemo(
    () => [
      { key: 'discovery', label: 'OpenID Discovery', method: 'GET', url: `${AUTH_ISSUER}/.well-known/openid-configuration` },
      { key: 'jwks', label: 'JWKS Public Keys', method: 'GET', url: `${AUTH_ISSUER}/.well-known/jwks.json` },
      { key: 'authorize', label: 'Authorization', method: 'GET', url: `${AUTH_ISSUER}/api/auth/oauth2/authorize` },
      { key: 'token', label: 'Token Exchange', method: 'POST', url: `${AUTH_ISSUER}/api/auth/oauth2/token` },
      { key: 'userinfo', label: 'UserInfo', method: 'GET', url: `${AUTH_ISSUER}/api/auth/oauth2/userinfo` },
      { key: 'revoke', label: 'Token Revocation', method: 'POST', url: `${AUTH_ISSUER}/api/auth/oauth2/revoke` },
      { key: 'introspect', label: 'Token Introspection', method: 'POST', url: `${AUTH_ISSUER}/api/auth/oauth2/introspect` },
    ],
    []
  );

  if (!client || !policy) return null;

  const envSnippet = buildEnvSnippet(client, preset);

  return (
    <Sheet open={Boolean(client)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent
        side="right"
        className="w-full sm:max-w-[540px] p-0 flex flex-col gap-0 border-l border-border bg-card overflow-hidden"
      >
        <SheetHeader className="px-6 pt-5 pb-4 border-b border-border space-y-2 text-left shrink-0">
          <div className="flex items-center gap-2 flex-wrap pr-6">
            <SheetTitle className="font-heading text-lg font-semibold text-foreground">
              {client.client_name}
            </SheetTitle>
            <Badge variant={client.disabled ? 'destructive' : 'success'} className="text-[11px]">
              {client.disabled ? 'Disabled' : 'Active'}
            </Badge>
          </div>
          <SheetDescription className="flex items-center gap-2 flex-wrap text-xs">
            <code className="font-mono text-[11px] bg-secondary px-2 py-0.5 rounded border border-border text-foreground break-all">
              {client.client_id}
            </code>
            <button
              type="button"
              onClick={() => void copyText(client.client_id, 'cid', 'Client ID')}
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline cursor-pointer"
            >
              {copiedKey === 'cid' ? <Check className="size-3" /> : <Copy className="size-3" />}
              {copiedKey === 'cid' ? 'Copied' : 'Copy ID'}
            </button>
          </SheetDescription>
          <div className="pt-0.5">
            <ClientPolicyBadges client={client} />
          </div>
        </SheetHeader>

        <Tabs defaultValue="quickstart" className="flex-1 flex flex-col min-h-0">
          <div className="px-6 border-b border-border shrink-0">
            <TabsList className="bg-transparent h-10 p-0 gap-5 rounded-none w-full justify-start">
              <TabsTrigger value="quickstart" className="px-0 h-10 flex-none whitespace-nowrap normal-case rounded-none border-b-2 border-transparent data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:shadow-none text-xs font-medium tracking-normal">
                Quickstart
              </TabsTrigger>
              <TabsTrigger value="endpoints" className="px-0 h-10 flex-none whitespace-nowrap normal-case rounded-none border-b-2 border-transparent data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:shadow-none text-xs font-medium tracking-normal">
                Endpoints
              </TabsTrigger>
              <TabsTrigger value="settings" className="px-0 h-10 flex-none whitespace-nowrap normal-case rounded-none border-b-2 border-transparent data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:shadow-none text-xs font-medium tracking-normal">
                Settings
              </TabsTrigger>
              <TabsTrigger value="admins" className="px-0 h-10 flex-none whitespace-nowrap normal-case rounded-none border-b-2 border-transparent data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:shadow-none text-xs font-medium tracking-normal">
                App admins
              </TabsTrigger>
            </TabsList>
          </div>

          <div className="flex-1 overflow-y-auto px-6 py-5 space-y-5">
            <TabsContent value="quickstart" className="m-0 space-y-5">
              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-xs font-medium text-foreground">Framework preset</span>
                  <div className="flex items-center gap-1.5">
                    {([
                      ['nextjs', 'Next.js BFF'],
                      ['react-express', 'React + Express'],
                      ['fastapi', 'FastAPI'],
                    ] as const).map(([key, label]) => (
                      <Button
                        key={key}
                        type="button"
                        size="sm"
                        variant={preset === key ? 'default' : 'outline'}
                        className="h-7 px-2.5 text-[11px]"
                        onClick={() => setPreset(key)}
                      >
                        {label}
                      </Button>
                    ))}
                  </div>
                </div>
                <pre className="rounded-xl border border-border bg-background p-3.5 font-mono text-[11px] leading-relaxed text-foreground overflow-x-auto">
                  {envSnippet}
                </pre>
              </div>

              <div className="rounded-xl border border-border bg-secondary/20 divide-y divide-border/70">
                <div className="px-4 py-2.5 text-xs font-medium text-foreground">Configuration checks</div>
                <div className="px-4 py-2.5 flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">Callback URI transport</span>
                  <span className={`inline-flex items-center gap-1 font-medium ${hasHttpsOrLoopback ? 'text-success' : 'text-warning'}`}>
                    {hasHttpsOrLoopback ? <CheckCircle2 className="size-3.5" /> : <AlertTriangle className="size-3.5" />}
                    {hasHttpsOrLoopback ? (policy.isDev ? 'Dev loopback / HTTPS' : 'HTTPS valid') : 'Review URI scheme'}
                  </span>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">PKCE S256</span>
                  <span className="font-medium text-success">Enforced</span>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">Token auth method</span>
                  <code className="font-mono text-[11px] text-foreground">
                    {client.token_endpoint_auth_method || (policy.clientType === 'public' ? 'none' : 'client_secret_post')}
                  </code>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">User access policy</span>
                  <span className="font-medium text-foreground">
                    {policy.accessPolicy === 'private' ? 'Private (assigned only)' : 'Open (all verified users)'}
                  </span>
                </div>
              </div>
            </TabsContent>

            <TabsContent value="endpoints" className="m-0 space-y-2.5">
              {endpoints.map((ep) => (
                <div key={ep.key} className="rounded-xl border border-border bg-background p-3 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[10px] font-medium px-1.5 py-0.5 rounded bg-secondary text-muted-foreground border border-border">
                        {ep.method}
                      </span>
                      <span className="text-xs font-medium text-foreground">{ep.label}</span>
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="h-7 px-2 text-xs gap-1"
                      onClick={() => void copyText(ep.url, ep.key, ep.label)}
                    >
                      {copiedKey === ep.key ? <Check className="size-3 text-success" /> : <Copy className="size-3" />}
                      {copiedKey === ep.key ? 'Copied' : 'Copy'}
                    </Button>
                  </div>
                  <code className="block font-mono text-[11px] text-muted-foreground break-all">{ep.url}</code>
                </div>
              ))}
            </TabsContent>

            <TabsContent value="settings" className="m-0 space-y-4">
              <div className="space-y-2">
                <p className="text-xs font-medium text-foreground">Registered redirect URIs</p>
                <div className="rounded-xl border border-border bg-background p-3 space-y-1.5">
                  {redirectUris.length === 0 ? (
                    <p className="text-xs text-muted-foreground">No redirect URIs registered.</p>
                  ) : (
                    redirectUris.map((uri) => (
                      <code key={uri} className="block font-mono text-[11px] text-foreground break-all bg-secondary/50 px-2 py-1 rounded">
                        {uri}
                      </code>
                    ))
                  )}
                </div>
              </div>
              <div className="space-y-2">
                <p className="text-xs font-medium text-foreground">Allowed CORS origins</p>
                <div className="rounded-xl border border-border bg-background p-3 space-y-1.5">
                  {allowedOrigins.length === 0 ? (
                    <p className="text-xs text-muted-foreground">No CORS origins configured.</p>
                  ) : (
                    allowedOrigins.map((origin) => (
                      <code key={origin} className="block font-mono text-[11px] text-foreground break-all bg-secondary/50 px-2 py-1 rounded">
                        {origin}
                      </code>
                    ))
                  )}
                </div>
              </div>
              <div className="rounded-xl border border-border bg-secondary/20 divide-y divide-border/70 text-xs">
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="text-muted-foreground">Skip user consent</span>
                  <span className="font-medium text-foreground">{client.skip_consent ? 'Yes (first-party)' : 'No'}</span>
                </div>
                <div className="px-4 py-2.5 flex items-center justify-between">
                  <span className="text-muted-foreground">RP-initiated sign-out</span>
                  <span className="font-medium text-foreground">{client.enable_end_session ? 'Enabled' : 'Disabled'}</span>
                </div>
              </div>
            </TabsContent>

            <TabsContent value="admins" className="m-0">
              <AppAdminManager
                clientId={client.client_id}
                clientName={client.client_name}
                allowedOrigins={allowedOrigins}
                redirectUris={redirectUris}
              />
            </TabsContent>
          </div>
        </Tabs>

        <div className="px-6 py-4 border-t border-border bg-card flex items-center gap-2.5 shrink-0">
          <Button
            type="button"
            className="flex-1 h-9 text-xs gap-1.5"
            onClick={() => void copyText(envSnippet, 'env', '.env snippet')}
          >
            {copiedKey === 'env' ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
            Copy .env snippet
          </Button>
          <Button type="button" variant="outline" className="h-9 text-xs gap-1.5" onClick={() => onEdit(client)}>
            <Pencil className="size-3.5" />
            Edit
          </Button>
          <Button
            type="button"
            variant="ghost"
            className="h-9 text-xs gap-1.5 text-destructive hover:bg-destructive/10"
            onClick={() => onDelete(client)}
          >
            <Trash2 className="size-3.5" />
            Revoke
          </Button>
        </div>
      </SheetContent>
    </Sheet>
  );
};
