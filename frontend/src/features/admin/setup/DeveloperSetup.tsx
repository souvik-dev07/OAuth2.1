import React, { useState } from 'react';
import { NavLink } from 'react-router-dom';
import { Check, CheckCircle2, Copy, ExternalLink, ShieldCheck, Terminal } from 'lucide-react';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { usePageTitle } from '@/hooks/usePageTitle';
import { toast } from 'sonner';

const AUTH_ISSUER = import.meta.env.VITE_AUTH_URL ?? window.location.origin;

const CURL_VERIFY = `# 1. Verify OIDC discovery & RS256 JWKS
curl -sf ${AUTH_ISSUER}/.well-known/openid-configuration | jq .issuer
curl -sf ${AUTH_ISSUER}/.well-known/jwks.json | jq '.keys | length'

# 2. Exchange authorization code with PKCE (S256)
curl -X POST ${AUTH_ISSUER}/api/auth/oauth2/token \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "grant_type=authorization_code&code=$CODE&code_verifier=$VERIFIER&redirect_uri=$CALLBACK&client_id=$CLIENT_ID"

# 3. Validate consumer app integration rules before shipping
npm run security:integration-check`;

export const DeveloperSetup: React.FC = () => {
  usePageTitle('Setup & docs');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = async (value: string, key: string, label: string) => {
    try {
      if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(value);
    } catch { /* ignore */ }
    setCopiedKey(key);
    toast.success(`${label} copied`);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1600);
  };

  return (
    <div className="flex flex-col gap-6 sm:gap-7">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-heading text-2xl sm:text-3xl font-semibold text-foreground tracking-tight leading-tight">
            Developer setup &amp; integration
          </h1>
          <p className="mt-1 font-sans text-sm text-muted-foreground max-w-2xl">
            Configure M Auth locally, pick the right OAuth 2.1 client type, and verify your consumer integration end to end.
          </p>
        </div>
        <NavLink to="/admin/clients">
          <Button className="h-9 px-4 text-xs">Register application</Button>
        </NavLink>
      </div>

      {/* Public vs Confidential decision cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card className="border-primary/35 bg-card">
          <CardContent className="p-5 sm:p-6 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-heading text-base font-semibold text-foreground">Confidential client</h2>
              <Badge variant="success" className="text-[11px]">Recommended for web apps</Badge>
            </div>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Use for Next.js App Router BFF, Express, FastAPI, or any server-rendered backend that can store <code className="font-mono text-foreground">CLIENT_SECRET</code> strictly server-side.
            </p>
            <div className="pt-2 border-t border-border/60 flex items-center justify-between text-xs">
              <code className="font-mono text-[11px] text-muted-foreground">client_secret_post · PKCE S256</code>
              <span className="text-muted-foreground">Never in NEXT_PUBLIC_ / VITE_</span>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardContent className="p-5 sm:p-6 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="font-heading text-base font-semibold text-foreground">Public client</h2>
              <Badge variant="secondary" className="text-[11px]">No client secret</Badge>
            </div>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Use for pure React SPAs (Vite), native mobile apps, and desktop CLIs. Authenticates strictly with PKCE <code className="font-mono text-foreground">S256</code> and exact registered redirect URIs.
            </p>
            <div className="pt-2 border-t border-border/60 flex items-center justify-between text-xs">
              <code className="font-mono text-[11px] text-muted-foreground">token auth: none · PKCE S256</code>
              <span className="text-muted-foreground">Never bundle secrets</span>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* First-time setup checklist + Verification commands */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <Card className="lg:col-span-5 bg-card">
          <CardContent className="p-5 sm:p-6 space-y-4">
            <div className="flex items-center gap-2 pb-3 border-b border-border/60">
              <CheckCircle2 className="size-4 text-primary shrink-0" />
              <h2 className="font-heading text-base font-semibold text-foreground">First-time setup checklist</h2>
            </div>
            <ol className="divide-y divide-border/50 text-xs">
              <li className="py-3 flex items-center justify-between gap-3">
                <span className="text-foreground">1. Generate local dev config</span>
                <button
                  type="button"
                  onClick={() => void copyText('npm run setup:local', 'setup', 'Command')}
                  className="font-mono text-[11px] text-primary hover:underline cursor-pointer shrink-0"
                >
                  {copiedKey === 'setup' ? 'Copied' : 'npm run setup:local'}
                </button>
              </li>
              <li className="py-3 flex items-center justify-between gap-3">
                <span className="text-foreground">2. Validate DB, Redis &amp; keys</span>
                <button
                  type="button"
                  onClick={() => void copyText('npm run doctor', 'doctor', 'Command')}
                  className="font-mono text-[11px] text-primary hover:underline cursor-pointer shrink-0"
                >
                  {copiedKey === 'doctor' ? 'Copied' : 'npm run doctor'}
                </button>
              </li>
              <li className="py-3 flex items-center justify-between gap-3">
                <span className="text-foreground">3. Register exact redirect URI</span>
                <Badge variant="outline" className="text-[10px]">No wildcards</Badge>
              </li>
              <li className="py-3 flex items-center justify-between gap-3">
                <span className="text-foreground">4. Verify offline RS256 JWKS</span>
                <a
                  href={`${AUTH_ISSUER}/.well-known/jwks.json`}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 font-mono text-[11px] text-primary hover:underline shrink-0"
                >
                  jwks.json <ExternalLink className="size-3" />
                </a>
              </li>
              <li className="py-3 flex items-center justify-between gap-3">
                <span className="text-foreground">5. Production deployment</span>
                <Badge variant="secondary" className="text-[10px]">Docker / AWS SAM</Badge>
              </li>
            </ol>
          </CardContent>
        </Card>

        <Card className="lg:col-span-7 bg-card">
          <CardContent className="p-5 sm:p-6 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-border/60">
              <div className="flex items-center gap-2">
                <Terminal className="size-4 text-muted-foreground shrink-0" />
                <h2 className="font-heading text-base font-semibold text-foreground">Integration verification</h2>
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-8 text-xs gap-1.5"
                onClick={() => void copyText(CURL_VERIFY, 'curl', 'Verification commands')}
              >
                {copiedKey === 'curl' ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                {copiedKey === 'curl' ? 'Copied' : 'Copy commands'}
              </Button>
            </div>
            <pre className="rounded-xl border border-border bg-background p-4 font-mono text-[11px] leading-relaxed text-foreground overflow-x-auto">
              {CURL_VERIFY}
            </pre>
            <div className="flex items-start gap-2 rounded-lg border border-border bg-secondary/25 px-3.5 py-2.5 text-xs text-muted-foreground">
              <ShieldCheck className="size-4 text-primary shrink-0 mt-0.5" />
              <span>
                Always validate <code className="font-mono text-foreground">iss</code>, <code className="font-mono text-foreground">aud</code>, <code className="font-mono text-foreground">exp</code>, and token purpose offline using <code className="font-mono text-foreground">/.well-known/jwks.json</code>. See <code className="font-mono text-foreground">docs/INTEGRATION.md</code> and <code className="font-mono text-foreground">docs/DEPLOYMENT.md</code>.
              </span>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
