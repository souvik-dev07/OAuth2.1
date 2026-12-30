import { cookies } from 'next/headers';
import { NextRequest, NextResponse } from 'next/server';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { exchangeCodeForTokens, getUserInfo, requireEnv } from '@/lib/oauth';

const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function getCachedJwks(issuer: string) {
  let set = jwksCache.get(issuer);
  if (!set) {
    set = createRemoteJWKSet(new URL(`${issuer.replace(/\/$/, '')}/.well-known/jwks.json`));
    jwksCache.set(issuer, set);
  }
  return set;
}

async function resolveUserClaimsFromIdTokenOrUserInfo(tokens: {
  id_token?: string;
  access_token: string;
  scope?: string;
}): Promise<Record<string, unknown>> {
  const issuer = requireEnv('AUTH_ISSUER').replace(/\/$/, '');
  const clientId = requireEnv('CLIENT_ID');
  const scopeSet = new Set((tokens.scope || '').split(/\s+/).filter(Boolean));
  if (tokens.id_token) {
    try {
      const { payload } = await jwtVerify(tokens.id_token, getCachedJwks(issuer), {
        algorithms: ['RS256'],
        issuer,
        audience: clientId,
      });
      const hasSub = typeof payload.sub === 'string' && payload.sub.length > 0;
      const needsEmail = scopeSet.has('email');
      const needsProfile = scopeSet.has('profile');
      const hasEmail = !needsEmail || typeof payload.email === 'string';
      const hasName = !needsProfile || typeof payload.name === 'string';
      if (hasSub && hasEmail && hasName) {
        return {
          sub: payload.sub,
          ...(payload.email !== undefined ? { email: payload.email } : {}),
          ...(payload.email_verified !== undefined ? { email_verified: payload.email_verified } : {}),
          ...(payload.name !== undefined ? { name: payload.name } : {}),
        };
      }
    } catch {
      // Fall back to authenticated UserInfo endpoint if ID token lacks claims or fails offline verification.
    }
  }
  return getUserInfo(tokens.access_token);
}

export async function GET(request: NextRequest) {
  const searchParams = request.nextUrl.searchParams;
  const code = searchParams.get('code');
  const state = searchParams.get('state');
  const error = searchParams.get('error');
  const errorDescription = searchParams.get('error_description');

  const redirectUri = requireEnv('AUTH_CALLBACK_URL');

  if (error) {
    return NextResponse.redirect(
      new URL(`/?error=${encodeURIComponent(errorDescription || error)}`, redirectUri)
    );
  }

  const cookieStore = await cookies();
  const storedState = cookieStore.get('oauth_state')?.value || request.cookies.get('oauth_state')?.value;
  const codeVerifier = cookieStore.get('oauth_verifier')?.value || request.cookies.get('oauth_verifier')?.value;

  if (!state || !storedState || state !== storedState) {
    console.error(`[OAuth State Mismatch] Received state: "${state}", Stored state: "${storedState}"`);
    return NextResponse.redirect(
      new URL('/?error=Invalid+OAuth+state+mismatch', redirectUri)
    );
  }

  if (!code || !codeVerifier) {
    return NextResponse.redirect(
      new URL('/?error=Missing+authorization+code+or+verifier', redirectUri)
    );
  }

  try {
    const tokens = await exchangeCodeForTokens(code, codeVerifier, redirectUri);
    const userInfo = await resolveUserClaimsFromIdTokenOrUserInfo(tokens);

    const sessionPayload = {
      tokens,
      user: userInfo,
      createdAt: Date.now(),
    };

    cookieStore.set('auth_session', JSON.stringify(sessionPayload), {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/',
      maxAge: tokens.expires_in || 3600,
    });

    cookieStore.delete('oauth_verifier');
    cookieStore.delete('oauth_state');

    const response = NextResponse.redirect(new URL('/dashboard', redirectUri));
    response.cookies.set('auth_session', JSON.stringify(sessionPayload), {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/',
      maxAge: tokens.expires_in || 3600,
    });
    response.cookies.delete('oauth_verifier');
    response.cookies.delete('oauth_state');

    return response;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Authentication failed';
    return NextResponse.redirect(
      new URL(`/?error=${encodeURIComponent(message)}`, redirectUri)
    );
  }
}
