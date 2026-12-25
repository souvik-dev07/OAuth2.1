import { useSearchParams } from 'react-router-dom';

const APPROVED_FIRST_PARTY_PREFIXES = ['/account'];

function isValidClientId(value: string): boolean {
  // Accept any alphanumeric string between 8-128 chars
  return /^[a-zA-Z0-9_-]{8,128}$/.test(value);
}

function isValidRedirectUri(uri: string | null): boolean {
  if (!uri) return false;
  try {
    const url = new URL(uri);
    return ['http:', 'https:'].includes(url.protocol);
  } catch {
    return false;
  }
}

function isApprovedFirstPartyCallback(raw: string | null): boolean {
  if (!raw) return true;
  if (!raw.startsWith('/') || raw.startsWith('//')) return false;
  const pathname = raw.split('?')[0].split('#')[0];
  if (pathname.startsWith('/admin') || pathname.startsWith('/api/admin')) return false;
  return APPROVED_FIRST_PARTY_PREFIXES.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

export function useOAuthParams() {
  const [params] = useSearchParams();

  const clientId            = params.get('client_id');
  const redirectUri         = params.get('redirect_uri');
  const state               = params.get('state');
  const codeChallenge       = params.get('code_challenge');
  const codeChallengeMethod = params.get('code_challenge_method');
  const responseType        = params.get('response_type');
  const scope               = params.get('scope');
  const callbackURL         = params.get('callbackURL');

  const isOAuthAttempt = Boolean(
    clientId ||
    redirectUri ||
    state ||
    codeChallenge ||
    codeChallengeMethod ||
    responseType ||
    scope,
  );

  const isFirstParty = !isOAuthAttempt;

  const isValid = isOAuthAttempt
    ? Boolean(
        clientId &&
        redirectUri &&
        state &&
        codeChallenge &&
        codeChallengeMethod === 'S256' &&
        isValidClientId(clientId) &&
        isValidRedirectUri(redirectUri),
      )
    : isApprovedFirstPartyCallback(callbackURL);

  return {
    clientId,
    redirectUri,
    state,
    codeChallenge,
    codeChallengeMethod,
    isOAuthAttempt,
    isFirstParty,
    isValid,
  };
}
