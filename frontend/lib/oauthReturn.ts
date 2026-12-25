import { safeCallbackURL } from '@/lib/security';

const STORAGE_KEY = 'swyra_oauth_return_url';

function validateOAuthReturnUrl(raw: string | undefined | null): string | undefined {
  if (!raw) return undefined;
  const validated = safeCallbackURL(raw);
  if (!validated) return undefined;
  // Strictly allow only same-origin OAuth authorization continuations (never /admin or arbitrary URLs).
  if (!validated.startsWith('/api/auth/oauth2/authorize?')) return undefined;
  return validated;
}

export function saveOAuthReturnUrl(raw: string | undefined | null): void {
  const safe = validateOAuthReturnUrl(raw);
  if (!safe) return;
  try {
    sessionStorage.setItem(STORAGE_KEY, safe);
  } catch {
    // Ignore storage unavailability (private browsing / restricted storage).
  }
}

export function getOAuthReturnUrl(stateCandidate?: unknown): string | undefined {
  if (typeof stateCandidate === 'string') {
    const fromState = validateOAuthReturnUrl(stateCandidate);
    if (fromState) return fromState;
  }
  try {
    return validateOAuthReturnUrl(sessionStorage.getItem(STORAGE_KEY));
  } catch {
    return undefined;
  }
}

export function clearOAuthReturnUrl(): void {
  try {
    sessionStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage unavailability.
  }
}
