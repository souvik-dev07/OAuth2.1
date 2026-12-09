import { createAuthClient } from "better-auth/react";
import { oauthProviderClient } from "@better-auth/oauth-provider/client";
import { twoFactorClient } from "better-auth/client/plugins";
import { csrfHeaders } from "@/lib/csrf";

/**
 * ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 * Better Auth Client SDK
 * ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 *
 * Configured ONCE. Used across all pages.
 * Provides: signIn, signUp, signOut, useSession, oauth2.*, twoFactor.*
 */
export const authClient = createAuthClient({
  // In dev: requests go through Vite proxy (/api → localhost:3000), same-origin.
  // In prod: set VITE_AUTH_URL to the deployed API base (e.g. https://api.yourdomain.com).
  baseURL: typeof window !== 'undefined' ? window.location.origin : (import.meta.env.VITE_AUTH_URL || 'http://localhost:3000'),
  fetchOptions: {
    onRequest(context) {
      if (typeof document === 'undefined') return;
      const headers = csrfHeaders();
      if (headers['x-csrf-token']) {
        context.headers.set('x-csrf-token', headers['x-csrf-token']);
      }
    },
  },
  plugins: [
    oauthProviderClient(),
    // Intercepts sign-in when 2FA is required and redirects to the appropriate challenge page
    twoFactorClient({
      onTwoFactorRedirect() {
        if (typeof window !== 'undefined') {
          const path = window.location.pathname;
          const search = window.location.search;
          if (path.startsWith('/admin')) {
            window.location.href = `/admin/two-factor${search}`;
          } else {
            window.location.href = `/two-factor${search}`;
          }
        }
      },
    }),
  ],
});

// Export individual hooks for convenience
export const { useSession, signIn, signUp, signOut } = authClient;
