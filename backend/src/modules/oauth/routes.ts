import { Hono } from "hono";
import { config } from "../../config";
import { authProvider } from "../../infrastructure/better-auth/auth";
import { requireSuperAdmin, requireRecentMfa } from "../../middleware/admin-auth";
import { handleOAuthInitiate, handleSignInEmail, handleSignUpEmail } from "../authentication/credentials/credentials";
import { handleOAuthAuthorize } from "./authorization/authorize";
import { handleOAuthToken } from "./tokens/token";
import { handleOAuthUserInfo } from "./tokens/userinfo";
import { handleOAuthIntrospect } from "./tokens/introspect";
import { handleOAuthConsent, handleOAuthContinue } from "./consent/consent";
import { handleOAuthRevoke } from "./tokens/revoke";
import {
    handleDisabledEndpoint,
    handleAdminListUsers,
    handleAdminRevocationRoute,
    handleSocialCallback,
} from "./authorization/interceptors";
import { handleGetJwks, handleGetOpenIdConfiguration } from "./discovery/jwks";
import { handleVerifyTotp, handleVerifyBackupCode } from "../authentication/mfa/two-factor";
import { checkCompromisedPassword, clearCompromisedAccountState } from "../authentication/credentials/compromised-password";
import { getDb } from "../../infrastructure/database/mongo";

export const auth = new Hono();

// 1. Credentials and pre-login initiation
auth.get("/oauth/initiate", handleOAuthInitiate);
auth.post("/sign-in/email", handleSignInEmail);
auth.post("/sign-up/email", handleSignUpEmail);

// 2. OAuth 2.1 Core Protocol Endpoints
auth.get("/oauth2/authorize", handleOAuthAuthorize);
auth.post("/oauth2/token", handleOAuthToken);
auth.get("/oauth2/userinfo", handleOAuthUserInfo);
auth.post("/oauth2/introspect", handleOAuthIntrospect);

// 3. User Consent and Continuation
auth.post("/oauth2/consent", handleOAuthConsent);
auth.post("/oauth2/continue", handleOAuthContinue);

// 4. Disabled Dynamic Client Registration & Management Endpoints
const disabledClientEndpoints = [
    { path: "/oauth2/register", description: "Dynamic client registration is disabled" },
    { path: "/oauth2/register/*", description: "Dynamic client registration is disabled" },
    { path: "/oauth2/create-client", description: "Direct client creation is forbidden. Use /api/admin/clients." },
    { path: "/oauth2/update-client", description: "Direct client update is forbidden. Use /api/admin/clients." },
    { path: "/oauth2/delete-client", description: "Direct client deletion is forbidden. Use /api/admin/clients." },
    { path: "/oauth2/get-client", description: "Direct client lookup is forbidden. Use /api/admin/clients." },
    { path: "/oauth2/get-clients", description: "Direct client lookup is forbidden. Use /api/admin/clients." },
    { path: "/oauth2/public-client", description: "Direct public client lookup is forbidden." },
    { path: "/oauth2/public-client-prelogin", description: "Direct public client lookup is forbidden." },
    { path: "/oauth2/client/rotate-secret", description: "Direct secret rotation is forbidden. Use /api/admin/clients." },
    { path: "/oauth2/client/*", description: "Direct client management is forbidden. Use /api/admin/clients." },
    { path: "/oauth2/clients/*", description: "Direct client management is forbidden. Use /api/admin/clients." },
];

for (const { path, description } of disabledClientEndpoints) {
    auth.all(path, handleDisabledEndpoint(description));
}

// 5. Authoritative Super-Admin Gate for Better-Auth Internal Admin Routes
auth.use("/admin", requireSuperAdmin);
auth.use("/admin/*", requireSuperAdmin);
auth.use("/admin/*", async (c, next) => {
    const method = c.req.method.toUpperCase();
    if (method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE") {
        return requireRecentMfa(c, next);
    }
    return next();
});
auth.all("/admin/list-users", handleAdminListUsers);
auth.post("/admin/create-user", (c) => {
    if (config.identity.registrationMode === "verified") {
        return c.json(
            {
                error: "registration_disabled",
                code: "ERR_VERIFIED_REGISTRATION_REQUIRED",
                message: "Direct engine user creation is disabled in verified registration mode.",
            },
            403
        );
    }
    return authProvider.handler(c.req.raw);
});

// 6. OAuth 2.1 Token Revocation (RFC 7009)
auth.post("/oauth2/revoke", handleOAuthRevoke);

// 7. Durable Token Revocation on Admin Mutations
const adminRevocationRoutes = [
    "/admin/ban-user",
    "/admin/revoke-user-sessions",
    "/admin/set-password",
    "/admin/remove-user",
];

for (const routePath of adminRevocationRoutes) {
    auth.post(routePath, handleAdminRevocationRoute(routePath));
}

// 8. Social Login Callbacks
auth.all("/callback/:provider", handleSocialCallback);
auth.all("/oauth2/callback/:provider", handleSocialCallback);

// 9. Standard OIDC Discovery & JWKS Aliases (RFC 7517 / RFC 8414)
auth.get("/jwks.json", handleGetJwks);
auth.get("/jwks", handleGetJwks);
auth.get("/openid-configuration", handleGetOpenIdConfiguration);
auth.get("/oauth-authorization-server", handleGetOpenIdConfiguration);
auth.get("/capabilities", (c) => c.json({ socialProviders: { google: config.google.enabled } }));

// 10. Validated Two-Factor Verification & Telemetry
auth.post("/two-factor/verify-totp", handleVerifyTotp);
auth.post("/two-factor/verify-backup-code", handleVerifyBackupCode);

// 10.5 Password reset & password change compromised-credential screening
async function handlePasswordMutationWithScreening(c: any): Promise<Response> {
    const cloned = c.req.raw.clone();
    const body = await cloned.json().catch(() => null);
    const candidate = body && typeof body === "object" ? (body.newPassword ?? body.password) : null;
    if (typeof candidate === "string" && candidate.length > 0) {
        const check = await checkCompromisedPassword(candidate);
        if (check.compromised) {
            return c.json(
                {
                    status: false,
                    error: "compromised_password",
                    message: "This password has appeared in a known data breach. Please choose a different password.",
                },
                400
            );
        }
        if (check.policyResult === "unscreened_fail_closed") {
            return c.json(
                {
                    status: false,
                    error: "password_screening_unavailable",
                    message: "Password safety screening is temporarily unavailable. Please try again shortly.",
                },
                503
            );
        }
    }
    const res = await authProvider.handler(c.req.raw);
    if (res.ok && c.req.path.endsWith("/change-password")) {
        try {
            const session = await authProvider.api.getSession({ headers: c.req.raw.headers });
            if (session?.user?.id) {
                const database = await getDb();
                await clearCompromisedAccountState(database, session.user.id);
            }
        } catch {
            // non-fatal cleanup
        }
    }
    return res;
}

auth.post("/reset-password", handlePasswordMutationWithScreening);
auth.post("/change-password", handlePasswordMutationWithScreening);

// 11. Catch-all delegate to Better Auth
auth.all("/*", async (c) => {
    return authProvider.handler(c.req.raw);
});

export default auth;

// Re-exports for public module API and testing compatibility
export * from "./discovery/keys";
export * from "./discovery/jwt";
export * from "./clients/client-context";
export * from "../authentication/credentials/rate-limit";
export * from "../authentication/credentials/credentials";
export * from "./authorization/authorize";
export * from "./tokens/token-auth";
export * from "./tokens/token-claim";
export * from "./tokens/token-linearize";
export * from "./tokens/token-refresh-validate";
export * from "./tokens/token-refresh";
export * from "./tokens/token-code";
export * from "./tokens/token";
export * from "./tokens/userinfo";
export * from "./tokens/introspect";
export * from "./consent/consent";
export * from "./tokens/revoke";
export * from "./authorization/interceptors";
export * from "./discovery/jwks";
export * from "../authentication/mfa/two-factor";
