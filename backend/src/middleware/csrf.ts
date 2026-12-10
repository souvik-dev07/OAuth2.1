import { Context, Next } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import { config } from "../config";
import { isLoopbackHost, timingSafeEqualStr } from "../security/validation/security";

const CSRF_HEADER = "x-csrf-token";
const CSRF_COOKIE = "csrf_token";

function generateToken(): string {
  return crypto.randomUUID().replace(/-/g, "");
}

export async function csrfProtection(c: Context, next: Next) {
  const safeMethods = ["GET", "HEAD", "OPTIONS"];

  if (!safeMethods.includes(c.req.method)) {
    const origin = c.req.header("origin");
    const referer = c.req.header("referer");
    const cookieToken = getCookie(c, CSRF_COOKIE);
    const headerToken = c.req.header(CSRF_HEADER);

    // 1. Verify standard double-submit cookie token if provided
    if (cookieToken && headerToken && timingSafeEqualStr(cookieToken, headerToken)) {
      return await next();
    }

    // 2. For cross-origin SPA requests (where browser cookie isolation prevents reading backend cookies),
    // verify the Origin/Referer header strictly matches trusted frontend origins.
    const allowedOrigins = Array.from(
      new Set([config.frontendUrl, ...config.webauthn.allowedOrigins].filter(Boolean).map((o) => o.replace(/\/$/, "")))
    );

    if (origin && allowedOrigins.includes(origin.replace(/\/$/, ""))) {
      return await next();
    }

    if (referer) {
      try {
        const refererOrigin = new URL(referer).origin.replace(/\/$/, "");
        if (allowedOrigins.includes(refererOrigin)) {
          return await next();
        }
      } catch {
        // Invalid referer URL format
      }
    }

    // 3. For local development, permit loopback origins if the server itself is accessed on loopback or non-production
    if (origin) {
      try {
        const originUrl = new URL(origin);
        const hostHeader = c.req.header("host");
        const hostName = hostHeader ? hostHeader.split(":")[0].replace(/^\[|\]$/g, "") : "";
        const isServerLoopback = isLoopbackHost(hostName);
        if (isLoopbackHost(originUrl.hostname) && (isServerLoopback || config.env !== "production")) {
          return await next();
        }
      } catch {}
    }

    return c.json({ error: "CSRF validation failed: Origin not authorized or missing token" }, 403);
  }

  let token = getCookie(c, CSRF_COOKIE);
  if (!token) {
    token = generateToken();
    const proto = c.req.header("x-forwarded-proto") || (c.req.url.startsWith("https://") ? "https" : "http");
    const isHttps = proto === "https";
    setCookie(c, CSRF_COOKIE, token, {
      httpOnly: false,
      sameSite: isHttps && config.env === "production" ? "none" : "lax",
      secure: isHttps && config.env === "production",
      path: "/",
    });
  }

  await next();
}

