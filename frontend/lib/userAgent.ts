/**
 * Parses a raw HTTP User-Agent string into a concise human-readable device summary.
 * Returns null when no User-Agent was recorded so callers distinguish unavailable data honestly.
 */
export function summarizeUserAgent(userAgent?: string | null): { title: string; isMobile: boolean } | null {
  if (!userAgent || !userAgent.trim()) return null;
  const ua = userAgent.toLowerCase();
  const isMobile = /iphone|ipad|android|mobile/.test(ua);

  let browser = "";
  if (ua.includes("edg/")) browser = "Edge";
  else if (ua.includes("opr/") || ua.includes("opera")) browser = "Opera";
  else if (ua.includes("chrome/") && !ua.includes("chromium")) browser = "Chrome";
  else if (ua.includes("firefox/")) browser = "Firefox";
  else if (ua.includes("safari/") && !ua.includes("chrome")) browser = "Safari";

  let os = "";
  if (ua.includes("windows")) os = "Windows";
  else if (ua.includes("mac os") || ua.includes("macintosh")) os = "macOS";
  else if (ua.includes("android")) os = "Android";
  else if (ua.includes("iphone") || ua.includes("ipad")) os = "iOS";
  else if (ua.includes("linux")) os = "Linux";

  if (!browser && !os) {
    return { title: userAgent.trim().slice(0, 48), isMobile };
  }
  const label = browser && os ? `${browser} on ${os}` : browser || os;
  return { title: label, isMobile };
}
