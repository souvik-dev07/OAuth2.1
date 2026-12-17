import { createMiddleware } from "hono/factory";
import { getTrustedClientIp } from "../security/validation/security";
import { config } from "../config";
import { rateLimiters, checkRateLimit, redis, RateLimiterName } from "../infrastructure/redis/redis";
import { consumeHierarchicalTokenBuckets, type HierarchicalBucketSpec } from "../infrastructure/redis/token-bucket";
import { incrementRateLimit } from "../infrastructure/database/state";

export type LimiterSensitivity = "admin" | "auth" | "public";

export interface EmergencyRateLimitEntry {
  count: number;
  resetAt: number;
}

/**
 * Bounded In-Process Emergency Rate Limiter.
 *
 * Activated when distributed backing stores (Redis, MongoDB) are unavailable.
 *
 * Invariants:
 * - Bounded memory: fixed max capacity (default 10,000 keys) prevents memory exhaustion.
 * - TTL Cleanup: automatically purges expired entries when at capacity.
 * - LRU/FIFO Eviction: if still at capacity after expired pruning, evicts oldest entry.
 * - Key Sanitization: keyed by trusted IP / target hash only, never logging or storing secrets.
 */
export class BoundedEmergencyLimiter {
  private store = new Map<string, EmergencyRateLimitEntry>();
  private readonly maxEntries: number;

  constructor(maxEntries = 10000) {
    this.maxEntries = maxEntries;
  }

  public increment(
    key: string,
    now: number,
    windowMs: number,
    limit: number
  ): { allowed: boolean; count: number; resetAt: number } {
    const existing = this.store.get(key);

    if (existing && now < existing.resetAt) {
      existing.count += 1;
      return {
        allowed: existing.count <= limit,
        count: existing.count,
        resetAt: existing.resetAt,
      };
    }

    // New or expired entry
    if (this.store.size >= this.maxEntries) {
      this.prune(now);
      if (this.store.size >= this.maxEntries) {
        // Evict oldest insertion (FIFO/LRU)
        const oldestKey = this.store.keys().next().value;
        if (oldestKey) this.store.delete(oldestKey);
      }
    }

    const resetAt = now + windowMs;
    const entry: EmergencyRateLimitEntry = { count: 1, resetAt };
    this.store.set(key, entry);

    return {
      allowed: 1 <= limit,
      count: 1,
      resetAt,
    };
  }

  public prune(now: number): void {
    for (const [k, v] of this.store.entries()) {
      if (now >= v.resetAt) {
        this.store.delete(k);
      }
    }
  }

  public clear(): void {
    this.store.clear();
  }

  public size(): number {
    return this.store.size;
  }
}

export const emergencyRateLimiter = new BoundedEmergencyLimiter(10000);

export function createRateLimiter(options: {
  windowMs: number;
  limit: number;
  prefix?: string;
  limiterName?: RateLimiterName;
  sensitivity?: LimiterSensitivity;
  keyFn?: (c: any) => Promise<string | null> | string | null;
}) {
  const { windowMs, limit, prefix = "global", limiterName, sensitivity = "public", keyFn } = options;

  return createMiddleware(async (c, next) => {
    if (c.req.method === "OPTIONS") {
      return next();
    }

    const ip = getTrustedClientIp(c, config.trustedProxyCidrs);
    const customSubject = keyFn ? await keyFn(c) : undefined;
    if (keyFn && customSubject === null) {
      return next();
    }
    const subject = customSubject || ip;
    const key = `${prefix}:${subject}`;
    const now = Date.now();

    // 1. Primary: Redis Upstash Ratelimit if available
    const limiter = limiterName && rateLimiters ? rateLimiters[limiterName] : null;

    if (limiter) {
      const redisResult = await checkRateLimit(limiter, subject);

      // remaining !== -1 indicates successful Redis execution
      if (redisResult.remaining !== -1) {
        c.header("X-RateLimit-Limit", String(limit));
        c.header("X-RateLimit-Remaining", String(Math.max(0, redisResult.remaining)));

        if (!redisResult.allowed) {
          c.header("Retry-After", String(redisResult.retryAfterSeconds ?? Math.ceil(windowMs / 1000)));
          return c.json(
            {
              error: "too_many_requests",
              message: "Too many requests. Please try again later.",
            },
            429
          );
        }

        return next();
      }
    }

    // 2. Secondary: MongoDB Sliding-Window TTL Collection
    try {
      const entry = await incrementRateLimit(key, now, windowMs);
      c.header("X-RateLimit-Limit", String(limit));
      c.header("X-RateLimit-Remaining", String(Math.max(0, limit - entry.count)));
      c.header("X-RateLimit-Reset", String(Math.ceil(entry.resetAt / 1000)));

      if (entry.count > limit) {
        c.header("Retry-After", String(Math.ceil(windowMs / 1000)));
        return c.json(
          {
            error: "too_many_requests",
            message: "Rate limit exceeded (fallback mode). Please try again later.",
          },
          429
        );
      }

      return next();
    } catch (mongoErr) {
      console.warn(`[RATE_LIMIT] Mongo fallback store error for ${key} (${sensitivity}):`, mongoErr);
    }

    // 3. Tertiary: Classified Security Handling on Dual Store Failure
    // NEVER silently become unlimited!
    // Sensitive administrative and authentication operations strictly fail closed when all backing stores fail
    // to prevent distributed brute-force across serverless/multi-worker instances.
    if (sensitivity === "admin" || sensitivity === "auth") {
      console.error(
        `[RATE_LIMIT_CRITICAL] ${sensitivity === "admin" ? "Administrative" : "Authentication"} rate limiting store failed. Denying request on ${key}.`
      );
      c.header("Retry-After", String(Math.ceil(windowMs / 1000)));
      return c.json(
        {
          error: "too_many_requests",
          message: sensitivity === "admin"
            ? "Rate limiting unavailable for administrative operations. Request denied for security."
            : "Rate limiting unavailable for authentication operations. Request denied for security.",
        },
        429
      );
    }

    // Public endpoints engage bounded in-process emergency limiter
    const emergResult = emergencyRateLimiter.increment(key, now, windowMs, limit);
    c.header("X-RateLimit-Limit", String(limit));
    c.header("X-RateLimit-Remaining", String(Math.max(0, limit - emergResult.count)));
    c.header("X-RateLimit-Reset", String(Math.ceil(emergResult.resetAt / 1000)));

    if (!emergResult.allowed) {
      c.header("Retry-After", String(Math.ceil(windowMs / 1000)));
      return c.json(
        {
          error: "too_many_requests",
          message: "Too many requests. Please try again later.",
        },
        429
      );
    }

    return next();
  });
}

// Low-threshold rate limiter for admin user provisioning (5 req/min/IP)
// Strictly fails closed on backing store failure
export const adminProvisionRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  limit: 5,
  prefix: "admin_provision",
  limiterName: "adminProvision",
  sensitivity: "admin",
});

// Standard auth endpoint rate limiter (20 req/min/IP)
// Backed by emergency in-process limiter on dual store failure
export const authRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  limit: 20,
  prefix: "auth",
  limiterName: "signIn",
  sensitivity: "auth",
});

export const registrationIpRateLimit = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  prefix: "registration_ip",
  limiterName: "registrationIp",
  sensitivity: "auth",
});

export const oauthTokenRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  limit: 60,
  prefix: "oauth_token",
  limiterName: "oauthToken",
  sensitivity: "auth",
});

export const oauthAuthorizeRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  limit: 60,
  prefix: "oauth_authorize",
  limiterName: "oauthAuthorize",
  sensitivity: "auth",
});

/**
 * Enforces hierarchical Redis Token Bucket quotas using verified, stable identities:
 * 1. Verified per-user quota (userId)
 * 2. Verified per-application quota (clientId)
 * 3. Global service protection bucket
 * Unverified/missing identities never select or reset another subject's bucket.
 */
export async function enforceHierarchicalTokenBuckets(
  c: any,
  identity: { userId?: string | null; clientId?: string | null }
): Promise<Response | null> {
  const kp = config.redis.keyPrefix;
  const userCap = Math.max(1, Number(process.env.RATE_LIMIT_USER_CAPACITY || 60));
  const userRefill = Math.max(0.01, Number(process.env.RATE_LIMIT_USER_REFILL_PER_SEC || 2));
  const appCap = Math.max(1, Number(process.env.RATE_LIMIT_APP_CAPACITY || 600));
  const appRefill = Math.max(0.01, Number(process.env.RATE_LIMIT_APP_REFILL_PER_SEC || 20));
  const globalCap = Math.max(1, Number(process.env.RATE_LIMIT_GLOBAL_CAPACITY || 5000));
  const globalRefill = Math.max(0.01, Number(process.env.RATE_LIMIT_GLOBAL_REFILL_PER_SEC || 200));

  const specs: HierarchicalBucketSpec[] = [];
  if (identity.userId && typeof identity.userId === "string" && identity.userId.trim()) {
    specs.push({
      scope: "user",
      key: `${kp}:tb:user:${identity.userId.trim()}`,
      capacity: userCap,
      refillPerSecond: userRefill,
    });
  }
  if (identity.clientId && typeof identity.clientId === "string" && identity.clientId.trim()) {
    specs.push({
      scope: "client",
      key: `${kp}:tb:app:${identity.clientId.trim()}`,
      capacity: appCap,
      refillPerSecond: appRefill,
    });
  }
  specs.push({
    scope: "global",
    key: `${kp}:tb:global:service`,
    capacity: globalCap,
    refillPerSecond: globalRefill,
  });

  if (redis) {
    try {
      const res = await consumeHierarchicalTokenBuckets(redis, specs);
      if (!res.allowed) {
        const retryAfter = res.retryAfterSeconds ?? 1;
        c.header("Retry-After", String(retryAfter));
        c.header("X-RateLimit-Remaining", "0");
        return c.json(
          {
            error: "too_many_requests",
            scope: res.failedScope || "unknown",
            message: `Rate limit exceeded (${res.failedScope || "unknown"} quota). Retry after ${retryAfter}s.`,
          },
          429
        );
      }
      c.header("X-RateLimit-Remaining", String(res.remaining));
      return null;
    } catch (err) {
      console.error({ event: "hierarchical_token_bucket_redis_outage", error: String(err) });
    }
  }

  // Bounded in-process fallback on Redis outage: never fail open
  const now = Date.now();
  for (const s of specs) {
    const emerg = emergencyRateLimiter.increment(`tb_fallback:${s.key}`, now, 60_000, s.capacity);
    if (!emerg.allowed) {
      const retryAfter = Math.max(1, Math.ceil((emerg.resetAt - now) / 1000));
      c.header("Retry-After", String(retryAfter));
      c.header("X-RateLimit-Remaining", "0");
      return c.json(
        {
          error: "too_many_requests",
          scope: s.scope,
          message: `Rate limit exceeded (${s.scope} outage fallback). Retry after ${retryAfter}s.`,
        },
        429
      );
    }
  }
  return null;
}
