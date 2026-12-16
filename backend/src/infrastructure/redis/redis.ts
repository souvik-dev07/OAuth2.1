import { Redis as UpstashRedis } from "@upstash/redis";
import { Ratelimit } from "@upstash/ratelimit";
import { config } from "../../config";
import { TcpRedisClient, TcpSlidingWindowLimiter } from "./tcp-client";
import type { RateLimiterAdapter, RedisEvalAdapter } from "./types";

export const redisProvider = config.redis.activeProvider;
export const redisEnabled = redisProvider !== "disabled";

const REDIS_CALL_TIMEOUT_MS = 2000;

function createConfiguredRedisClient(): RedisEvalAdapter | null {
  if (redisProvider === "upstash") {
    return new UpstashRedis({
      url: config.redis.url!,
      token: config.redis.token!,
      retry: false,
      signal: () => AbortSignal.timeout(REDIS_CALL_TIMEOUT_MS),
    }) as unknown as RedisEvalAdapter;
  }
  if (redisProvider === "tcp") {
    return new TcpRedisClient(config.redis.tcpUrl!);
  }
  return null;
}

export let redis: RedisEvalAdapter | null = createConfiguredRedisClient();

function isUpstashClient(client: RedisEvalAdapter): client is UpstashRedis & RedisEvalAdapter {
  return typeof (client as any).pipeline === "function";
}

function makeLimiter(
  client: RedisEvalAdapter,
  maxRequests: number,
  windowSeconds: number,
  prefix: string,
): RateLimiterAdapter {
  if (isUpstashClient(client)) {
    return new Ratelimit({
      redis: client as unknown as UpstashRedis,
      limiter: Ratelimit.slidingWindow(maxRequests, `${windowSeconds} s` as any),
      prefix,
    });
  }
  return new TcpSlidingWindowLimiter(client, maxRequests, windowSeconds * 1000, prefix);
}

function buildRateLimiters(client: RedisEvalAdapter | null) {
  if (!client) return undefined;
  const kp = config.redis.keyPrefix;
  return {
    signIn: makeLimiter(client, 20, 60, `${kp}:rl:signin`),
    twoFactor: makeLimiter(client, 10, 60, `${kp}:rl:2fa`),
    signUp: makeLimiter(client, 5, 60, `${kp}:rl:signup`),
    passwordReset: makeLimiter(client, 5, 60, `${kp}:rl:pwreset`),
    adminProvision: makeLimiter(client, 5, 60, `${kp}:rl:adminprovision`),
    corsLookup: makeLimiter(client, 30, 60, `${kp}:rl:corslookup`),
    credentialStuffingTarget: makeLimiter(client, 15, 300, `${kp}:rl:target`),
    userInfo: makeLimiter(client, 60, 60, `${kp}:rl:userinfo`),
    oauthToken: makeLimiter(client, 60, 60, `${kp}:rl:oauthtoken`),
    oauthAuthorize: makeLimiter(client, 60, 60, `${kp}:rl:oauthauthz`),
    registrationIp: makeLimiter(client, 30, 900, `${kp}:rl:regip`),
    recoveryIp: makeLimiter(client, 10, 900, `${kp}:rl:recovery:ip`),
    recoveryAccount: makeLimiter(client, 5, 900, `${kp}:rl:recovery:acct`),
    totpIp: makeLimiter(client, 20, 900, `${kp}:rl:totp:ip`),
    totpSubject: makeLimiter(client, 20, 900, `${kp}:rl:totp:subj`),
    contextIssueIp: makeLimiter(client, 30, 900, `${kp}:rl:ctx:ip`),
  };
}

export let rateLimiters = buildRateLimiters(redis);

export function setRedisClientForTesting(client: RedisEvalAdapter | null): void {
  redis = client;
  rateLimiters = buildRateLimiters(client);
}

export async function closeRedis(): Promise<void> {
  if (redis?.close) {
    await redis.close().catch(() => {});
  }
}

if (!redisEnabled && config.env === "production") {
  console.warn(
    "[WARN] Redis (REDIS_TCP_URL or UPSTASH_REDIS_REST_URL/TOKEN) not set in production. " +
      "Rate limiting and CORS origin cache will fall back to MongoDB. " +
      "This is secure but slower under load; configure native Redis/Valkey or Upstash when needed.",
  );
}

export type RateLimiterName = keyof NonNullable<typeof rateLimiters>;

export async function checkRateLimit(
  limiter: RateLimiterAdapter,
  key: string,
): Promise<{ allowed: boolean; remaining: number }> {
  try {
    const result = await limiter.limit(key);
    return { allowed: result.success, remaining: result.remaining };
  } catch (error) {
    console.error({ event: "redis_ratelimit_failed", key, error: String(error) });
    return { allowed: true, remaining: -1 };
  }
}

export {
  GET_ORIGIN_CACHE_LUA,
  SET_ORIGIN_CACHE_LUA,
  INVALIDATE_ORIGIN_CACHE_LUA,
  INVALIDATE_GLOBAL_ORIGIN_CACHE_LUA,
  SET_ORIGIN_LEASE_LUA,
  CLEANUP_ABANDONED_LEASES_LUA,
} from "../../cache/origin-lua";

export {
  getCachedOriginRedis,
  setOriginLeaseRedis,
  cleanupAbandonedOriginLeasesRedis,
  setCachedOriginRedis,
  invalidateCachedOriginRedis,
  setGlobalInvalidationMidHookForTesting,
} from "../../cache/redis-origin";
