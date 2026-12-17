import type { RateLimiterAdapter, RedisEvalAdapter } from "./types";

const TOKEN_BUCKET_LUA = `
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refillPerSec = tonumber(ARGV[2])
local ttlMs = tonumber(ARGV[3])

local t = redis.call('TIME')
local nowSec = tonumber(t[1]) + (tonumber(t[2]) / 1000000)

local vals = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(vals[1])
local lastTs = tonumber(vals[2])

if tokens == nil or lastTs == nil then
  tokens = capacity
  lastTs = nowSec
else
  local elapsed = math.max(0, nowSec - lastTs)
  tokens = math.min(capacity, tokens + (elapsed * refillPerSec))
end

if tokens < 1 then
  local deficit = 1 - tokens
  local retryAfter = math.max(1, math.ceil(deficit / refillPerSec))
  redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(nowSec))
  redis.call('PEXPIRE', key, ttlMs)
  return {0, 0, retryAfter}
end

tokens = tokens - 1
redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(nowSec))
redis.call('PEXPIRE', key, ttlMs)
return {1, math.floor(tokens), 0}
`;

export interface TokenBucketOptions {
  capacity: number;
  refillPerSecond: number;
  prefix: string;
  ttlMs?: number;
}

/**
 * Atomic Redis-backed Token Bucket rate limiter using server-side TIME and Lua EVAL.
 * Works identically across both native Redis/Valkey TCP and Upstash REST adapters.
 */
export class RedisTokenBucketLimiter implements RateLimiterAdapter {
  private readonly capacity: number;
  private readonly refillPerSecond: number;
  private readonly prefix: string;
  private readonly ttlMs: number;

  constructor(
    private readonly client: RedisEvalAdapter,
    opts: TokenBucketOptions,
  ) {
    this.capacity = Math.max(1, Math.floor(opts.capacity));
    this.refillPerSecond = Math.max(0.01, opts.refillPerSecond);
    this.prefix = opts.prefix;
    const naturalFillMs = Math.ceil((this.capacity / this.refillPerSecond) * 1000) * 2;
    this.ttlMs = Math.max(60_000, opts.ttlMs ?? naturalFillMs);
  }

  async limit(identifier: string): Promise<{ success: boolean; remaining: number; retryAfterSeconds?: number }> {
    const safeId = identifier.trim() || "anonymous";
    const res = (await this.client.eval(
      TOKEN_BUCKET_LUA,
      [`${this.prefix}:${safeId}`],
      [this.capacity, this.refillPerSecond, this.ttlMs],
    )) as [number | string, number | string, number | string];
    const allowed = Number(res?.[0]) === 1;
    const remaining = Math.max(0, Number(res?.[1] ?? 0));
    const retryAfterSeconds = Math.max(0, Number(res?.[2] ?? 0));
    return {
      success: allowed,
      remaining,
      ...(allowed ? {} : { retryAfterSeconds: Math.max(1, retryAfterSeconds) }),
    };
  }
}

const MULTI_TOKEN_BUCKET_LUA = `
local count = #KEYS
local t = redis.call('TIME')
local nowSec = tonumber(t[1]) + (tonumber(t[2]) / 1000000)

local tokensList = {}
local capacities = {}
local refills = {}
local ttls = {}

for i = 1, count do
  local base = (i - 1) * 3
  local cap = tonumber(ARGV[base + 1])
  local refill = tonumber(ARGV[base + 2])
  local ttlMs = tonumber(ARGV[base + 3])
  capacities[i] = cap
  refills[i] = refill
  ttls[i] = ttlMs

  local vals = redis.call('HMGET', KEYS[i], 'tokens', 'ts')
  local tokens = tonumber(vals[1])
  local lastTs = tonumber(vals[2])
  if tokens == nil or lastTs == nil then
    tokens = cap
  else
    local elapsed = math.max(0, nowSec - lastTs)
    tokens = math.min(cap, tokens + (elapsed * refill))
  end

  if tokens < 1 then
    local retryAfter = math.max(1, math.ceil((1 - tokens) / refill))
    return {0, i, 0, retryAfter}
  end
  tokensList[i] = tokens
end

local minRemaining = tokensList[1] - 1
for i = 1, count do
  local nextTokens = tokensList[i] - 1
  if nextTokens < minRemaining then
    minRemaining = nextTokens
  end
  redis.call('HSET', KEYS[i], 'tokens', tostring(nextTokens), 'ts', tostring(nowSec))
  redis.call('PEXPIRE', KEYS[i], ttls[i])
end

return {1, 0, math.floor(minRemaining), 0}
`;

export interface HierarchicalBucketSpec {
  scope: string;
  key: string;
  capacity: number;
  refillPerSecond: number;
}

/**
 * Atomically checks and consumes 1 token across all hierarchical buckets
 * (user -> app -> global) in a single Redis Lua EVAL. Zero partial consumption
 * occurs if any tier is exhausted.
 */
export async function consumeHierarchicalTokenBuckets(
  client: RedisEvalAdapter,
  specs: HierarchicalBucketSpec[],
): Promise<{ allowed: boolean; failedScope?: string; remaining: number; retryAfterSeconds?: number }> {
  const keys = specs.map((s) => s.key);
  const args: number[] = [];
  for (const s of specs) {
    const cap = Math.max(1, Math.floor(s.capacity));
    const refill = Math.max(0.01, s.refillPerSecond);
    const ttlMs = Math.max(60_000, Math.ceil((cap / refill) * 1000) * 2);
    args.push(cap, refill, ttlMs);
  }
  const res = (await client.eval(MULTI_TOKEN_BUCKET_LUA, keys, args)) as [
    number | string,
    number | string,
    number | string,
    number | string,
  ];
  const allowed = Number(res?.[0]) === 1;
  const failedIdx = Number(res?.[1] ?? 0);
  const remaining = Math.max(0, Number(res?.[2] ?? 0));
  const retryAfterSeconds = Math.max(1, Number(res?.[3] ?? 1));
  return {
    allowed,
    ...(allowed ? {} : { failedScope: specs[failedIdx - 1]?.scope || "unknown", retryAfterSeconds }),
    remaining,
  };
}
