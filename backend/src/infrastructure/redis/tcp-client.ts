import crypto from "node:crypto";
import net from "node:net";
import type { ConnectionOptions } from "node:tls";
import Redis from "ioredis";
import type { RateLimiterAdapter, RedisEvalAdapter } from "./types";

const CONNECT_TIMEOUT_MS = 2000;
const COMMAND_TIMEOUT_MS = 2000;

/**
 * Provider-independent native Redis/Valkey TCP & TLS client backed by ioredis.
 * Supports redis://, rediss:// (TLSv1.2+ verified), ACL/legacy AUTH, DB selection,
 * bounded timeouts, fail-fast outage behavior (enableOfflineQueue: false), and Lua EVAL.
 */
export class TcpRedisClient implements RedisEvalAdapter {
  private readonly client: Redis;

  constructor(urlString: string, opts?: { tls?: ConnectionOptions }) {
    const parsed = new URL(urlString);
    if (parsed.protocol !== "redis:" && parsed.protocol !== "rediss:") {
      throw new Error(`Unsupported Redis TCP protocol: ${parsed.protocol}`);
    }

    const useTls = parsed.protocol === "rediss:";
    this.client = new Redis(urlString, {
      lazyConnect: true,
      connectTimeout: CONNECT_TIMEOUT_MS,
      commandTimeout: COMMAND_TIMEOUT_MS,
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
      retryStrategy: (times: number) => Math.min(times * 100, 2000),
      ...(useTls
        ? {
            tls: {
              rejectUnauthorized: true,
              minVersion: "TLSv1.2",
              ...(!net.isIP(parsed.hostname) ? { servername: parsed.hostname } : {}),
              ...(opts?.tls || {}),
            },
          }
        : {}),
    });

    // Prevent unhandled 'error' events from crashing the process during Redis outages.
    this.client.on("error", () => {});
  }

  private async ensureConnected(): Promise<void> {
    if (this.client.status === "wait") {
      await this.client.connect();
    }
  }

  async command(args: string[]): Promise<unknown> {
    await this.ensureConnected();
    const [cmd, ...rest] = args;
    return this.client.call(cmd, ...rest);
  }

  async eval(script: string, keys: string[], args: Array<string | number>): Promise<unknown> {
    await this.ensureConnected();
    return this.client.eval(
      script,
      keys.length,
      ...keys,
      ...args.map((a) => String(a)),
    );
  }

  async scan(cursor: string | number, opts?: { match?: string; count?: number }): Promise<[string, string[]]> {
    await this.ensureConnected();
    const scanArgs: Array<string | number> = [String(cursor)];
    if (opts?.match) scanArgs.push("MATCH", opts.match);
    if (opts?.count) scanArgs.push("COUNT", String(opts.count));
    const res = (await (this.client as any).scan(...scanArgs)) as [string, string[]];
    return [String(res?.[0] ?? "0"), Array.isArray(res?.[1]) ? res[1].map(String) : []];
  }

  async del(...keys: string[]): Promise<number> {
    if (keys.length === 0) return 0;
    await this.ensureConnected();
    return this.client.del(...keys);
  }

  async close(): Promise<void> {
    if (this.client.status === "wait" || this.client.status === "end") {
      this.client.disconnect(false);
      return;
    }
    try {
      await this.client.quit();
    } catch {
      this.client.disconnect(false);
    }
  }
}

const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local windowMs = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local member = ARGV[3]
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local cutoff = now - windowMs
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = tonumber(redis.call('ZCARD', key)) or 0
if count >= limit then
  redis.call('PEXPIRE', key, windowMs)
  return {0, 0}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, windowMs)
return {1, limit - count - 1}
`;

export class TcpSlidingWindowLimiter implements RateLimiterAdapter {
  constructor(
    private readonly client: RedisEvalAdapter,
    private readonly maxRequests: number,
    private readonly windowMs: number,
    private readonly prefix: string,
  ) {}

  async limit(identifier: string): Promise<{ success: boolean; remaining: number }> {
    const member = crypto.randomUUID();
    const res = (await this.client.eval(
      SLIDING_WINDOW_LUA,
      [`${this.prefix}:${identifier}`],
      [this.windowMs, this.maxRequests, member],
    )) as [number | string, number | string];
    const allowed = Number(res?.[0]) === 1;
    const remaining = Math.max(0, Number(res?.[1] ?? 0));
    return { success: allowed, remaining };
  }
}
