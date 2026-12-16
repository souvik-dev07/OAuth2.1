export type RedisProviderName = "auto" | "upstash" | "tcp" | "disabled";

export interface RedisEvalAdapter {
  eval(script: string, keys: string[], args: Array<string | number>): Promise<unknown>;
  scan(cursor: string | number, opts?: { match?: string; count?: number }): Promise<[string, string[]]>;
  del(...keys: string[]): Promise<number>;
  close?(): Promise<void>;
}

export interface RateLimiterAdapter {
  limit(identifier: string): Promise<{ success: boolean; remaining: number; retryAfterSeconds?: number }>;
}
