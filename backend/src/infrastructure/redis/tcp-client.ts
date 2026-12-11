import crypto from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import type { RateLimiterAdapter, RedisEvalAdapter } from "./types";

const CONNECT_TIMEOUT_MS = 2000;
const COMMAND_TIMEOUT_MS = 2000;

interface PendingCommand {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

function encodeRespCommand(args: string[]): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${args.length}\r\n`, "utf8")];
  for (const arg of args) {
    const buf = Buffer.from(arg, "utf8");
    parts.push(Buffer.from(`$${buf.length}\r\n`, "utf8"), buf, Buffer.from("\r\n", "utf8"));
  }
  return Buffer.concat(parts);
}

interface ParseResult {
  value: unknown;
  nextOffset: number;
}

function parseRespValue(buf: Buffer, offset: number): ParseResult | null {
  if (offset >= buf.length) return null;
  const lineEnd = buf.indexOf("\r\n", offset);
  if (lineEnd === -1) return null;

  const prefix = String.fromCharCode(buf[offset]);
  const header = buf.toString("utf8", offset + 1, lineEnd);

  if (prefix === "+") {
    return { value: header, nextOffset: lineEnd + 2 };
  }
  if (prefix === "-") {
    return { value: new Error(header), nextOffset: lineEnd + 2 };
  }
  if (prefix === ":") {
    return { value: Number.parseInt(header, 10), nextOffset: lineEnd + 2 };
  }
  if (prefix === "$") {
    const len = Number.parseInt(header, 10);
    if (len === -1) return { value: null, nextOffset: lineEnd + 2 };
    const start = lineEnd + 2;
    const end = start + len;
    if (buf.length < end + 2) return null;
    return { value: buf.toString("utf8", start, end), nextOffset: end + 2 };
  }
  if (prefix === "*") {
    const count = Number.parseInt(header, 10);
    if (count === -1) return { value: null, nextOffset: lineEnd + 2 };
    const items: unknown[] = [];
    let cursor = lineEnd + 2;
    for (let i = 0; i < count; i++) {
      const item = parseRespValue(buf, cursor);
      if (!item) return null;
      items.push(item.value);
      cursor = item.nextOffset;
    }
    return { value: items, nextOffset: cursor };
  }

  throw new Error(`Unsupported RESP2 prefix: ${prefix}`);
}

/**
 * Minimal provider-independent RESP2 TCP/TLS client for Redis and Valkey.
 * Supports redis://, rediss:// (TLSv1.2+ verified), ACL/legacy AUTH, DB selection, and Lua EVAL.
 */
export class TcpRedisClient implements RedisEvalAdapter {
  private readonly parsedUrl: URL;
  private socket: net.Socket | tls.TLSSocket | null = null;
  private connectPromise: Promise<net.Socket | tls.TLSSocket> | null = null;
  private buffer: Buffer = Buffer.alloc(0);
  private pending: PendingCommand[] = [];
  private closed = false;

  constructor(urlString: string) {
    const parsed = new URL(urlString);
    if (parsed.protocol !== "redis:" && parsed.protocol !== "rediss:") {
      throw new Error(`Unsupported Redis TCP protocol: ${parsed.protocol}`);
    }
    this.parsedUrl = parsed;
  }

  private rejectAllPending(err: Error): void {
    const queue = this.pending.splice(0, this.pending.length);
    for (const item of queue) {
      clearTimeout(item.timer);
      item.reject(err);
    }
  }

  private resetSocket(err?: Error): void {
    if (this.socket) {
      try {
        this.socket.destroy();
      } catch {
        // ignore destroy errors
      }
      this.socket = null;
    }
    this.connectPromise = null;
    this.buffer = Buffer.alloc(0);
    if (err) {
      this.rejectAllPending(err);
    }
  }

  private handleData(chunk: Buffer): void {
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
    while (this.pending.length > 0) {
      let parsed: ParseResult | null;
      try {
        parsed = parseRespValue(this.buffer, 0);
      } catch (err: any) {
        this.resetSocket(err instanceof Error ? err : new Error(String(err)));
        return;
      }
      if (!parsed) break;
      this.buffer = this.buffer.subarray(parsed.nextOffset);
      const item = this.pending.shift()!;
      clearTimeout(item.timer);
      if (parsed.value instanceof Error) {
        item.reject(parsed.value);
      } else {
        item.resolve(parsed.value);
      }
    }
  }

  private async ensureSocket(): Promise<net.Socket | tls.TLSSocket> {
    if (this.closed) {
      throw new Error("Redis TCP client is closed");
    }
    if (this.socket && !this.socket.destroyed) {
      return this.socket;
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    this.connectPromise = (async () => {
      const host = this.parsedUrl.hostname || "127.0.0.1";
      const useTls = this.parsedUrl.protocol === "rediss:";
      const port = Number(this.parsedUrl.port) || (useTls ? 6380 : 6379);

      const sock = await new Promise<net.Socket | tls.TLSSocket>((resolve, reject) => {
        const timer = setTimeout(() => {
          s.destroy();
          reject(new Error(`Redis TCP connect timeout after ${CONNECT_TIMEOUT_MS}ms`));
        }, CONNECT_TIMEOUT_MS);

        const onReady = () => {
          clearTimeout(timer);
          s.removeListener("error", onError);
          resolve(s);
        };
        const onError = (err: Error) => {
          clearTimeout(timer);
          s.destroy();
          reject(err);
        };

        const s = useTls
          ? tls.connect({ host, port, rejectUnauthorized: true, minVersion: "TLSv1.2", servername: host }, onReady)
          : net.createConnection({ host, port }, onReady);
        s.once("error", onError);
      });

      sock.setNoDelay(true);
      sock.on("data", (chunk: Buffer) => this.handleData(chunk));
      sock.on("error", (err: Error) => this.resetSocket(err));
      sock.on("close", () => this.resetSocket(new Error("Redis TCP connection closed")));
      this.socket = sock;

      const password = decodeURIComponent(this.parsedUrl.password || "");
      const username = decodeURIComponent(this.parsedUrl.username || "");
      if (password) {
        await this.writeCommand(sock, username ? ["AUTH", username, password] : ["AUTH", password]);
      }

      const dbRaw = this.parsedUrl.pathname.replace(/^\//, "").trim();
      if (dbRaw) {
        const dbIndex = Number.parseInt(dbRaw, 10);
        if (Number.isFinite(dbIndex) && dbIndex > 0) {
          await this.writeCommand(sock, ["SELECT", String(dbIndex)]);
        }
      }

      return sock;
    })();

    try {
      return await this.connectPromise;
    } catch (err) {
      this.connectPromise = null;
      throw err;
    }
  }

  private writeCommand(sock: net.Socket | tls.TLSSocket, args: string[]): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const err = new Error(`Redis TCP command timeout after ${COMMAND_TIMEOUT_MS}ms`);
        this.resetSocket(err);
      }, COMMAND_TIMEOUT_MS);

      this.pending.push({ resolve, reject, timer });
      try {
        sock.write(encodeRespCommand(args));
      } catch (err: any) {
        this.resetSocket(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async command(args: string[]): Promise<unknown> {
    const sock = await this.ensureSocket();
    return this.writeCommand(sock, args);
  }

  async eval(script: string, keys: string[], args: Array<string | number>): Promise<unknown> {
    return this.command([
      "EVAL",
      script,
      String(keys.length),
      ...keys,
      ...args.map((a) => String(a)),
    ]);
  }

  async scan(cursor: string | number, opts?: { match?: string; count?: number }): Promise<[string, string[]]> {
    const args = ["SCAN", String(cursor)];
    if (opts?.match) args.push("MATCH", opts.match);
    if (opts?.count) args.push("COUNT", String(opts.count));
    const res = (await this.command(args)) as [string, string[]];
    return [String(res?.[0] ?? "0"), Array.isArray(res?.[1]) ? res[1].map(String) : []];
  }

  async del(...keys: string[]): Promise<number> {
    if (keys.length === 0) return 0;
    const res = await this.command(["DEL", ...keys]);
    return Number(res ?? 0);
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.socket && !this.socket.destroyed) {
      try {
        await this.writeCommand(this.socket, ["QUIT"]).catch(() => {});
      } catch {
        // ignore QUIT errors
      }
    }
    this.resetSocket(new Error("Redis TCP client closed"));
  }
}

const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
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
    const now = Date.now();
    const member = `${now}:${crypto.randomUUID()}`;
    const res = (await this.client.eval(
      SLIDING_WINDOW_LUA,
      [`${this.prefix}:${identifier}`],
      [now, this.windowMs, this.maxRequests, member],
    )) as [number | string, number | string];
    const allowed = Number(res?.[0]) === 1;
    const remaining = Math.max(0, Number(res?.[1] ?? 0));
    return { success: allowed, remaining };
  }
}
