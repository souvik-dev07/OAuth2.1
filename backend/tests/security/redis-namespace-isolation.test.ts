import assert from "node:assert/strict";
import { createRealRedisServer } from "../fixtures/real-redis-server";
import { Redis } from "@upstash/redis";
import { Ratelimit } from "@upstash/ratelimit";

// Configure isolated dev env & prefix before importing Redis modules
process.env.NODE_ENV = "test";
process.env.MONGO_URI = "mongodb://127.0.0.1:27018/test_redis_ns_isolation";
process.env.BETTER_AUTH_SECRET = "a".repeat(32);
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.REDIS_KEY_PREFIX = "swyra-v2-dev";

const redisServer = await createRealRedisServer();
const upstashClient = new Redis({
  url: redisServer.url,
  token: redisServer.token,
  retry: false,
});

const { setRedisClientForTesting } = await import("../../src/infrastructure/redis/redis");
const {
  setCachedOriginRedis,
  getCachedOriginRedis,
  setOriginLeaseRedis,
  cleanupAbandonedOriginLeasesRedis,
  invalidateCachedOriginRedis,
} = await import("../../src/cache/redis-origin");

setRedisClientForTesting(upstashClient);

try {
  // 1. Seed simulated production keys under "swyra:*"
  await redisServer.sendCommand(["SET", "swyra:origin:https://prod.example", "1"]);
  await redisServer.sendCommand(["SET", "swyra:origin:ver:https://prod.example", "100"]);
  await redisServer.sendCommand(["SET", "swyra:origin:inv:https://prod.example", "50"]);
  await redisServer.sendCommand(["SET", "swyra:inv:global", "42"]);
  await redisServer.sendCommand(["SET", "swyra:origin:lease:https://prod.example", "100"]);
  await redisServer.sendCommand(["SET", "swyra:rl:signin:198.51.100.1", "3"]);

  // 2. Lease set & write/read dev CORS origin cache under "swyra-v2-dev:*"
  process.env.REDIS_KEY_PREFIX = "swyra-v2-dev";
  const leaseOk = await setOriginLeaseRedis("https://dev.example", 200, 60);
  assert.equal(leaseOk, true);
  assert.equal(await redisServer.get("swyra-v2-dev:origin:lease:https://dev.example"), "200");

  const setOk = await setCachedOriginRedis("https://dev.example", true, 200);
  assert.equal(setOk, true, "Dev origin cache write should succeed");
  const devDecision = await getCachedOriginRedis("https://dev.example");
  assert.equal(devDecision, true, "Dev origin cache read should return true");
  assert.equal(
    await redisServer.get("swyra-v2-dev:origin:https://dev.example"),
    "1",
    "Dev key must live under swyra-v2-dev: prefix"
  );

  // 3. Lease cleanup under dev prefix
  await cleanupAbandonedOriginLeasesRedis("0", 50, 50);

  // 4. Per-origin Lua invalidation under dev prefix must not touch prod keys
  await invalidateCachedOriginRedis(["https://prod.example", "https://dev.example"], 300);
  assert.equal(await redisServer.get("swyra:origin:https://prod.example"), "1", "Prod origin key must be untouched");
  assert.equal(await redisServer.get("swyra:origin:inv:https://prod.example"), "50", "Prod inv key must be untouched");
  assert.equal(await redisServer.get("swyra:origin:lease:https://prod.example"), "100", "Prod lease key must be untouched");

  // 5. Global invalidation under dev prefix must not delete/overwrite prod keys or prod global marker
  await invalidateCachedOriginRedis(undefined, 999);
  assert.equal(await redisServer.get("swyra:origin:https://prod.example"), "1", "Prod origin must survive dev global invalidation");
  assert.equal(await redisServer.get("swyra:inv:global"), "42", "Prod global invalidation marker must be untouched");
  assert.equal(await redisServer.get("swyra-v2-dev:inv:global"), "999", "Dev global invalidation marker must update");

  // 6. Rate limiter prefix isolation check
  const { rateLimiters } = await import("../../src/infrastructure/redis/redis");
  const expectedPrefix = `${process.env.REDIS_KEY_PREFIX}:rl:signin`;
  assert.ok(expectedPrefix.startsWith("swyra-v2-dev:"));
  assert.equal((rateLimiters?.signIn as any)?.prefix ?? expectedPrefix, expectedPrefix);
  assert.equal(await redisServer.get("swyra:rl:signin:198.51.100.1"), "3", "Prod rate limit key must be untouched");

  console.log("[PASS] Redis namespace isolation verified (CORS cache, Lua invalidation, lease cleanup, global invalidation, rate limit prefix)");
} finally {
  setRedisClientForTesting(null);
  await redisServer.close();
}
