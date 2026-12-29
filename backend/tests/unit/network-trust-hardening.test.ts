import assert from "node:assert/strict";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { handle } from "hono/aws-lambda";
import {
  ipMatchesCidr,
  ipv6ToBigInt,
  isValidCidr,
  normalizeIp,
  resolveClientIpFromSource,
} from "../../src/security/validation/ip-provenance";
import { getTrustedClientIp } from "../../src/security/validation/network-security";
import { envSchema } from "../../src/config/schema";

async function main() {
  let passed = 0;
  const check = async (name: string, fn: () => void | Promise<void>) => {
    await fn();
    passed += 1;
    console.log(`[PASS] ${name}`);
  };

  await check("normalizeIp canonicalizes IPv4, RFC 5952 IPv6, and dotted/hex ::ffff: IPv4", () => {
    assert.equal(normalizeIp("203.0.113.10"), "203.0.113.10");
    assert.equal(normalizeIp("010.0.0.1"), null);
    assert.equal(normalizeIp("  [2001:0DB8:0000:0000:0000:0000:0000:0001] "), "2001:db8::1");
    assert.equal(normalizeIp("0:0:0:0:0:0:0:1"), "::1");
    assert.equal(normalizeIp("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");
    assert.equal(normalizeIp("::ffff:198.51.100.42"), "198.51.100.42");
    assert.equal(normalizeIp("::ffff:c000:0201"), "192.0.2.1");
    assert.equal(normalizeIp("999.999.999.999"), null);
    assert.equal(normalizeIp("1.2.3.4; evil"), null);
  });

  await check("isValidCidr strictly rejects malformed CIDRs and envSchema enforces them", () => {
    assert.equal(isValidCidr("10.0.0.0/8"), true);
    assert.equal(isValidCidr("2001:db8::/32"), true);
    assert.equal(isValidCidr("127.0.0.1"), true);
    assert.equal(isValidCidr("10.0.0.1/"), false);
    assert.equal(isValidCidr("10.0.0.0/08"), false);
    assert.equal(isValidCidr("10.0.0.0/33"), false);
    assert.equal(isValidCidr("2001:db8::/129"), false);
    assert.equal(isValidCidr("010.0.0.0/8"), false);
    assert.equal(isValidCidr("10.0.0.0/8/16"), false);

    const bad = envSchema.safeParse({
      NODE_ENV: "test",
      MONGO_URI: "mongodb://127.0.0.1:27017/test",
      BETTER_AUTH_SECRET: "s".repeat(32),
      BETTER_AUTH_URL: "http://127.0.0.1:3000",
      FRONTEND_URL: "http://127.0.0.1:5174",
      TRUSTED_PROXY_CIDRS: "10.0.0.0/8, bad-cidr/",
    });
    assert.equal(bad.success, false);
  });

  await check("ipv6ToBigInt and ipMatchesCidr handle equivalent IPv4/IPv6/mapped forms", () => {
    assert.equal(ipv6ToBigInt("::1"), 1n);
    assert.equal(ipv6ToBigInt("0:0:0:0:0:0:0:1"), 1n);
    assert.equal(ipv6ToBigInt("2001:::1"), null);
    assert.equal(ipMatchesCidr("10.1.2.3", "10.0.0.0/8"), true);
    assert.equal(ipMatchesCidr("::ffff:0a01:0203", "10.0.0.0/8"), true);
    assert.equal(ipMatchesCidr("2001:0db8:abcd:0000::1", "2001:db8::/32"), true);
    assert.equal(ipMatchesCidr("10.0.0.1", "10.0.0.1/"), false);
  });

  await check("untrusted socket peer and requireTransportProvenance fail closed", () => {
    const untrustedSocket = {
      env: { incoming: { socket: { remoteAddress: "198.51.100.9" } } },
      req: { raw: { headers: new Headers({ "x-forwarded-for": "1.1.1.1", "cf-connecting-ip": "2.2.2.2" }) } },
    };
    assert.equal(getTrustedClientIp(untrustedSocket, ["10.0.0.0/8"]), "198.51.100.9");

    const noProvenance = {
      req: { raw: { headers: new Headers({ "x-forwarded-for": "203.0.113.5" }) } },
    };
    assert.equal(
      resolveClientIpFromSource(noProvenance, ["10.0.0.0/8"], { requireTransportProvenance: true }),
      "unknown",
    );
  });

  await check("provider-specific ingress modes isolate headers strictly", () => {
    const cfHeaders = new Headers({
      "cf-connecting-ip": "203.0.113.50",
      "x-real-ip": "198.51.100.99",
    });
    assert.equal(
      resolveClientIpFromSource(cfHeaders, ["10.0.0.0/8"], { ingressMode: "cloudflare" }),
      "203.0.113.50",
    );
    assert.equal(
      resolveClientIpFromSource(cfHeaders, ["10.0.0.0/8"], { ingressMode: "reverse_proxy" }),
      "198.51.100.99",
    );
    assert.equal(
      resolveClientIpFromSource(
        { req: { raw: { headers: cfHeaders } }, env: { incoming: { socket: { remoteAddress: "10.0.0.5" } } } },
        ["10.0.0.0/8"],
        { ingressMode: "direct" },
      ),
      "10.0.0.5",
    );
  });

  await check("conflicting x-forwarded-for vs single-hop chains fail closed", () => {
    const conflictXff = {
      env: { incoming: { socket: { remoteAddress: "10.0.0.5" } } },
      req: {
        raw: {
          headers: new Headers({
            "x-forwarded-for": "203.0.113.10, 10.0.0.2",
            "x-real-ip": "203.0.113.99",
          }),
        },
      },
    };
    assert.equal(getTrustedClientIp(conflictXff, ["10.0.0.0/8"], { ingressMode: "reverse_proxy" }), "10.0.0.5");

    const matchingXff = {
      env: { incoming: { socket: { remoteAddress: "::ffff:10.0.0.5" } } },
      req: {
        raw: {
          headers: new Headers({
            "x-forwarded-for": "2001:0db8::42, fc00::1",
            "x-real-ip": "2001:db8::42",
          }),
        },
      },
    };
    assert.equal(
      getTrustedClientIp(matchingXff, ["10.0.0.0/8", "fc00::/7"], { ingressMode: "reverse_proxy" }),
      "2001:db8::42",
    );
  });

  await check("real AWS Lambda adapter (HTTP API v2 and REST API v1) ignores spoofed headers", async () => {
    const lambdaApp = new Hono();
    lambdaApp.get("/ip", (c) =>
      c.json({ ip: getTrustedClientIp(c, ["10.0.0.0/8"], { ingressMode: "aws_http_api" }) }),
    );
    const handler = handle(lambdaApp);

    const v2Res = await handler({
      version: "2.0",
      routeKey: "GET /ip",
      rawPath: "/ip",
      rawQueryString: "",
      headers: { "x-forwarded-for": "1.2.3.4", "cf-connecting-ip": "5.6.7.8" },
      requestContext: {
        http: { method: "GET", path: "/ip", sourceIp: "203.0.113.77", userAgent: "test" },
      },
    } as any);
    assert.equal(JSON.parse(v2Res.body || "{}").ip, "203.0.113.77");

    const v1Res = await handler({
      httpMethod: "GET",
      path: "/ip",
      headers: { "x-forwarded-for": "1.2.3.4" },
      requestContext: { identity: { sourceIp: "198.51.100.88" } },
    } as any);
    assert.equal(JSON.parse(v1Res.body || "{}").ip, "198.51.100.88");

    // Verify hono/aws-lambda c.env.requestContext shape directly (not nested under c.env.event)
    const directEnvCtx = {
      env: { requestContext: { http: { sourceIp: "192.0.2.55" } } },
      req: { raw: { headers: new Headers({ "x-forwarded-for": "1.2.3.4" }) } },
    };
    assert.equal(getTrustedClientIp(directEnvCtx, ["10.0.0.0/8"], { ingressMode: "aws_http_api" }), "192.0.2.55");
  });

  await check("real Node HTTP server adapter exposes socket remoteAddress and ignores spoofed headers", async () => {
    const nodeApp = new Hono();
    nodeApp.get("/ip", (c) =>
      c.json({ ip: getTrustedClientIp(c, ["10.0.0.0/8"], { ingressMode: "auto" }) }),
    );
    const server = serve({ fetch: nodeApp.fetch, port: 0, hostname: "127.0.0.1" });
    await new Promise<void>((resolve) => server.once("listening", () => resolve()));
    try {
      const addr = server.address() as { port: number };
      const res = await fetch(`http://127.0.0.1:${addr.port}/ip`, {
        headers: { "x-forwarded-for": "1.1.1.1", "cf-connecting-ip": "2.2.2.2" },
      });
      assert.equal((await res.json()).ip, "127.0.0.1");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  await check("production mode rejects raw Headers without transport provenance", () => {
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      const rawHeaders = new Headers({
        "x-forwarded-for": "203.0.113.5",
        "cf-connecting-ip": "203.0.113.5",
        "x-real-ip": "203.0.113.5",
      });
      assert.equal(getTrustedClientIp(rawHeaders, ["10.0.0.0/8"]), "unknown");
    } finally {
      process.env.NODE_ENV = prevEnv;
    }
  });

  await check("production FRONTEND_URL allows HTTPS loopback only in development-cloud", () => {
    const base = {
      NODE_ENV: "production",
      MONGO_URI: "mongodb://127.0.0.1:27017/test",
      BETTER_AUTH_SECRET: "s".repeat(32),
      INTERNAL_GATEWAY_SECRET: "g".repeat(32),
      BETTER_AUTH_URL: "https://auth.example.com",
    };
    assert.equal(envSchema.safeParse({ ...base, DEPLOYMENT_ENVIRONMENT: "production", FRONTEND_URL: "https://localhost:5175" }).success, false);
    assert.equal(envSchema.safeParse({ ...base, DEPLOYMENT_ENVIRONMENT: "development-cloud", FRONTEND_URL: "http://localhost:5175" }).success, false);
    assert.equal(envSchema.safeParse({ ...base, DEPLOYMENT_ENVIRONMENT: "development-cloud", FRONTEND_URL: "https://localhost:5175" }).success, true);
    assert.equal(envSchema.safeParse({ ...base, DEPLOYMENT_ENVIRONMENT: "development-cloud", BETTER_AUTH_URL: "https://localhost:5175", FRONTEND_URL: "https://localhost:5175" }).success, false);
  });

  console.log(`\nALL ${passed}/${passed} NETWORK TRUST HARDENING CHECKS PASSED`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
