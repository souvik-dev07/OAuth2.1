import assert from "node:assert/strict";
import {
  getTrustedClientIp,
  ipMatchesCidr,
  ipv6ToBigInt,
  normalizeIp,
} from "../../src/security/validation/network-security";

async function main() {
  let passed = 0;
  const check = (name: string, fn: () => void) => {
    fn();
    passed += 1;
    console.log(`[PASS] ${name}`);
  };

  check("normalizeIp validates IPv4, IPv6, bracketed IPv6, and ::ffff: mapped IPv4", () => {
    assert.equal(normalizeIp("203.0.113.10"), "203.0.113.10");
    assert.equal(normalizeIp("  [2001:DB8::1] "), "2001:db8::1");
    assert.equal(normalizeIp("::ffff:198.51.100.42"), "198.51.100.42");
    assert.equal(normalizeIp("999.999.999.999"), null);
    assert.equal(normalizeIp("1.2.3.4; evil"), null);
    assert.equal(normalizeIp("not-an-ip"), null);
  });

  check("ipv6ToBigInt parses compressed and full IPv6 addresses", () => {
    assert.equal(ipv6ToBigInt("::1"), 1n);
    assert.equal(ipv6ToBigInt("0:0:0:0:0:0:0:1"), 1n);
    assert.equal(ipv6ToBigInt("2001:db8::"), 0x20010db8000000000000000000000000n);
    assert.equal(ipv6ToBigInt("2001:::1"), null);
  });

  check("ipMatchesCidr supports IPv4, IPv6, and ::ffff: mapped CIDR ranges", () => {
    assert.equal(ipMatchesCidr("10.1.2.3", "10.0.0.0/8"), true);
    assert.equal(ipMatchesCidr("::ffff:10.1.2.3", "10.0.0.0/8"), true);
    assert.equal(ipMatchesCidr("2001:db8:abcd::1", "2001:db8::/32"), true);
    assert.equal(ipMatchesCidr("2001:db9::1", "2001:db8::/32"), false);
    assert.equal(ipMatchesCidr("fe80::1", "fe80::/10"), true);
    assert.equal(ipMatchesCidr("invalid", "10.0.0.0/8"), false);
  });

  check("untrusted direct socket peer ignores spoofed forwarding headers", () => {
    const ctx = {
      env: { incoming: { socket: { remoteAddress: "198.51.100.9" } } },
      req: {
        raw: {
          headers: new Headers({
            "x-forwarded-for": "1.1.1.1",
            "cf-connecting-ip": "2.2.2.2",
          }),
        },
      },
    };
    assert.equal(getTrustedClientIp(ctx, ["10.0.0.0/8"]), "198.51.100.9");
  });

  check("API Gateway HTTP API v2 sourceIp is honored as direct peer", () => {
    const ctx = {
      env: { event: { requestContext: { http: { sourceIp: "203.0.113.77" } } } },
      req: {
        raw: {
          headers: new Headers({ "x-forwarded-for": "8.8.8.8" }),
        },
      },
    };
    assert.equal(getTrustedClientIp(ctx, ["10.0.0.0/8"]), "203.0.113.77");
  });

  check("trusted proxy peer walks mixed IPv4/IPv6 X-Forwarded-For right to left", () => {
    const ctx = {
      env: { incoming: { socket: { remoteAddress: "::ffff:10.0.0.5" } } },
      req: {
        raw: {
          headers: new Headers({
            "x-forwarded-for": "2001:db8::42, fc00::1, 10.0.0.2",
          }),
        },
      },
    };
    assert.equal(getTrustedClientIp(ctx, ["10.0.0.0/8", "fc00::/7"]), "2001:db8::42");
  });

  check("malformed and conflicting single-hop headers fail closed", () => {
    const conflicting = new Headers({
      "cf-connecting-ip": "198.51.100.1",
      "x-real-ip": "198.51.100.2",
    });
    assert.equal(getTrustedClientIp(conflicting, ["10.0.0.0/8"]), "unknown");

    const malformed = new Headers({
      "x-forwarded-for": "198.51.100.1, bogus-hop",
    });
    assert.equal(getTrustedClientIp(malformed, ["10.0.0.0/8"]), "unknown");
  });

  console.log(`\nALL ${passed}/${passed} NETWORK TRUST HARDENING CHECKS PASSED`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
