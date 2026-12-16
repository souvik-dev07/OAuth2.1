import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import fsp from "node:fs/promises";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import {
  createHybridTlsServerOptions,
  getNegotiatedTlsInfo,
  loadHybridTlsConfigFromEnv,
} from "../../src/security/crypto/hybrid-tls";
import { closeDb } from "../../src/infrastructure/database/mongo";
import { closeRedis } from "../../src/infrastructure/redis/redis";

function generateSelfSignedCert(dir: string): { cert: Buffer; key: Buffer } {
  const keyPath = path.join(dir, "server.key");
  const certPath = path.join(dir, "server.crt");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ],
    { stdio: "pipe" }
  );
  return {
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
  };
}

function tlsHandshakeProbe(opts: {
  port: number;
  ca: Buffer;
  ecdhCurve: string;
}): Promise<{ info: ReturnType<typeof getNegotiatedTlsInfo>; durationMs: number }> {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const sock = tls.connect(
      {
        host: "127.0.0.1",
        port: opts.port,
        ca: opts.ca,
        minVersion: "TLSv1.3",
        maxVersion: "TLSv1.3",
        ecdhCurve: opts.ecdhCurve,
        rejectUnauthorized: true,
      },
      () => {
        const durationMs = performance.now() - t0;
        const info = getNegotiatedTlsInfo(sock);
        sock.end();
        resolve({ info, durationMs });
      }
    );
    sock.on("error", (err) => {
      reject(err);
    });
  });
}

describe("P9 ML-KEM Hybrid TLS Qualification", () => {
  after(async () => {
    await closeRedis().catch(() => {});
    await closeDb().catch(() => {});
  });
  it("negotiates TLS 1.3 X25519MLKEM768 hybrid key exchange, supports classical fallback, and rejects downgrade in strict mode", async () => {
    const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "swyra-p9-tls-"));
    const { cert, key } = generateSelfSignedCert(tmpDir);

    // 1. hybrid_preferred server
    const prefServer = https.createServer(
      createHybridTlsServerOptions({ mode: "hybrid_preferred", cert, key }),
      (req, res) => {
        if (req.url === "/.well-known/openid-configuration") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ issuer: "https://127.0.0.1", tls_pq: "X25519MLKEM768" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      }
    );
    await new Promise<void>((resolve) => prefServer.listen(0, "127.0.0.1", resolve));
    const prefPort = (prefServer.address() as any).port;

    try {
      // Hybrid client -> negotiates X25519MLKEM768
      const hybridRes = await tlsHandshakeProbe({
        port: prefPort,
        ca: cert,
        ecdhCurve: "X25519MLKEM768:X25519",
      });
      assert.equal(hybridRes.info.protocol, "TLSv1.3");
      assert.equal(hybridRes.info.isHybridPq, true);
      assert.match(hybridRes.info.ephemeralName || "", /mlkem/i);
      console.log("Negotiated Hybrid PQ TLS:", hybridRes.info);

      // Classical client -> falls back cleanly to X25519
      const classicalRes = await tlsHandshakeProbe({
        port: prefPort,
        ca: cert,
        ecdhCurve: "X25519",
      });
      assert.equal(classicalRes.info.protocol, "TLSv1.3");
      assert.equal(classicalRes.info.isHybridPq, false);
      assert.equal(classicalRes.info.ephemeralName, "X25519");

      // HTTP GET over Hybrid TLS
      const oidcBody = await new Promise<string>((resolve, reject) => {
        const req = https.get(
          {
            host: "127.0.0.1",
            port: prefPort,
            path: "/.well-known/openid-configuration",
            ca: cert,
            minVersion: "TLSv1.3",
            ecdhCurve: "X25519MLKEM768",
          },
          (res) => {
            let data = "";
            res.on("data", (c) => (data += c));
            res.on("end", () => resolve(data));
          }
        );
        req.on("error", reject);
      });
      assert.equal(JSON.parse(oidcBody).tls_pq, "X25519MLKEM768");
    } finally {
      prefServer.close();
    }

    // 2. hybrid_strict server rejects classical-only client
    const strictServer = https.createServer(
      createHybridTlsServerOptions({ mode: "hybrid_strict", cert, key }),
      (_req, res) => {
        res.writeHead(200);
        res.end("ok");
      }
    );
    await new Promise<void>((resolve) => strictServer.listen(0, "127.0.0.1", resolve));
    const strictPort = (strictServer.address() as any).port;

    try {
      const strictHybrid = await tlsHandshakeProbe({
        port: strictPort,
        ca: cert,
        ecdhCurve: "X25519MLKEM768",
      });
      assert.equal(strictHybrid.info.isHybridPq, true);

      await assert.rejects(
        () =>
          tlsHandshakeProbe({
            port: strictPort,
            ca: cert,
            ecdhCurve: "X25519",
          }),
        /handshake|alert|ECONNRESET|socket hang up/i
      );
    } finally {
      strictServer.close();
    }

    // 3. Benchmark classical vs hybrid handshake latency & memory (50 handshakes each)
    const benchServer = https.createServer(
      createHybridTlsServerOptions({ mode: "hybrid_preferred", cert, key }),
      (_req, res) => {
        res.writeHead(200);
        res.end("ok");
      }
    );
    await new Promise<void>((resolve) => benchServer.listen(0, "127.0.0.1", resolve));
    const benchPort = (benchServer.address() as any).port;

    try {
      const N = 50;
      const classicalTimes: number[] = [];
      const hybridTimes: number[] = [];

      const memBefore = process.memoryUsage().rss;
      for (let i = 0; i < N; i++) {
        const r = await tlsHandshakeProbe({ port: benchPort, ca: cert, ecdhCurve: "X25519" });
        classicalTimes.push(r.durationMs);
      }
      for (let i = 0; i < N; i++) {
        const r = await tlsHandshakeProbe({ port: benchPort, ca: cert, ecdhCurve: "X25519MLKEM768" });
        hybridTimes.push(r.durationMs);
      }
      const memDeltaMb = (process.memoryUsage().rss - memBefore) / (1024 * 1024);

      classicalTimes.sort((a, b) => a - b);
      hybridTimes.sort((a, b) => a - b);
      const cP50 = classicalTimes[Math.floor(N * 0.5)];
      const cP95 = classicalTimes[Math.floor(N * 0.95)];
      const hP50 = hybridTimes[Math.floor(N * 0.5)];
      const hP95 = hybridTimes[Math.floor(N * 0.95)];

      console.log(
        `TLS Handshake Benchmark (N=${N}): Classical X25519 p50=${cP50.toFixed(2)}ms p95=${cP95.toFixed(2)}ms | Hybrid X25519MLKEM768 p50=${hP50.toFixed(2)}ms p95=${hP95.toFixed(2)}ms | RSS delta=${memDeltaMb.toFixed(2)}MB`
      );
    } finally {
      benchServer.close();
      await fsp.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects incomplete TLS config, invalid modes, and conflicting downgrade flags fail-closed", async () => {
    const saved = {
      TLS_ENABLED: process.env.TLS_ENABLED,
      TLS_CERT_PATH: process.env.TLS_CERT_PATH,
      TLS_KEY_PATH: process.env.TLS_KEY_PATH,
      TLS_PQ_MODE: process.env.TLS_PQ_MODE,
      TLS_ALLOW_TLS12_FALLBACK: process.env.TLS_ALLOW_TLS12_FALLBACK,
    };
    const resetEnv = () => {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    };

    try {
      // 1. Incomplete TLS config (cert without key) throws
      delete process.env.TLS_ENABLED;
      process.env.TLS_CERT_PATH = "/tmp/fake-cert.pem";
      delete process.env.TLS_KEY_PATH;
      assert.throws(() => loadHybridTlsConfigFromEnv(), /Incomplete TLS configuration/);

      // 2. TLS_ENABLED=true without cert/key throws
      delete process.env.TLS_CERT_PATH;
      process.env.TLS_ENABLED = "true";
      assert.throws(() => loadHybridTlsConfigFromEnv(), /Incomplete TLS configuration/);

      // 3. Invalid TLS_PQ_MODE throws instead of silently falling back
      const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "swyra-p9-cfg-"));
      const { cert, key } = generateSelfSignedCert(tmpDir);
      const certPath = path.join(tmpDir, "c.pem");
      const keyPath = path.join(tmpDir, "k.pem");
      await fsp.writeFile(certPath, cert);
      await fsp.writeFile(keyPath, key);

      delete process.env.TLS_ENABLED;
      process.env.TLS_CERT_PATH = certPath;
      process.env.TLS_KEY_PATH = keyPath;
      process.env.TLS_PQ_MODE = "invalid_mode";
      assert.throws(() => loadHybridTlsConfigFromEnv(), /Invalid TLS_PQ_MODE/);

      // 4. hybrid_strict with TLS_ALLOW_TLS12_FALLBACK=true throws
      process.env.TLS_PQ_MODE = "hybrid_strict";
      process.env.TLS_ALLOW_TLS12_FALLBACK = "true";
      assert.throws(() => loadHybridTlsConfigFromEnv(), /TLS_ALLOW_TLS12_FALLBACK cannot be enabled/);

      // 4b. Invalid TLS_ENABLED and conflicting TLS_ENABLED=false + hybrid_strict throw
      process.env.TLS_ENABLED = "maybe";
      assert.throws(() => loadHybridTlsConfigFromEnv(), /Invalid TLS_ENABLED/);
      process.env.TLS_ENABLED = "false";
      delete process.env.TLS_ALLOW_TLS12_FALLBACK;
      assert.throws(() => loadHybridTlsConfigFromEnv(), /Conflicting TLS configuration/);
      delete process.env.TLS_ENABLED;

      // 5. Real Hono SWYRA app over negotiated ML-KEM Hybrid TLS
      process.env.TLS_PQ_MODE = "hybrid_preferred";
      delete process.env.TLS_ALLOW_TLS12_FALLBACK;
      const cfg = loadHybridTlsConfigFromEnv();
      assert.ok(cfg);

      const { default: app } = await import("../../src/app");
      const { serve } = await import("@hono/node-server");
      const server = serve({
        fetch: app.fetch,
        port: 0,
        hostname: "127.0.0.1",
        createServer: https.createServer,
        serverOptions: createHybridTlsServerOptions(cfg),
      });
      await new Promise<void>((resolve) => server.once("listening", resolve));
      const port = (server.address() as any).port;

      try {
        const probe = await tlsHandshakeProbe({ port, ca: cert, ecdhCurve: "X25519MLKEM768" });
        assert.equal(probe.info.protocol, "TLSv1.3");
        assert.equal(probe.info.isHybridPq, true);

        const capBody = await new Promise<string>((resolve, reject) => {
          const req = https.get(
            { host: "127.0.0.1", port, path: "/.well-known/openid-configuration", ca: cert, minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" },
            (res) => {
              let data = "";
              res.on("data", (c) => (data += c));
              res.on("end", () => resolve(data));
            }
          );
          req.on("error", reject);
        });
        const oidc = JSON.parse(capBody);
        assert.ok(typeof oidc.issuer === "string" && oidc.issuer.length > 0);
        assert.ok(typeof oidc.jwks_uri === "string" && oidc.jwks_uri.includes("jwks"));
        assert.ok(typeof oidc.authorization_endpoint === "string" && oidc.authorization_endpoint.includes("authorize"));
      } finally {
        server.closeAllConnections?.();
        server.close();
        await fsp.rm(tmpDir, { recursive: true, force: true });
      }
    } finally {
      resetEnv();
    }
  });
});
