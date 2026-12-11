import { execFileSync, execSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";

export interface OpenBaoTestInstance {
  address: string;
  token: string;
  cleanup: () => void;
}

export interface OpenBaoTlsScopedInstance {
  address: string;
  scopedToken: string;
  caCertPath: string;
  cleanup: () => void;
}

export async function startOpenBaoTestServer(): Promise<OpenBaoTestInstance> {
  const containerName = `swyra-test-openbao-${crypto.randomBytes(4).toString("hex")}`;
  const token = `bao-root-${crypto.randomBytes(12).toString("hex")}`;

  const cleanup = () => {
    try { execSync(`docker rm -f ${containerName}`, { stdio: "ignore" }); } catch {}
  };

  try {
    execSync(
      `docker run -d --rm -p 127.0.0.1:0:8200 --cap-add IPC_LOCK --name ${containerName} ` +
      `-e BAO_DEV_ROOT_TOKEN_ID=${token} -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 openbao/openbao:2.7.3`,
      { stdio: "pipe" },
    );
    const portOut = execSync(`docker port ${containerName} 8200`, { stdio: "pipe" }).toString().trim();
    const match = portOut.match(/:(\d+)$/m);
    if (!match) throw new Error("Failed to discover OpenBao port");
    const address = `http://127.0.0.1:${match[1]}`;

    let healthy = false;
    for (let i = 0; i < 40; i++) {
      try {
        const res = await fetch(`${address}/v1/sys/health`, { signal: AbortSignal.timeout(500) });
        if (res.ok) { healthy = true; break; }
      } catch {}
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!healthy) throw new Error("OpenBao dev server did not become healthy in time");

    const mountRes = await fetch(`${address}/v1/sys/mounts/transit`, {
      method: "POST",
      headers: { "X-Vault-Token": token, "Content-Type": "application/json" },
      body: JSON.stringify({ type: "transit" }),
    });
    if (!mountRes.ok && mountRes.status !== 400) {
      throw new Error(`Failed to enable OpenBao transit mount: HTTP ${mountRes.status}`);
    }

    return { address, token, cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}

function baoHttpsJson(url: string, method: string, ca: string, token?: string, body?: unknown): Promise<{ status: number; json: any }> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const data = body ? JSON.stringify(body) : undefined;
    const req = https.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname,
        method,
        ca,
        headers: {
          "Content-Type": "application/json",
          ...(token ? { "X-Vault-Token": token } : {}),
          ...(data ? { "Content-Length": Buffer.byteLength(data) } : {}),
        },
      },
      (res) => {
        let out = "";
        res.on("data", (c) => (out += c.toString("utf8")));
        res.on("end", () => {
          try { resolve({ status: res.statusCode || 0, json: out ? JSON.parse(out) : {} }); }
          catch { resolve({ status: res.statusCode || 0, json: {} }); }
        });
      },
    );
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

export async function startOpenBaoTlsScopedServer(): Promise<OpenBaoTlsScopedInstance> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-bao-tls-"));
  fs.chmodSync(dir, 0o755);
  const tlsDir = path.join(dir, "tls");
  const fileDir = path.join(dir, "file");
  fs.mkdirSync(tlsDir, { mode: 0o755 });
  fs.chmodSync(tlsDir, 0o755);
  fs.mkdirSync(fileDir, { mode: 0o777 });
  fs.chmodSync(fileDir, 0o777);
  const keyPath = path.join(tlsDir, "server.key");
  const certPath = path.join(tlsDir, "server.crt");

  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "1",
    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { stdio: "ignore" });
  fs.chmodSync(keyPath, 0o644);
  fs.chmodSync(certPath, 0o644);
  const ca = fs.readFileSync(certPath, "utf8");

  const repoRoot = path.resolve(process.cwd(), "..");
  const cfgPath = path.join(repoRoot, "docker/openbao/config.hcl");
  const policyHcl = fs.readFileSync(path.join(repoRoot, "docker/openbao/swyra-policy.hcl"), "utf8");
  const containerName = `swyra-test-bao-tls-${crypto.randomBytes(4).toString("hex")}`;

  const cleanup = () => {
    try { execSync(`docker rm -f ${containerName}`, { stdio: "ignore" }); } catch {}
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  };

  try {
    execSync(
      `docker run -d --rm --entrypoint bao -p 127.0.0.1:0:8200 --cap-add IPC_LOCK --name ${containerName} ` +
      `-v "${cfgPath}:/openbao/config/config.hcl:ro" -v "${tlsDir}:/openbao/tls:ro" --tmpfs /openbao/file:rw,mode=0777 ` +
      `openbao/openbao:2.7.3 server -config=/openbao/config/config.hcl`,
      { stdio: "pipe" },
    );
    const portOut = execSync(`docker port ${containerName} 8200`, { stdio: "pipe" }).toString().trim();
    const match = portOut.match(/:(\d+)$/m);
    if (!match) throw new Error("Failed to discover OpenBao TLS port");
    const address = `https://127.0.0.1:${match[1]}`;

    let ready = false;
    for (let i = 0; i < 40; i++) {
      try {
        const h = await baoHttpsJson(`${address}/v1/sys/health`, "GET", ca);
        if (h.status > 0) { ready = true; break; }
      } catch {}
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!ready) throw new Error("OpenBao TLS server did not start");

    const init = await baoHttpsJson(`${address}/v1/sys/init`, "POST", ca, undefined, { secret_shares: 1, secret_threshold: 1 });
    const rootToken = init.json?.root_token;
    const unsealKey = init.json?.keys_base64?.[0];
    if (!rootToken || !unsealKey) throw new Error("Failed to init OpenBao TLS server");

    await baoHttpsJson(`${address}/v1/sys/unseal`, "POST", ca, undefined, { key: unsealKey });
    let active = false;
    for (let i = 0; i < 40; i++) {
      const h = await baoHttpsJson(`${address}/v1/sys/health`, "GET", ca).catch(() => ({ status: 0 }));
      if (h.status === 200) { active = true; break; }
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!active) throw new Error("OpenBao TLS Raft leader did not become active");
    await baoHttpsJson(`${address}/v1/sys/mounts/transit`, "POST", ca, rootToken, { type: "transit" });
    await baoHttpsJson(`${address}/v1/sys/mounts/secret`, "POST", ca, rootToken, { type: "kv", options: { version: "2" } });
    await baoHttpsJson(`${address}/v1/sys/policies/acl/swyra-policy`, "PUT", ca, rootToken, { policy: policyHcl });
    const tokRes = await baoHttpsJson(`${address}/v1/auth/token/create`, "POST", ca, rootToken, { policies: ["swyra-policy"], no_default_policy: true });
    const scopedToken = tokRes.json?.auth?.client_token;
    if (!scopedToken) throw new Error("Failed to mint scoped OpenBao token");

    return { address, scopedToken, caCertPath: certPath, cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}
