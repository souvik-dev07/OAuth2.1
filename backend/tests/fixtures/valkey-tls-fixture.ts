import { execFileSync, execSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface ValkeyTlsInstance {
  tlsUrlDb2: string;
  tlsUrlDb0: string;
  caCertPem: string;
  cleanup: () => void;
}

export async function startValkeyTlsAclServer(): Promise<ValkeyTlsInstance> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swyra-valkey-tls-"));
  fs.chmodSync(dir, 0o755);
  const keyPath = path.join(dir, "server.key");
  const certPath = path.join(dir, "server.crt");

  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "1",
    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { stdio: "ignore" });
  fs.chmodSync(keyPath, 0o644);
  fs.chmodSync(certPath, 0o644);

  const caCertPem = fs.readFileSync(certPath, "utf8");
  const containerName = `swyra-test-valkey-${crypto.randomBytes(4).toString("hex")}`;
  const aclPass = "valkey-acl-pass-123";
  const aclPath = path.join(dir, "users.acl");
  fs.writeFileSync(aclPath, `user default off\nuser worker on >${aclPass} ~* &* +@all\n`, "utf8");
  fs.chmodSync(aclPath, 0o644);

  const cleanup = () => {
    try { execSync(`docker rm -f ${containerName}`, { stdio: "ignore" }); } catch {}
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  };

  try {
    execSync(
      `docker run -d --rm -p 127.0.0.1:0:6379 -v "${dir}:/tls:ro" --name ${containerName} valkey/valkey:8-alpine ` +
      `valkey-server --port 0 --tls-port 6379 --tls-cert-file /tls/server.crt --tls-key-file /tls/server.key ` +
      `--tls-auth-clients no --save "" --appendonly no --aclfile /tls/users.acl`,
      { stdio: "pipe" }
    );
    const portOut = execSync(`docker port ${containerName} 6379`, { stdio: "pipe" }).toString().trim();
    const match = portOut.match(/:(\d+)$/m);
    if (!match) throw new Error("Failed to discover Valkey TLS port");
    const port = Number(match[1]);

    // Wait briefly until Valkey TLS accepts connections
    await new Promise((r) => setTimeout(r, 400));

    return {
      tlsUrlDb2: `rediss://worker:${aclPass}@127.0.0.1:${port}/2`,
      tlsUrlDb0: `rediss://worker:${aclPass}@127.0.0.1:${port}/0`,
      caCertPem,
      cleanup,
    };
  } catch (err) {
    cleanup();
    throw err;
  }
}
