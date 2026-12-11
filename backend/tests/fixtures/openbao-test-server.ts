import { execSync } from "node:child_process";
import crypto from "node:crypto";

export interface OpenBaoTestInstance {
  address: string;
  token: string;
  cleanup: () => void;
}

export async function startOpenBaoTestServer(): Promise<OpenBaoTestInstance> {
  const containerName = `swyra-test-openbao-${crypto.randomBytes(4).toString("hex")}`;
  const token = `bao-root-${crypto.randomBytes(12).toString("hex")}`;

  const cleanup = () => {
    try {
      execSync(`docker rm -f ${containerName}`, { stdio: "ignore" });
    } catch {
      // ignore cleanup errors
    }
  };

  try {
    execSync(
      `docker run -d --rm -p 127.0.0.1:0:8200 --cap-add IPC_LOCK --name ${containerName} ` +
      `-e BAO_DEV_ROOT_TOKEN_ID=${token} -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 openbao/openbao:latest`,
      { stdio: "pipe" },
    );
    const portOut = execSync(`docker port ${containerName} 8200`, { stdio: "pipe" }).toString().trim();
    const match = portOut.match(/:(\d+)$/m);
    if (!match) throw new Error("Failed to discover OpenBao port");
    const address = `http://127.0.0.1:${match[1]}`;

    // Wait for OpenBao dev server health
    let healthy = false;
    for (let i = 0; i < 40; i++) {
      try {
        const res = await fetch(`${address}/v1/sys/health`, { signal: AbortSignal.timeout(500) });
        if (res.ok) {
          healthy = true;
          break;
        }
      } catch {
        // retry
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!healthy) throw new Error("OpenBao dev server did not become healthy in time");

    // Enable transit secrets engine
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
