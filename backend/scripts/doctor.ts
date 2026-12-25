import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { envSchema } from "../src/config/schema";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(__dirname, "..");
const envPath = path.join(backendDir, ".env");
const skipNetwork = process.argv.includes("--offline");

type Status = "PASS" | "WARN" | "FAIL" | "SKIP";

interface CheckResult {
  name: string;
  status: Status;
  detail: string;
}

const results: CheckResult[] = [];
const record = (name: string, status: Status, detail: string) => results.push({ name, status, detail });

function loadEnvMap(file: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!fs.existsSync(file)) return out;
  for (const raw of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (key) out[key] = val;
  }
  return out;
}

const fileEnv = loadEnvMap(envPath);
const merged: Record<string, string | undefined> = { ...fileEnv };
for (const [k, v] of Object.entries(process.env)) {
  if (v !== undefined && !(k in merged)) merged[k] = v;
}

if (!fs.existsSync(envPath)) {
  record("env_file", "WARN", "backend/.env not found (run `npm run setup:local` to create one)");
} else {
  record("env_file", "PASS", "backend/.env loaded (values redacted)");
}

// 1. Authoritative Zod schema check
const parsed = envSchema.safeParse(merged);
if (!parsed.success) {
  const summary = parsed.error.issues
    .map((i) => `${i.path.join(".") || "env"}: ${i.message}`)
    .join("; ");
  record("env_schema", "FAIL", summary);
} else {
  record("env_schema", "PASS", `valid (${parsed.data.NODE_ENV} mode)`);
}

// 2. Issuer vs Frontend URL alignment
const authUrl = merged.BETTER_AUTH_URL || "";
const frontendUrl = merged.FRONTEND_URL || "";
try {
  const au = new URL(authUrl);
  const fu = new URL(frontendUrl);
  if (merged.NODE_ENV !== "production" && au.origin !== fu.origin && au.port === "3000") {
    record(
      "issuer_alignment",
      "WARN",
      `BETTER_AUTH_URL uses :3000 while FRONTEND_URL is ${fu.origin}; local same-origin proxy expects ${fu.origin}`,
    );
  } else {
    record("issuer_alignment", "PASS", `issuer=${au.origin} frontend=${fu.origin}`);
  }
} catch {
  record("issuer_alignment", "FAIL", "BETTER_AUTH_URL or FRONTEND_URL is missing or not a valid URL");
}

// 3. Verified registration & mail transport completeness
const regMode = merged.IDENTITY_REGISTRATION_MODE || "disabled";
const mailTransport = (merged.IDENTITY_MAIL_TRANSPORT || "test_sink").toLowerCase();
if (regMode === "verified") {
  if (mailTransport === "approved_smtp") {
    const missing = ["SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS"].filter((k) => !merged[k]);
    if (missing.length > 0) {
      record("mail_config", "FAIL", `approved_smtp missing: ${missing.join(", ")}`);
    } else {
      record("mail_config", "PASS", `verified mode using approved_smtp (host=${merged.SMTP_HOST}, port=${merged.SMTP_PORT})`);
    }
  } else if (mailTransport === "resend") {
    record(
      "mail_config",
      merged.RESEND_API_KEY ? "PASS" : "FAIL",
      merged.RESEND_API_KEY ? "verified mode using resend" : "RESEND_API_KEY is missing",
    );
  } else {
    record("mail_config", "PASS", `verified mode using ${mailTransport}`);
  }
} else {
  record("mail_config", "PASS", "IDENTITY_REGISTRATION_MODE=disabled");
}

// 4. Account key provider configuration state
const keyProvider = (merged.ACCOUNT_KEY_PROVIDER || "auto").trim();
const hasBaoAddr = Boolean(merged.OPENBAO_ADDR?.trim());
const hasBaoToken = Boolean(merged.OPENBAO_TOKEN?.trim());
if (keyProvider === "openbao" && (!hasBaoAddr || !hasBaoToken)) {
  record("account_key_provider", "FAIL", "incomplete: OPENBAO_ADDR and OPENBAO_TOKEN are both required");
} else if (keyProvider === "auto" && hasBaoAddr !== hasBaoToken) {
  record("account_key_provider", "WARN", "incomplete: only one of OPENBAO_ADDR / OPENBAO_TOKEN is set");
} else if (keyProvider === "auto" && !hasBaoAddr && !hasBaoToken) {
  record("account_key_provider", "WARN", "resolves to disabled (OPENBAO_ADDR/OPENBAO_TOKEN unset)");
} else if (keyProvider === "in_memory" && merged.NODE_ENV === "production") {
  record("account_key_provider", "FAIL", "in_memory is forbidden in production");
} else {
  record("account_key_provider", "PASS", `configured=${keyProvider}`);
}

// 5. Optional network probes
async function runNetworkProbes() {
  if (skipNetwork) {
    record("openbao_health", "SKIP", "--offline passed");
    record("mongodb_probe", "SKIP", "--offline passed");
    return;
  }

  if (hasBaoAddr) {
    try {
      const addr = merged.OPENBAO_ADDR!.replace(/\/+$/, "");
      const res = await fetch(`${addr}/v1/sys/health`, { signal: AbortSignal.timeout(2000) });
      if (res.status === 200) {
        record("openbao_health", "PASS", "initialized, unsealed, active");
      } else if (res.status === 503) {
        record("openbao_health", "FAIL", "sealed (HTTP 503)");
      } else if (res.status === 501) {
        record("openbao_health", "FAIL", "uninitialized (HTTP 501)");
      } else if (res.status === 401 || res.status === 403) {
        record("openbao_health", "FAIL", `unauthorized (HTTP ${res.status})`);
      } else {
        record("openbao_health", "WARN", `unexpected HTTP ${res.status}`);
      }
    } catch {
      record("openbao_health", "FAIL", "unreachable");
    }
  } else {
    record("openbao_health", "SKIP", "OPENBAO_ADDR not set");
  }

  record("mongodb_probe", "SKIP", "run `npm --prefix backend run security:self-check` or live server check for DB transaction probe");
}

await runNetworkProbes();

let failed = 0;
console.log("\nSWYRA Auth V2 Doctor\n");
for (const r of results) {
  if (r.status === "FAIL") failed += 1;
  console.log(`[${r.status.padEnd(4)}] ${r.name}: ${r.detail}`);
}
console.log("");
process.exit(failed > 0 ? 1 : 0);
