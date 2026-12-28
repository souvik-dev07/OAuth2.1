import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(__dirname, "..");
// Never inherit developer backend/.env into the reproducible security test harness.
delete process.env.MONGO_URI;

import { isolateTestEnvironment, REDIS_ALIAS_ENV_VARS } from "../tests/fixtures/test-env-isolation";
isolateTestEnvironment();

import { startSharedMongo, stopSharedMongo, getSuiteUri, isHarnessRunning } from "../tests/fixtures/test-docker-mongo";
import crypto from "node:crypto";
import { spawn, ChildProcess } from "node:child_process";
import { coordinateSuiteCleanup } from "./security-runner-lifecycle";

let harnessInitiallyRunning = false;
let currentChild: ChildProcess | null = null;
let currentSuiteDbName: string | null = null;
let currentSuiteUri: string | null = null;
let isShuttingDown = false;

async function handleSignal(signal: NodeJS.Signals) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  console.log(`\nReceived ${signal}. Cleaning up owned test resources...`);

  await coordinateSuiteCleanup({
    child: currentChild,
    uri: currentSuiteUri,
    dbName: currentSuiteDbName,
    gracePeriodMs: 2000,
    deadlineMs: 5000,
  });
  currentChild = null;
  currentSuiteUri = null;
  currentSuiteDbName = null;

  if (!harnessInitiallyRunning) {
    stopSharedMongo();
  }
  process.exit(signal === "SIGINT" ? 130 : 143);
}

process.on("SIGINT", () => {
  handleSignal("SIGINT").catch(() => process.exit(130));
});
process.on("SIGTERM", () => {
  handleSignal("SIGTERM").catch(() => process.exit(143));
});

const suiteTimeoutsMs: Record<string, number> = {
  "tests/security/cors-cache-correctness.test.ts": 120000,
  "tests/security/final-adversarial-gate.ts": 90000,
  "tests/security/full-production-adversarial-suite.ts": 90000,
  "tests/security/oauth-security-hardening.test.ts": 90000,
  "tests/security/membership-lifecycle.test.ts": 90000,
  "tests/security/client-policy-enforcement.test.ts": 60000,
  "tests/security/pkce-enforcement.test.ts": 60000,
};

const defaultTimeoutMs = 60000;

const securityTestFiles = [
  "tests/security/p0-engine-transactions.test.ts",
  "tests/security/p0-engine-sessions.test.ts",
  "tests/security/pqc-ml-dsa-e2e.test.ts",
  "tests/security/redis-namespace-isolation.test.ts",
  "tests/security/v2-device-security.test.ts",
  "tests/security/p2-verified-registration-qualification.test.ts",
  "tests/security/p2-smtp-transport-qualification.test.ts",
  "tests/security/p2-async-mail-architecture.test.ts",
  "tests/security/p2-provider-portability.test.ts",
  "tests/security/p6b-openbao-account-key-provider.test.ts",
  "tests/security/p7-google-and-password-screening.test.ts",
  "tests/security/p8-ddos-and-consumer-jwt-optimization.test.ts",
  "tests/security/p9-ml-kem-hybrid-tls.test.ts",
  "tests/security/p10-token-lifecycle-and-token-bucket.test.ts",
  "tests/unit/p11a-audit-scalability.test.ts",
  "tests/security/p11b-async-audit-and-archive.test.ts",
  "tests/security/p11c-audit-reliability-qualification.test.ts",
  "tests/security/p11d-direct-archive-telemetry.test.ts",
  "tests/security/test-client-mode-transition.ts",
  "tests/security/cross-client-refresh-matrix.ts",
  "tests/security/full-production-adversarial-suite.ts",
  "tests/security/final-adversarial-gate.ts",
  "tests/security/direct-backend-access-suite.ts",
  "tests/security/session-hijacking-suite.ts",
  "tests/security/oauth-transaction-suite.ts",
  "tests/security/credential-compromise-suite.ts",
  "tests/security/cross-tenant-matrix.ts",
  "tests/security/production-vs-development-suite.ts",
  "tests/security/deployed-consumer-suite.ts",
  "tests/security/aws-dashboard-integration-suite.ts",
  "tests/security/test-app-management-auth.ts",
  "tests/security/adversarial-role-tampering.test.ts",
  "tests/security/account-switch-e2e.test.ts",
  "tests/security/consumer-mfa-continuation.test.ts",
  "tests/security/private-app-login-isolation.test.ts",
  "tests/security/nosql-injection-boundary.test.ts",
  "tests/security/e2e-oidc-interop.test.ts",
  "tests/security/cors-cache-correctness.test.ts",
  "tests/security/cors-worker-ipc-resilience.test.ts",
  "tests/security/redis-test-isolation.test.ts",
  "tests/security/membership-lifecycle.test.ts",
  "tests/security/oauth-security-hardening.test.ts",
  "tests/security/dashboard-stats-accuracy.test.ts",
  "tests/security/auth-event-telemetry.test.ts",
  "tests/security/auth-deduplication-and-attribution.test.ts",
  "tests/security/client-policy-compatibility.test.ts",
  "tests/security/pkce-enforcement.test.ts",
  "tests/security/auth-before-mutation-repro.test.ts",
  "tests/security/client-secret-post-auth.test.ts",
  "tests/security/open-app-membership-bypass.test.ts",
  "tests/security/private-app-policy-enforcement.test.ts",
  "tests/security/runner-lifecycle-cleanup.test.ts",
  "tests/security/session-expiry-and-isolation.test.ts",
  "tests/security/private-token-access.test.ts",
  "tests/security/open-app-bypass-flows.test.ts",
  "tests/security/userinfo-introspect-auth.test.ts",
  "tests/security/introspect-controlled-failures.test.ts",
  "tests/security/p1c-admin-policy-api.test.ts",
  "tests/security/p1c-credential-transition.test.ts",
  "tests/security/p2a-intents-and-otp.test.ts",
  "tests/security/p2a-outbox-worker-and-callbacks.test.ts",
  "tests/security/p2b-account-completion.test.ts",
  "tests/security/p2b-provisioning-bypasses.test.ts",
  "tests/security/p3-browser-session-registry.test.ts",
  "tests/security/p3-session-adapter-isolation.test.ts",
  "tests/security/p3-chooser-transaction-selection.test.ts",
  "tests/security/p3-chooser-session-binding.test.ts",
  "tests/security/p3-continuation-session-binding.test.ts",
  "tests/security/p3-owner-dashboard-contexts.test.ts",
  "tests/security/p4-admin-mfa-enrollment.test.ts",
  "tests/security/p4-private-app-invitations.test.ts",
  "tests/security/p4-backup-code-recovery.test.ts",
  "tests/security/p4-optional-user-totp.test.ts",
  "tests/security/p4-email-change.test.ts",
  "tests/security/p5-owner-sessions-apps.test.ts",
  "tests/security/p5-owner-profile.test.ts",
  "tests/security/p5-admin-masking.test.ts",
  "tests/security/p5-privacy-claim-filtering.test.ts",
  "tests/security/p5-owner-export-prep.test.ts",
  "tests/security/p6a-account-key-provider.test.ts",
];

console.log("================================================================");
console.log("  SWYRA AUTH -- REPRODUCIBLE ALL-SECURITY TEST HARNESS");
console.log("================================================================\n");

harnessInitiallyRunning = await isHarnessRunning();
const { port } = await startSharedMongo();
console.log(`Disposable test MongoDB harness running on 127.0.0.1:${port}\n`);

let failedCount = 0;
let passedCount = 0;
const results: { file: string; passed: boolean; durationMs: number; error?: string }[] = [];

for (const testFile of securityTestFiles) {
  console.log(`\n>>> RUNNING: ${testFile}`);
  const startTime = Date.now();
  const timeoutMs = suiteTimeoutsMs[testFile] || defaultTimeoutMs;

  const cleanName = path.basename(testFile, ".ts").replace(/[^a-z0-9_]/g, "_").slice(0, 24);
  const suiteDbName = `test_sec_${cleanName}_${crypto.randomBytes(4).toString("hex")}`;
  const suiteUri = getSuiteUri(suiteDbName, port);

  currentSuiteDbName = suiteDbName;
  currentSuiteUri = suiteUri;

  const childEnv = { ...process.env };
  for (const v of REDIS_ALIAS_ENV_VARS) {
    delete childEnv[v];
  }
  for (const k of Object.keys(childEnv)) {
    if (k.includes("REDIS") && !k.startsWith("TEST_REDIS")) {
      delete childEnv[k];
    }
  }
  childEnv.NODE_ENV = "test";
  childEnv.BETTER_AUTH_URL = "http://localhost:3000";
  childEnv.FRONTEND_URL = "http://localhost:5174";
  childEnv.BETTER_AUTH_SECRET = "ci_better_auth_secret_minimum_32_characters_long_key";
  childEnv.INTERNAL_GATEWAY_SECRET = "ci_internal_gateway_secret_minimum_32_characters_key";
  childEnv.TRUSTED_PROXY_CIDRS = "10.0.0.0/8,172.16.0.0/12,127.0.0.1/32";
  childEnv.GOOGLE_CLIENT_ID = "test-google-id";
  childEnv.GOOGLE_CLIENT_SECRET = "test-google-secret";
  childEnv.IDENTITY_REGISTRATION_MODE = "disabled";
  childEnv.IDENTITY_MAIL_TRANSPORT = "test_sink";
  childEnv.ACCOUNT_KEY_PROVIDER = "disabled";
  delete childEnv.ACCOUNT_KEY_MASTER_SECRET;
  for (const k of Object.keys(childEnv)) {
    if (k.startsWith("OPENBAO_") || k.startsWith("AWS_KMS_")) {
      delete childEnv[k];
    }
  }
  delete childEnv.SMTP_HOST;
  delete childEnv.SMTP_PORT;
  delete childEnv.SMTP_SECURE;
  delete childEnv.SMTP_USER;
  delete childEnv.SMTP_PASS;

  let timeoutFired = false;
  let cleanupError: Error | null = null;
  let cleanupPromise: Promise<void> | null = null;
  const runCleanupOnce = (childRef: ChildProcess | null, graceMs: number): Promise<void> => {
    if (!cleanupPromise) {
      cleanupPromise = coordinateSuiteCleanup({
        child: childRef,
        uri: suiteUri,
        dbName: suiteDbName,
        gracePeriodMs: graceMs,
        deadlineMs: 5000,
      })
        .catch((err: any) => { cleanupError = err; })
        .finally(() => {
          currentChild = null;
          currentSuiteDbName = null;
          currentSuiteUri = null;
        });
    }
    return cleanupPromise;
  };

  const exitCode = await new Promise<number>((resolve) => {
    const extraFlags = process.env.NODE_TEST_FLAGS ? process.env.NODE_TEST_FLAGS.trim().split(/\s+/) : [];
    const child = spawn(
      process.execPath,
      [...extraFlags, "--import", "tsx", testFile],
      {
        cwd: backendDir,
        env: {
          ...childEnv,
          NODE_ENV: "test",
          MONGO_URI: suiteUri,
        },
        stdio: "inherit",
        detached: process.platform !== "win32",
      }
    );

    currentChild = child;

    const timer = setTimeout(async () => {
      timeoutFired = true;
      console.error(`\n[TIMEOUT] ${testFile} exceeded ${timeoutMs}ms timeout. Terminating process tree.`);
      await runCleanupOnce(child, 3000);
      resolve(1);
    }, timeoutMs);

    child.on("exit", (code, signal) => {
      clearTimeout(timer);
      const effectiveCode = code !== null ? code : (signal ? 1 : 0);
      resolve(effectiveCode);
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      console.error(`Failed to spawn ${testFile}:`, err);
      resolve(1);
    });
  });

  if (currentChild || currentSuiteDbName || cleanupPromise) {
    await runCleanupOnce(currentChild, 1000);
  }

  const durationMs = Date.now() - startTime;
  if (exitCode === 0 && !timeoutFired && !cleanupError) {
    passedCount++;
    results.push({ file: testFile, passed: true, durationMs });
    console.log(`>>> PASSED: ${testFile} (${durationMs}ms)`);
  } else {
    failedCount++;
    const errMsg = timeoutFired
      ? "timeout exceeded"
      : cleanupError
      ? `cleanup failed: ${cleanupError.message || cleanupError}`
      : `exit code ${exitCode}`;
    results.push({ file: testFile, passed: false, durationMs, error: errMsg });
    console.error(`>>> FAILED: ${testFile} (${errMsg})`);
  }
}

if (!harnessInitiallyRunning) {
  stopSharedMongo();
}

console.log("\n================================================================");
console.log("  SECURITY TEST SUITE EXECUTION SUMMARY");
console.log("================================================================");
for (const r of results) {
  const status = r.passed ? "[PASS]" : "[FAIL]";
  const errDetail = r.error ? ` (${r.error})` : "";
  console.log(`  ${status} ${r.file} (${r.durationMs}ms)${errDetail}`);
}
console.log(`\nTotal: ${results.length} | Passed: ${passedCount} | Failed: ${failedCount}`);
console.log("================================================================\n");

process.exit(failedCount === 0 ? 0 : 1);
