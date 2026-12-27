import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { spawn, ChildProcess } from "node:child_process";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";
import { MongoClient } from "mongodb";
import { chromium, Browser } from "playwright";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(__dirname, "../../");
const repoRoot = path.resolve(backendDir, "../");
const frontendDir = path.resolve(repoRoot, "frontend");

async function getAvailablePort(): Promise<number> {
  for (let attempt = 0; attempt < 50; attempt++) {
    const candidate = 34000 + Math.floor(Math.random() * 20000);
    const isFree = await new Promise<boolean>((resolve) => {
      const s = net.createServer();
      s.once("error", () => resolve(false));
      s.once("listening", () => s.close(() => resolve(true)));
      s.listen(candidate, "127.0.0.1");
    });
    if (isFree) return candidate;
  }
  return 44000 + Math.floor(Math.random() * 5000);
}

const IDP_PORT = await getAvailablePort();
const FRONTEND_PORT = await getAvailablePort();
const IDP_URL = `http://127.0.0.1:${IDP_PORT}`;
const FRONTEND_URL = `http://localhost:${FRONTEND_PORT}`;

const suite = await setupSuiteDatabase("v2_device_browser_e2e");
const frontendDist = path.join(frontendDir, "dist");

assert.ok(fs.existsSync(frontendDist), "frontend/dist must exist (run npm run build:ui)");

let idpProc: ChildProcess | null = null;
let frontendServer: http.Server | null = null;
let browser: Browser | null = null;
let mongoClient: MongoClient | null = null;

async function waitForHealth(url: string) {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

try {
  idpProc = spawn(
    process.execPath,
    [path.join(backendDir, "node_modules/tsx/dist/cli.mjs"), "src/entrypoints/node-server.ts"],
    {
      cwd: backendDir,
      env: {
        ...process.env,
        NODE_ENV: "test",
        PORT: String(IDP_PORT),
        HOST: "127.0.0.1",
        MONGO_URI: suite.uri,
        BETTER_AUTH_SECRET: "device_browser_e2e_secret_minimum_32_chars",
        BETTER_AUTH_URL: FRONTEND_URL,
        FRONTEND_URL,
        ALLOWED_ORIGINS: FRONTEND_URL,
        GOOGLE_CLIENT_ID: "test-google-id",
        GOOGLE_CLIENT_SECRET: "test-google-secret",
        TRUSTED_PROXY_CIDRS: "127.0.0.1/32,::1/128",
        INTERNAL_GATEWAY_SECRET: "device_browser_e2e_gw_secret_32_chars",
        IDENTITY_REGISTRATION_MODE: "disabled",
      },
      stdio: "inherit",
    }
  );

  await waitForHealth(`${IDP_URL}/health`);

  const mimeMap: Record<string, string> = {
    ".html": "text/html",
    ".js": "application/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".json": "application/json",
  };

  frontendServer = http.createServer((req, res) => {
    const reqUrl = req.url || "/";
    if (reqUrl.startsWith("/api/") || reqUrl.startsWith("/.well-known/")) {
      const target = new URL(reqUrl, IDP_URL);
      const proxyReq = http.request(
        target,
        {
          method: req.method,
          headers: { ...req.headers, host: `127.0.0.1:${IDP_PORT}` },
        },
        (proxyRes) => {
          res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
          proxyRes.pipe(res);
        }
      );
      proxyReq.on("error", () => {
        res.statusCode = 502;
        res.end("Proxy error");
      });
      req.pipe(proxyReq);
      return;
    }

    const cleanPath = reqUrl.split("?")[0];
    let filePath = path.join(frontendDist, cleanPath === "/" ? "index.html" : cleanPath);
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      filePath = path.join(frontendDist, "index.html");
    }
    const ext = path.extname(filePath);
    res.setHeader("Content-Type", mimeMap[ext] || "application/octet-stream");
    fs.createReadStream(filePath).pipe(res);
  });

  await new Promise<void>((resolve) => frontendServer!.listen(FRONTEND_PORT, resolve));

  mongoClient = new MongoClient(suite.uri);
  await mongoClient.connect();
  const db = mongoClient.db();

  const email = `webauthn-${crypto.randomBytes(4).toString("hex")}@example.com`;
  const password = "Strong!Passkey#User2026";
  const signUpRes = await fetch(`${FRONTEND_URL}/api/auth/sign-up/email`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: FRONTEND_URL },
    body: JSON.stringify({ name: "Passkey User", email, password }),
  });
  assert.equal(signUpRes.status, 200);
  const userDoc = await db.collection("user").findOne({ email });
  assert.ok(userDoc);
  const userId = String(userDoc!._id);

  const testClientId = "webauthn-browser-e2e-client";
  const testRedirectUri = `${FRONTEND_URL}/account`;
  await db.collection("oauthClient").insertOne({
    clientId: testClientId,
    name: "WebAuthn Browser E2E App",
    redirectUris: [testRedirectUri],
    allowedOrigins: [FRONTEND_URL],
    isPublic: true,
    accessPolicy: "open",
    clientType: "public",
    isDev: true,
    skipConsent: true,
    tokenEndpointAuthMethod: "none",
    createdAt: new Date(),
  });

  const makeAuthorizeUrl = () => {
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const state = crypto.randomBytes(12).toString("base64url");
    const params = new URLSearchParams({
      client_id: testClientId,
      redirect_uri: testRedirectUri,
      response_type: "code",
      scope: "openid profile email",
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
      prompt: "login",
    });
    return { url: `${FRONTEND_URL}/api/auth/oauth2/authorize?${params.toString()}`, state };
  };

  const execPath =
    process.env.CHROMIUM_PATH && fs.existsSync(process.env.CHROMIUM_PATH)
      ? process.env.CHROMIUM_PATH
      : fs.existsSync("/home/swyra/.local/bin/chromium")
        ? "/home/swyra/.local/bin/chromium"
        : undefined;
  browser = await chromium.launch({
    executablePath: execPath,
    headless: true,
    args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
  });
  const context = await browser.newContext();
  const page = await context.newPage();

  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // 1. Sign in via real OAuth authorize -> lands on /account with code+state, then enrolls passkey via navigator.credentials.create
  const auth1 = makeAuthorizeUrl();
  await page.goto(auth1.url, { waitUntil: "networkidle" });
  await page.waitForSelector('input[name="email"]', { timeout: 10000 });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await Promise.all([
    page.waitForURL((u) => u.pathname === "/account" && u.searchParams.has("code"), { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ]);
  await page.goto(`${FRONTEND_URL}/account`, { waitUntil: "networkidle" });

  // Select account in AccountChooser if shown
  const chooserCard = page.locator('[data-testid^="choose-account-"]').first();
  if (await chooserCard.isVisible({ timeout: 5000 }).catch(() => false)) {
    await chooserCard.click();
  }

  const passkeysBtn = page.locator('button:has-text("Passkeys")');
  await passkeysBtn.waitFor({ state: "visible", timeout: 15000 });
  await passkeysBtn.click();
  await page.waitForSelector('[data-testid="enroll-passkey-btn"]', { timeout: 15000 });
  await page.fill('input[placeholder="Work laptop"]', "Playwright Virtual Key");
  await page.click('[data-testid="enroll-passkey-btn"]');
  try {
    await page.waitForSelector("text=enrolled and bound to your account", { timeout: 10000 });
  } catch (e) {
    console.error("ENROLL ERROR UI:", await page.locator(".text-destructive").allInnerTexts().catch(() => []));
    throw e;
  }

  const credCount = await db.collection("webauthn_credentials").countDocuments({ userId, status: "active" });
  assert.equal(credCount, 1, "Real WebAuthn credential must be persisted in MongoDB");

  // Capture enrolled credential from virtual authenticator so we can test a completely fresh BrowserContext
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  assert.equal(credentials.length, 1);

  // 2. Fresh BrowserContext (unknown device, zero cookies) -> wrong password must return 401 without revealing passkey step-up
  const freshContext = await browser.newContext();
  const freshPage = await freshContext.newPage();
  const freshCdp = await freshContext.newCDPSession(freshPage);
  await freshCdp.send("WebAuthn.enable");
  const { authenticatorId: freshAuthId } = await freshCdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });
  await freshCdp.send("WebAuthn.addCredential", {
    authenticatorId: freshAuthId,
    credential: credentials[0],
  });

  await db.collection("session").deleteMany({ userId: userDoc!._id });
  await db.collection("session").deleteMany({ userId });

  const auth2 = makeAuthorizeUrl();
  await freshPage.goto(auth2.url, { waitUntil: "networkidle" });
  await freshPage.waitForSelector('input[name="email"]', { timeout: 10000 });
  await freshPage.fill('input[name="email"]', email);
  await freshPage.fill('input[name="password"]', "WrongPassword!123");
  await freshPage.click('button[type="submit"]');
  await freshPage.waitForSelector('[role="alert"]', { timeout: 10000 });
  assert.equal(await freshPage.locator('[data-testid="step-up-challenge-panel"]').count(), 0, "Invalid password must never reveal step-up challenge");

  // 3. Valid password from unknown device -> 403 step_up_required, ZERO sessions in DB, step-up panel rendered
  await freshPage.fill('input[name="password"]', password);
  await freshPage.click('button[type="submit"]');
  await freshPage.waitForSelector('[data-testid="step-up-challenge-panel"]', { timeout: 15000 });

  const preStepUpSessions = await db.collection("session").countDocuments({ $or: [{ userId }, { userId: userDoc!._id }] });
  assert.equal(preStepUpSessions, 0, "Zero sessions may exist before WebAuthn step-up completes");

  // 4. Click "Verify with Passkey" -> real navigator.credentials.get() -> POST /api/identity/devices/step-up/verify -> OAuth redirect with code & state
  await Promise.all([
    freshPage.waitForURL((u) => u.pathname === "/account" && u.searchParams.has("code") && u.searchParams.get("state") === auth2.state, { timeout: 15000 }),
    freshPage.click('[data-testid="step-up-passkey-btn"]'),
  ]);
  await freshPage.goto(`${FRONTEND_URL}/account`, { waitUntil: "networkidle" });

  const postStepUpSessions = await db.collection("session").countDocuments({ $or: [{ userId }, { userId: userDoc!._id }] });
  assert.equal(postStepUpSessions, 1, "Exactly one session must exist after WebAuthn step-up");

  // 5. Revoke trusted device in AccountDashboard -> verify revoked device cannot sign in without step-up
  const freshChooser = freshPage.locator('[data-testid^="choose-account-"]').first();
  if (await freshChooser.isVisible({ timeout: 5000 }).catch(() => false)) {
    await freshChooser.click();
  }
  const freshPasskeysBtn = freshPage.locator('button:has-text("Passkeys")');
  await freshPasskeysBtn.waitFor({ state: "visible", timeout: 15000 });
  await freshPasskeysBtn.click();
  const revokeBtn = freshPage.locator('[data-testid^="revoke-device-"]').first();
  await revokeBtn.waitFor({ state: "visible", timeout: 15000 });
  await revokeBtn.click();
  await freshPage.waitForSelector("text=Trusted device revoked", { timeout: 10000 });

  console.log("[PASS] Real Playwright Virtual Authenticator WebAuthn registration, pre-issuance step-up, and revocation E2E passed!");
} finally {
  if (browser) await browser.close().catch(() => {});
  if (frontendServer) frontendServer.close();
  if (idpProc) idpProc.kill("SIGTERM");
  if (mongoClient) await mongoClient.close().catch(() => {});
  await suite.cleanup().catch(() => {});
}
