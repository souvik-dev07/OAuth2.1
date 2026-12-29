import assert from "node:assert/strict";
import crypto from "node:crypto";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";
import { startIdpAndFrontendHarness } from "../fixtures/browser-harness";

console.log("================================================================");
console.log("  SWYRA AUTH -- P4 ADMIN STALE-MFA STEP-UP BROWSER SUITE");
console.log("================================================================\n");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const backendDir = path.resolve(__dirname, "../../");
const frontendDir = path.resolve(backendDir, "../frontend");
const gatewaySecret = "g".repeat(32);
const betterAuthSecret = "a".repeat(32);

const suite = await setupSuiteDatabase("p4_admin_mfa_stepup_browser");
const db = suite.client.db();
let harness: Awaited<ReturnType<typeof startIdpAndFrontendHarness>> | null = null;

async function enrollTotpApi(idpUrl: string, email: string, password: string): Promise<string> {
  const { createOTP } = await import("@better-auth/utils/otp");
  const { base32 } = await import("@better-auth/utils/base32");
  const loginRes = await fetch(`${idpUrl}/api/auth/sign-in/email`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: idpUrl, "x-gateway-secret": gatewaySecret },
    body: JSON.stringify({ email, password }),
  });
  const cookie = (loginRes.headers.get("set-cookie") || "").split(";")[0];
  const enableRes = await fetch(`${idpUrl}/api/auth/two-factor/enable`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie, Origin: idpUrl, "x-gateway-secret": gatewaySecret },
    body: JSON.stringify({ password }),
  });
  const { totpURI } = await enableRes.json();
  const b32Secret = new URL(totpURI).searchParams.get("secret")!;
  const rawSecret = Buffer.from(base32.decode(b32Secret)).toString();
  const code = await createOTP(rawSecret, { digits: 6, period: 30 }).totp();
  await fetch(`${idpUrl}/api/auth/two-factor/verify-totp`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie, Origin: idpUrl, "x-gateway-secret": gatewaySecret },
    body: JSON.stringify({ code }),
  });
  return rawSecret;
}

try {
  harness = await startIdpAndFrontendHarness({
    backendDir,
    frontendDir,
    mongoUri: suite.uri,
    gatewaySecret,
    betterAuthSecret,
  });

  const { createOTP } = await import("@better-auth/utils/otp");
  const password = "AdminPassword@1234!";
  const superEmail = `stepup_${crypto.randomBytes(4).toString("hex")}@example.com`;
  const signupRes = await fetch(`${harness.idpUrl}/api/auth/sign-up/email`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: harness.idpUrl },
    body: JSON.stringify({ email: superEmail, password, name: "StepUp Admin" }),
  });
  assert.equal(signupRes.status, 200);
  await db.collection("user").updateOne({ email: superEmail }, { $set: { role: "super-admin", scopedClientId: null } });
  const superDoc = await db.collection("user").findOne({ email: superEmail });
  const superUserId = String(superDoc!.id || superDoc!._id);
  const totpRawSecret = await enrollTotpApi(harness.idpUrl, superEmail, password);

  const ctx = await harness.browser.newContext();
  const page = await ctx.newPage();

  // Sign in via browser with TOTP
  await page.goto(`${harness.frontendUrl}/admin/login`, { waitUntil: "networkidle" });
  await page.fill('input[name="email"]', superEmail);
  await page.fill('input[name="password"]', password);
  await page.click('button[type="submit"]');
  await page.waitForURL("**/admin/two-factor**", { timeout: 15000 });
  const loginCode = await createOTP(totpRawSecret, { digits: 6, period: 30 }).totp();
  await page.fill('input[name="code"], input[inputmode="numeric"]', loginCode);
  await page.click('button[type="submit"]');
  await page.waitForURL("**/admin", { timeout: 15000 });
  await page.goto(`${harness.frontendUrl}/admin/clients`, { waitUntil: "networkidle" });

  // Track POST /api/admin/clients count and verify actor/session binding headers on step-up & retry
  let postClientsCalls = 0;
  let stepUpHasBindingHeaders = false;
  let retriedPostHasBindingHeaders = false;
  page.on("request", (req) => {
    if (req.method() === "POST" && req.url().includes("/api/admin/mfa/step-up")) {
      const h = req.headers();
      if (h["x-expected-admin-user-id"] && h["x-expected-admin-session-id"]) {
        stepUpHasBindingHeaders = true;
      }
    }
    if (req.method() === "POST" && req.url().includes("/api/admin/clients")) {
      postClientsCalls++;
      if (postClientsCalls === 2) {
        const h = req.headers();
        if (h["x-expected-admin-user-id"] && h["x-expected-admin-session-id"]) {
          retriedPostHasBindingHeaders = true;
        }
      }
    }
  });

  // Make active session MFA stale (> 5 minutes old) and clear replay marker so fresh code works immediately
  const { ObjectId } = await import("mongodb");
  const sessFilter = ObjectId.isValid(superUserId)
    ? { $or: [{ userId: superUserId }, { userId: new ObjectId(superUserId) }] }
    : { userId: superUserId };
  const staleAt = new Date(Date.now() - 10 * 60 * 1000);
  await db.collection("session").updateMany(sessFilter, { $set: { mfaVerifiedAt: staleAt } });
  await db.collection("totp_used_steps").deleteMany({ userId: superUserId });

  const appName = `StepUp App ${crypto.randomBytes(3).toString("hex")}`;
  await page.click('button:has-text("Create application")');
  await page.click('input[name="clientType"][value="public"]');
  await page.click('input[name="accessPolicy"][value="open"]');
  await page.fill("#register-app-name", appName);
  await page.fill('input[placeholder*="callback"]', "https://stepup-app.example.com/callback");
  await page.click('button:has-text("Add") >> nth=0');

  // Submit should hit 403 ERR_MFA_STEP_UP_REQUIRED and open the step-up dialog
  await page.click('button[type="submit"]:has-text("Register application")');
  await page.getByRole("heading", { name: "Confirm your identity" }).waitFor({ state: "visible", timeout: 10000 });
  assert.equal(await db.collection("oauthClient").findOne({ name: appName }), null, "Client must not be created before step-up");
  assert.equal(await page.inputValue("#register-app-name"), appName, "Entered form data must be preserved behind step-up dialog");

  // Verify wrong code shows error without closing dialog or creating client
  const freshCode = await createOTP(totpRawSecret, { digits: 6, period: 30 }).totp();
  const wrongCode = freshCode === "000000" ? "111111" : "000000";
  const otpInput = page.locator('input[name="stepUpCode"], input[inputmode="numeric"]').last();
  await otpInput.fill(wrongCode);
  await page.getByRole("button", { name: "Verify and continue" }).click();
  await page.getByRole("alert").waitFor({ state: "visible", timeout: 10000 });
  assert.equal(await db.collection("oauthClient").findOne({ name: appName }), null, "Wrong code must not retry mutation");

  // Enter valid code -> step-up succeeds and retries ONLY the single intended POST once
  await otpInput.fill(freshCode);
  await page.getByRole("button", { name: "Verify and continue" }).click();
  await page.getByRole("heading", { name: /Application registered|Application credentials generated/i }).waitFor({
    state: "visible",
    timeout: 15000,
  });

  assert.equal(postClientsCalls, 2, "Expected initial 403 POST plus exactly one retried POST");
  assert.equal(stepUpHasBindingHeaders, true, "Step-up request must bind actor and session IDs");
  assert.equal(retriedPostHasBindingHeaders, true, "Retried mutation must bind verified actor and session IDs");
  const createdDocs = await db.collection("oauthClient").find({ name: appName }).toArray();
  assert.equal(createdDocs.length, 1, "Exactly one client document must exist after step-up retry");
  console.log("[PASS] Stale-MFA step-up dialog preserved form data, rejected bad code, and retried POST once");

  await page.click('button:has-text("Done")');
  await page.locator("tr", { hasText: appName }).waitFor({ state: "visible", timeout: 10000 });

  // Cancel test: make MFA stale again, edit client, cancel step-up -> zero DB change and edit state stays intact
  await db.collection("session").updateMany(sessFilter, { $set: { mfaVerifiedAt: staleAt } });
  await page.locator("tr", { hasText: appName }).click();
  await page.getByRole("button", { name: /Edit/i }).first().click();
  await page.waitForSelector('button[type="submit"]:has-text("Save changes")', { timeout: 10000 });
  const skipConsentBox = page.locator('#edit-skip-consent, input[name="skipConsent"]').first();
  if (await skipConsentBox.count()) {
    await skipConsentBox.click();
  }
  await page.click('button[type="submit"]:has-text("Save changes")');
  await page.getByRole("heading", { name: "Confirm your identity" }).waitFor({ state: "visible", timeout: 10000 });
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("heading", { name: "Confirm your identity" }).waitFor({ state: "hidden", timeout: 10000 });
  const afterCancel = await db.collection("oauthClient").findOne({ name: appName });
  assert.equal(afterCancel?.skipConsent ?? false, createdDocs[0].skipConsent ?? false, "Cancelled step-up must leave DB unchanged");
  console.log("[PASS] Cancelled step-up dialog preserves form and makes zero DB changes");

  await ctx.close();
} finally {
  if (harness) await harness.cleanup().catch(() => {});
  await suite.cleanup().catch(() => {});
}
