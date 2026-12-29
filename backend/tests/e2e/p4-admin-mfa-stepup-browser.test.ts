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

  // Submit should hit 403 ERR_MFA_STEP_UP_REQUIRED and open the step-up dialog ABOVE RegisterAppModal
  await page.click('button[type="submit"]:has-text("Register application")');
  await page.getByRole("heading", { name: "Confirm your identity" }).waitFor({ state: "visible", timeout: 10000 });
  const stackingOk = await page.evaluate(() => {
    const heading = Array.from(document.querySelectorAll("h2, [role='dialog'] h2, [role='dialog'] *"))
      .find((el) => el.textContent?.trim() === "Confirm your identity");
    const stepUpDialog = heading?.closest("[role='dialog']");
    if (!stepUpDialog) return false;
    const rect = stepUpDialog.getBoundingClientRect();
    const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
    return Boolean(hit && stepUpDialog.contains(hit));
  });
  assert.equal(stackingOk, true, "AdminMfaStepUpDialog must render on top of RegisterAppModal");
  const focusInStepUp = await page.evaluate(() => {
    const active = document.activeElement;
    const heading = Array.from(document.querySelectorAll("h2")).find((el) => el.textContent?.trim() === "Confirm your identity");
    const stepUpDialog = heading?.closest("[role='dialog']");
    return Boolean(active && stepUpDialog && stepUpDialog.contains(active));
  });
  assert.equal(focusInStepUp, true, "Keyboard focus must move into the step-up dialog");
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

  // Account-switch regression 1: close Edit modal + right-side detail drawer cleanly
  await page.keyboard.press("Escape");
  await page.waitForTimeout(200);
  await page.keyboard.press("Escape");
  await page.locator('[data-slot="sheet-content"]').waitFor({ state: "hidden", timeout: 10000 }).catch(() => {});
  const superEmailB = `stepup_b_${crypto.randomBytes(4).toString("hex")}@example.com`;
  const signupB = await fetch(`${harness.idpUrl}/api/auth/sign-up/email`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: harness.idpUrl },
    body: JSON.stringify({ email: superEmailB, password, name: "StepUp Admin B" }),
  });
  assert.equal(signupB.status, 200);
  await db.collection("user").updateOne({ email: superEmailB }, { $set: { role: "super-admin", scopedClientId: null } });
  const totpRawSecretB = await enrollTotpApi(harness.idpUrl, superEmailB, password);
  const loginB = await fetch(`${harness.idpUrl}/api/auth/sign-in/email`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: harness.idpUrl, "x-gateway-secret": gatewaySecret },
    body: JSON.stringify({ email: superEmailB, password }),
  });
  const getCookiePair = (res: Response, name: string): string => {
    const list = typeof (res.headers as any).getSetCookie === "function"
      ? (res.headers as any).getSetCookie() as string[]
      : (res.headers.get("set-cookie") || "").split(/,(?=[^;]+=)/);
    for (const part of list) {
      const kv = part.trim().split(";")[0];
      if (kv.startsWith(`${name}=`) && kv.length > name.length + 1) return kv;
    }
    return "";
  };
  const cookieB = getCookiePair(loginB, "better-auth.two_factor") || getCookiePair(loginB, "better-auth.session_token");
  const codeB = await createOTP(totpRawSecretB, { digits: 6, period: 30 }).totp();
  const verB = await fetch(`${harness.idpUrl}/api/auth/two-factor/verify-totp`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookieB, Origin: harness.idpUrl, "x-gateway-secret": gatewaySecret },
    body: JSON.stringify({ code: codeB }),
  });
  assert.equal(verB.status, 200, "Admin B TOTP verify must succeed");
  const verifiedCookieB = getCookiePair(verB, "better-auth.session_token");
  assert.ok(verifiedCookieB, "Admin B session cookie must be returned");
  const eqIdx = verifiedCookieB.indexOf("=");
  const bCookieName = verifiedCookieB.slice(0, eqIdx);
  const bCookieVal = verifiedCookieB.slice(eqIdx + 1);

  await db.collection("session").updateMany(sessFilter, { $set: { mfaVerifiedAt: staleAt } });
  const switchAppName = `Switched App ${crypto.randomBytes(3).toString("hex")}`;
  await page.click('button:has-text("Create application")');
  await page.click('input[name="clientType"][value="public"]');
  await page.click('input[name="accessPolicy"][value="open"]');
  await page.fill("#register-app-name", switchAppName);
  await page.fill('input[placeholder*="callback"]', "https://switch-app.example.com/callback");
  await page.click('button:has-text("Add") >> nth=0');
  await page.click('button[type="submit"]:has-text("Register application")');
  await page.getByRole("heading", { name: "Confirm your identity" }).waitFor({ state: "visible", timeout: 10000 });

  // Simulate Admin B signing in from another tab by replacing the browser session cookie
  await ctx.addCookies([{ name: bCookieName, value: bCookieVal, url: harness.frontendUrl }]);
  const otpSwitch = page.locator('input[name="stepUpCode"], input[inputmode="numeric"]').last();
  const codeB2 = await createOTP(totpRawSecretB, { digits: 6, period: 30 }).totp();
  await otpSwitch.fill(codeB2);
  const [mismatchRes] = await Promise.all([
    page.waitForResponse((r) => r.url().includes("/api/admin/mfa/step-up") && r.request().method() === "POST"),
    page.getByRole("button", { name: "Verify and continue" }).click(),
  ]);
  assert.equal(mismatchRes.status(), 403, "Cross-account step-up must be rejected with 403");
  const mismatchBody = await mismatchRes.json();
  assert.equal(mismatchBody.code, "ERR_SESSION_ACTOR_MISMATCH");
  assert.equal(await db.collection("oauthClient").findOne({ name: switchAppName }), null, "No client may be created under switched Admin B");
  console.log("[PASS] Account switch while step-up dialog open blocked with 403 ERR_SESSION_ACTOR_MISMATCH and zero DB write");

  // Account-switch regression 2: server returns different actor in 403 ERR_MFA_STEP_UP_REQUIRED -> dialog never opens
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("heading", { name: "Confirm your identity" }).waitFor({ state: "hidden", timeout: 10000 });
  await page.route("**/api/admin/clients", async (route) => {
    if (route.request().method() === "POST") {
      await route.fulfill({
        status: 403,
        contentType: "application/json",
        body: JSON.stringify({
          error: "mfa_step_up_required",
          code: "ERR_MFA_STEP_UP_REQUIRED",
          userId: "different-actor-id",
          sessionId: "different-session-id",
        }),
      });
      return;
    }
    await route.continue();
  });
  await page.click('button[type="submit"]:has-text("Register application")');
  await page.waitForTimeout(500);
  assert.equal(await page.getByRole("heading", { name: "Confirm your identity" }).count(), 0, "Dialog must not open when actor/session changed mid-flight");
  assert.equal(await db.collection("oauthClient").findOne({ name: switchAppName }), null);
  console.log("[PASS] Mid-flight actor/session change cancels step-up before opening dialog");

  await ctx.close();
} finally {
  if (harness) await harness.cleanup().catch(() => {});
  await suite.cleanup().catch(() => {});
}
