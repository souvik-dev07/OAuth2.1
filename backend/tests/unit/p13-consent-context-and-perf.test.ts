import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ObjectId } from "mongodb";
import { createLocalJWKSet, jwtVerify } from "jose";
import { setupSuiteDatabase } from "../fixtures/test-docker-mongo";

process.env.NODE_ENV = "test";
process.env.BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET || "p13-consent-test-secret-0123456789abcdef012345";
process.env.BETTER_AUTH_URL = "http://localhost:3000";
process.env.FRONTEND_URL = "http://localhost:5174";
process.env.ACCOUNT_KEY_PROVIDER = "disabled";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const suite = await setupSuiteDatabase("p13_consent_security");
process.env.MONGO_URI = suite.uri;
const db = suite.client.db();

const { default: app } = await import("../../src/app");
const { closeDb } = await import("../../src/infrastructure/database/mongo");
const { evaluateAuthorizeChooserRedirect } = await import("../../src/modules/identity/sessions/oauth-selection");
const { classifyTransactionBinding, parseExpectedRevision } = await import("../../src/modules/identity/consent/consent-context");
const { setTokenBarrierHookForTesting } = await import("../../src/modules/oauth/discovery/keys");
const { createOAuthTransaction } = await import("../../src/modules/oauth/authorization/oauth-transactions");

const hdrs = (extra: Record<string, string> = {}) => ({
  Origin: "http://localhost:5174",
  "Content-Type": "application/json",
  "x-csrf-token": "p13-csrf",
  Cookie: extra.Cookie ? `csrf_token=p13-csrf; ${extra.Cookie}` : "csrf_token=p13-csrf",
  ...Object.fromEntries(Object.entries(extra).filter(([k]) => k !== "Cookie")),
});

const extractCookie = (res: Response, name: string) => {
  const list: string[] = typeof (res.headers as any).getSetCookie === "function"
    ? (res.headers as any).getSetCookie()
    : [res.headers.get("set-cookie") || ""];
  for (const part of list) {
    const kv = part.trim().split(";")[0];
    if (kv.startsWith(`${name}=`)) return kv;
  }
  return "";
};

let passed = 0;
async function test(name: string, fn: () => Promise<void>) {
  // Isolate disposable test DB rate-limit buckets between independent subtests (app.request shares the "unknown" peer).
  await db.collection("rate_limits").deleteMany({});
  await fn();
  console.log(`[PASS] ${name}`);
  passed += 1;
}

try {
  // Seed client + two verified users enrolled in one browser set
  const clientId = "p13-consent-client";
  const redirectUri = "http://localhost:5174/callback";
  await db.collection("oauthClient").insertOne({
    id: clientId,
    clientId,
    name: "P13 Consent App",
    redirectUris: [redirectUri],
    allowedOrigins: ["http://localhost:5174"],
    clientType: "public",
    accessPolicy: "open",
    isPublic: true,
    isDev: true,
    skipConsent: false,
    tokenEndpointAuthMethod: "none",
    credentialVersion: 1,
    disabled: false,
    createdAt: new Date(),
  });

  const pass = "P13SecurePass!123A";
  const register = async (email: string, name: string) => {
    const r = await app.request("/api/auth/sign-up/email", {
      method: "POST",
      headers: hdrs(),
      body: JSON.stringify({ email, password: pass, name }),
    });
    assert.equal(r.status, 200);
    const j = (await r.json()) as any;
    await db.collection("user").updateOne({ email }, { $set: { emailVerified: true } });
    return { id: String(j.user.id), email, name };
  };
  const uA = await register("alice.p13@swyra.test", "Alice Carter");
  const uB = await register("bob.p13@swyra.test", "Bob Patel");

  // Sign in A and B into one shared browser session set
  const liA = await app.request("/api/auth/sign-in/email", { method: "POST", headers: hdrs(), body: JSON.stringify({ email: uA.email, password: pass }) });
  assert.equal(liA.status, 200);
  const bc1 = extractCookie(liA, "swyra-browser");
  const entryA = liA.headers.get("x-browser-entry-id")!;
  const ambCookieA = extractCookie(liA, "better-auth.session_token");

  const liB = await app.request("/api/auth/sign-in/email", { method: "POST", headers: hdrs({ Cookie: bc1 }), body: JSON.stringify({ email: uB.email, password: pass }) });
  assert.equal(liB.status, 200);
  const bc = extractCookie(liB, "swyra-browser");
  const entryB = liB.headers.get("x-browser-entry-id")!;
  const ambCookieB = extractCookie(liB, "better-auth.session_token");
  assert.ok(bc && entryA && entryB && entryA !== entryB && ambCookieB);

  // Separate browser set belonging only to an unrelated login
  const uC = await register("carol.p13@swyra.test", "Carol Diaz");
  const liC = await app.request("/api/auth/sign-in/email", { method: "POST", headers: hdrs(), body: JSON.stringify({ email: uC.email, password: pass }) });
  assert.equal(liC.status, 200);
  const bcOther = extractCookie(liC, "swyra-browser");

  const startTx = async (stateTag: string) => {
    await db.collection("oauthConsent").deleteMany({ clientId });
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const r = await app.request(
      `/api/auth/oauth2/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=openid+profile+email&state=${stateTag}&code_challenge=${challenge}&code_challenge_method=S256&prompt=select_account`,
      { headers: hdrs({ Cookie: bc }) }
    );
    assert.equal(r.status, 302);
    const txId = new URL(r.headers.get("location")!).searchParams.get("transaction_id")!;
    return { txId, verifier };
  };

  const selectTx = async (txId: string, entryId: string, expectedRevision = 0) => {
    const r = await app.request("/api/identity/accounts/select", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ transactionId: txId, entryId, expectedRevision }),
    });
    assert.equal(r.status, 200);
    const j = (await r.json()) as any;
    const u = new URL(j.redirectTo, "http://localhost:5174");
    assert.ok(u.pathname.includes("/consent"), `Expected /consent redirect, got ${j.redirectTo}`);
    const oauthQuery = u.searchParams.get("oauth_query") || u.search.slice(1);
    return {
      oauthQuery,
      selectionRevision: j.selectionRevision as number,
    };
  };

  // 1. has_accounts=0 hint
  await test("evaluateAuthorizeChooserRedirect emits has_accounts=0 only when browser proof cookie is absent", async () => {
    const base = {
      database: db as any,
      transactionId: "tx-hint",
      client: { clientId, isPublic: true },
      redirectUri,
      state: "st-hint",
      promptTokens: ["select_account"],
      query: { client_id: clientId, redirect_uri: redirectUri, state: "st-hint", prompt: "select_account" },
      hasAmbientSession: false,
    };
    assert.equal(new URL((await evaluateAuthorizeChooserRedirect({ ...base, rawBrowserProof: undefined }))!).searchParams.get("has_accounts"), "0");
    assert.equal(new URL((await evaluateAuthorizeChooserRedirect({ ...base, rawBrowserProof: bc.split("=")[1] }))!).searchParams.get("has_accounts"), null);
  });

  // 2. Partial transaction bindings rejected on both GET /consent/context and POST /oauth2/consent (even with ambient session!)
  await test("partial transaction bindings fail closed (401 ERR_TX_PARTIAL_BINDING) without ambient fallback", async () => {
    const variants = [
      { browserSetId: "set-only", selectionRevision: 1 },
      { selectedEntryId: entryA, selectionRevision: 1 },
      { selectedUserId: uA.id, selectionRevision: 1 },
      { selectedSessionId: "sess-only", selectionRevision: 1 },
      { browserSetId: "set-1", selectedEntryId: entryA, selectedUserId: uA.id, selectionRevision: 1 },
      { browserSetId: "set-1", selectedEntryId: entryA, selectedUserId: uA.id, selectedSessionId: "s-1", selectionRevision: 0 },
      { selectionRevision: 2 },
    ];
    for (let i = 0; i < variants.length; i++) {
      const txId = `tx_partial_${i}_${crypto.randomBytes(4).toString("hex")}`;
      await createOAuthTransaction({
        transactionId: txId,
        clientId,
        redirectUri,
        state: `st_p_${i}`,
        codeChallenge: "A".repeat(43),
        codeChallengeMethod: "S256",
        scope: "openid profile email",
      });
      await db.collection("oauth_transactions").updateOne({ transactionId: txId }, { $set: variants[i] });
      assert.equal(classifyTransactionBinding(await db.collection("oauth_transactions").findOne({ transactionId: txId })), "partial");

      const ctxRes = await app.request(`/api/identity/consent/context?transaction_id=${txId}`, { headers: hdrs({ Cookie: ambCookieA }) });
      assert.equal(ctxRes.status, 401);
      assert.equal(((await ctxRes.json()) as any).code, "ERR_TX_PARTIAL_BINDING");

      const conRes = await app.request("/api/auth/oauth2/consent", {
        method: "POST",
        headers: hdrs({ Cookie: ambCookieA }),
        body: JSON.stringify({ accept: true, scope: "openid profile email", transaction_id: txId }),
      });
      assert.equal(conRes.status, 401);
      assert.equal(((await conRes.json()) as any).code, "ERR_TX_PARTIAL_BINDING");
    }
  });

  // 3. Successful transaction-bound consent returns exact context and binds issued code to exact subject/session/revision
  await test("successful transaction-bound consent displays exact account and binds issued code", async () => {
    const { txId, verifier } = await startTx("st_ok");
    const { oauthQuery, selectionRevision } = await selectTx(txId, entryA, 0);
    assert.equal(selectionRevision, 1);

    const ctxRes = await app.request(`/api/identity/consent/context?transaction_id=${txId}&expected_revision=${selectionRevision}`, {
      headers: hdrs({ Cookie: bc }),
    });
    assert.equal(ctxRes.status, 200);
    const ctxJson = (await ctxRes.json()) as any;
    assert.equal(ctxJson.selectionRevision, 1);
    assert.equal(ctxJson.clientId, clientId);
    assert.equal(ctxJson.clientName, "P13 Consent App");
    assert.equal(ctxJson.redirectHost, "localhost:5174");
    assert.equal(ctxJson.account.displayName, "Alice Carter");
    assert.equal(ctxJson.account.email, "alice.p13@swyra.test");
    assert.equal(ctxJson.account.initials, "AC");
    assert.ok(String(ctxJson.switchAccountUrl).startsWith("/api/auth/oauth2/authorize?"));

    const conRes = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: oauthQuery, transaction_id: txId, expectedRevision: 1 }),
    });
    assert.equal(conRes.status, 200);
    const code = new URL(((await conRes.json()) as any).url).searchParams.get("code")!;
    const tok = (await (await app.request("/api/auth/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", client_id: clientId, redirect_uri: redirectUri, code, code_verifier: verifier }),
    })).json()) as any;
    const jwks = await (await app.request("/api/auth/jwks.json")).json();
    const { payload } = await jwtVerify(tok.id_token, createLocalJWKSet(jwks), { algorithms: ["RS256"], issuer: "http://localhost:3000", audience: clientId });
    assert.equal(payload.sub, uA.id);
  });

  // 4. Incorrect browser set rejected on both GET /consent/context and POST /oauth2/consent
  await test("incorrect browser set returns 401 ERR_BROWSER_SET_MISMATCH", async () => {
    const { txId } = await startTx("st_badset");
    const { oauthQuery } = await selectTx(txId, entryA, 0);

    const ctxRes = await app.request(`/api/identity/consent/context?transaction_id=${txId}`, { headers: hdrs({ Cookie: bcOther }) });
    assert.equal(ctxRes.status, 401);
    assert.equal(((await ctxRes.json()) as any).code, "ERR_BROWSER_SET_MISMATCH");

    const conRes = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bcOther }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: oauthQuery, transaction_id: txId, expectedRevision: 1 }),
    });
    assert.equal(conRes.status, 401);
    assert.equal(((await conRes.json()) as any).code, "ERR_BROWSER_SET_MISMATCH");
  });

  // 5. Stale selection revision rejected with HTTP 409 ERR_REVISION_CONFLICT (and non-integer with 400)
  await test("stale selectionRevision returns HTTP 409 ERR_REVISION_CONFLICT after account switch", async () => {
    const { txId } = await startTx("st_stale");
    const sel1 = await selectTx(txId, entryA, 0);
    assert.equal(sel1.selectionRevision, 1);
    const sel2 = await selectTx(txId, entryB, 1);
    assert.equal(sel2.selectionRevision, 2);

    const badFormat = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid", oauth_query: sel1.oauthQuery, transaction_id: txId, expectedRevision: "abc" }),
    });
    assert.equal(badFormat.status, 400);

    const ctxStale = await app.request(`/api/identity/consent/context?transaction_id=${txId}&expected_revision=1`, { headers: hdrs({ Cookie: bc }) });
    assert.equal(ctxStale.status, 409);
    assert.equal(((await ctxStale.json()) as any).currentRevision, 2);

    const conStale = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: sel1.oauthQuery, transaction_id: txId, expectedRevision: 1 }),
    });
    assert.equal(conStale.status, 409);
    const conJson = (await conStale.json()) as any;
    assert.equal(conJson.code, "ERR_REVISION_CONFLICT");
    assert.equal(conJson.currentRevision, 2);
  });

  // 5b. Missing expectedRevision rejected for bound interactive consent; Number.isSafeInteger enforced consistently
  await test("missing expectedRevision returns 400 ERR_REVISION_REQUIRED and unsafe integers fail validation", async () => {
    assert.deepEqual(parseExpectedRevision(-0), { provided: true, valid: true, value: 0 });
    assert.deepEqual(parseExpectedRevision(Number.MAX_SAFE_INTEGER), { provided: true, valid: true, value: Number.MAX_SAFE_INTEGER });
    assert.deepEqual(parseExpectedRevision(String(Number.MAX_SAFE_INTEGER)), { provided: true, valid: true, value: Number.MAX_SAFE_INTEGER });
    for (const bad of [Number.MAX_SAFE_INTEGER + 1, "9007199254740992", -1, 1.5, "1e2", NaN, Infinity]) {
      assert.deepEqual(parseExpectedRevision(bad), { provided: true, valid: false }, `Expected invalid for ${String(bad)}`);
    }

    const { txId } = await startTx("st_missing_rev");
    const sel = await selectTx(txId, entryA, 0);

    const missingRes = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: sel.oauthQuery, transaction_id: txId }),
    });
    assert.equal(missingRes.status, 400);
    assert.equal(((await missingRes.json()) as any).code, "ERR_REVISION_REQUIRED");

    const unsafeRes = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: sel.oauthQuery, transaction_id: txId, expectedRevision: Number.MAX_SAFE_INTEGER + 1 }),
    });
    assert.equal(unsafeRes.status, 400);
    assert.equal(((await unsafeRes.json()) as any).code, "ERR_INVALID_REVISION");

    const unsafeStrRes = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: sel.oauthQuery, transaction_id: txId, expectedRevision: "9007199254740992" }),
    });
    assert.equal(unsafeStrRes.status, 400);
    assert.equal(((await unsafeStrRes.json()) as any).code, "ERR_INVALID_REVISION");

    assert.equal(await db.collection("oauthAuthorizationCode").countDocuments({ transactionId: txId }), 0);
    const txAfter = await db.collection("oauth_transactions").findOne({ transactionId: txId });
    assert.equal(txAfter?.selectionRevision, 1);
    assert.equal(txAfter?.selectedUserId, uA.id);
  });

  // 5c. Ambient SSO identity consistency between GET /consent/context display and POST /oauth2/consent submission
  await test("ambient SSO account or session change between consent display and submit returns 409 with zero codes", async () => {
    await db.collection("oauthConsent").deleteMany({ clientId });
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const authAmb = await app.request(
      `/api/auth/oauth2/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=openid+profile+email&state=st_amb_swap&code_challenge=${challenge}&code_challenge_method=S256`,
      { headers: hdrs({ Cookie: ambCookieA }) }
    );
    assert.equal(authAmb.status, 302);
    const ambLoc = new URL(authAmb.headers.get("location")!, "http://localhost:5174");
    assert.ok(ambLoc.pathname.includes("/consent"), `Expected ambient /consent redirect, got ${authAmb.headers.get("location")}`);
    const txId = ambLoc.searchParams.get("transaction_id")!;
    const oauthQuery = ambLoc.searchParams.get("oauth_query") || ambLoc.search.slice(1);
    assert.ok(txId);

    const ctxA = await app.request(`/api/identity/consent/context?transaction_id=${txId}`, { headers: hdrs({ Cookie: ambCookieA }) });
    assert.equal(ctxA.status, 200);
    const ctxAJson = (await ctxA.json()) as any;
    assert.equal(ctxAJson.expectedUserId, uA.id);

    // Reloading display as Bob returns 409 without overwriting pinned ambientConsentUserId
    const ctxB = await app.request(`/api/identity/consent/context?transaction_id=${txId}`, { headers: hdrs({ Cookie: ambCookieB }) });
    assert.equal(ctxB.status, 409);
    assert.equal(((await ctxB.json()) as any).code, "ERR_IDENTITY_CHANGED");
    const txPinned = await db.collection("oauth_transactions").findOne({ transactionId: txId });
    assert.equal(txPinned?.ambientConsentUserId, uA.id);

    // Submitting as Bob WITH expectedUserId=Alice -> 409
    const conBWith = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: ambCookieB }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: oauthQuery, transaction_id: txId, expectedUserId: uA.id }),
    });
    assert.equal(conBWith.status, 409);
    assert.equal(((await conBWith.json()) as any).code, "ERR_IDENTITY_CHANGED");

    // Submitting as Bob WITHOUT expectedUserId (stripped body) -> still 409 via server-pinned ambientConsentUserId
    const conBWithout = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: ambCookieB }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: oauthQuery, transaction_id: txId }),
    });
    assert.equal(conBWithout.status, 409);
    assert.equal(((await conBWithout.json()) as any).code, "ERR_IDENTITY_CHANGED");

    // Second login for Alice creates a distinct session; submitting with replaced session -> 409
    const liA2 = await app.request("/api/auth/sign-in/email", { method: "POST", headers: hdrs(), body: JSON.stringify({ email: uA.email, password: pass }) });
    assert.equal(liA2.status, 200);
    const ambCookieA2 = extractCookie(liA2, "better-auth.session_token");
    const conAReplaced = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: ambCookieA2 }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: oauthQuery, transaction_id: txId, expectedUserId: uA.id }),
    });
    assert.equal(conAReplaced.status, 409);
    assert.equal(((await conAReplaced.json()) as any).code, "ERR_IDENTITY_CHANGED");
    assert.equal(await db.collection("oauthAuthorizationCode").countDocuments({ transactionId: txId }), 0);

    // Original Alice session + matching expectedUserId succeeds and binds code strictly to Alice
    const conAOk = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: ambCookieA }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: oauthQuery, transaction_id: txId, expectedUserId: uA.id }),
    });
    assert.equal(conAOk.status, 200);
    const code = new URL(((await conAOk.json()) as any).url).searchParams.get("code")!;
    const tok = (await (await app.request("/api/auth/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", client_id: clientId, redirect_uri: redirectUri, code, code_verifier: verifier }),
    })).json()) as any;
    const jwks = await (await app.request("/api/auth/jwks.json")).json();
    const { payload } = await jwtVerify(tok.id_token, createLocalJWKSet(jwks), { algorithms: ["RS256"], issuer: "http://localhost:3000", audience: clientId });
    assert.equal(payload.sub, uA.id);
  });

  // 6. Concurrent account switching during consent commit fence returns 409 and purges minted code
  await test("concurrent account switch mid-consent returns HTTP 409 and issues no code for stale identity", async () => {
    const { txId } = await startTx("st_race");
    const selA = await selectTx(txId, entryA, 0);
    let flipped = false;
    setTokenBarrierHookForTesting(async (stage, target) => {
      if (!flipped && stage === "before_selected_session_commit" && target === txId) {
        flipped = true;
        await db.collection("oauth_transactions").updateOne(
          { transactionId: txId },
          { $set: { selectedEntryId: entryB, selectedUserId: uB.id }, $inc: { selectionRevision: 1 } }
        );
      }
    });
    try {
      const conRace = await app.request("/api/auth/oauth2/consent", {
        method: "POST",
        headers: hdrs({ Cookie: bc }),
        body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: selA.oauthQuery, transaction_id: txId, expectedRevision: 1 }),
      });
      const raceText = await conRace.clone().text();
      assert.equal(conRace.status, 409, `Expected 409, got ${conRace.status}: ${raceText}`);
      assert.equal(flipped, true, "Barrier hook before_selected_session_commit must have fired");
      const raceJson = (await conRace.json()) as any;
      assert.equal(raceJson.code, "ERR_REVISION_CONFLICT");
      assert.equal(raceJson.currentRevision, 2);
      const leakedCodes = await db.collection("oauthAuthorizationCode").countDocuments({ transactionId: txId });
      assert.equal(leakedCodes, 0);
    } finally {
      setTokenBarrierHookForTesting(null);
    }
  });

  // 6b. Initially unbound ambient OAuth transaction becoming account-bound during authorization-code finalization
  await test("unbound ambient consent becoming account-bound mid-finalization fails closed without adopting new identity", async () => {
    await db.collection("oauthConsent").deleteMany({ clientId });
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const authAmb = await app.request(
      `/api/auth/oauth2/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=openid+profile+email&state=st_amb_to_bound&code_challenge=${challenge}&code_challenge_method=S256`,
      { headers: hdrs({ Cookie: ambCookieA }) }
    );
    assert.equal(authAmb.status, 302);
    const ambLoc = new URL(authAmb.headers.get("location")!, "http://localhost:5174");
    assert.ok(ambLoc.pathname.includes("/consent"));
    const txId = ambLoc.searchParams.get("transaction_id")!;
    const oauthQuery = ambLoc.searchParams.get("oauth_query") || ambLoc.search.slice(1);
    assert.ok(txId);

    const bobSetDoc = await db.collection("browser_session_sets").findOne({ "entries.entryId": entryB });
    const bobEntry = bobSetDoc!.entries.find((e: any) => e.entryId === entryB);
    const bobSessBefore = await db.collection("session").findOne({
      $or: [{ id: bobEntry.sessionId }, ...(ObjectId.isValid(bobEntry.sessionId) ? [{ _id: new ObjectId(bobEntry.sessionId) }] : [])],
    });
    const bobLastCodeBefore = bobSessBefore?.lastCodeIssuedAt ?? null;

    let boundToBob = false;
    setTokenBarrierHookForTesting(async (stage, target) => {
      if (!boundToBob && stage === "before_authorize_commit" && target === clientId) {
        boundToBob = true;
        await db.collection("oauth_transactions").updateOne(
          { transactionId: txId, selectionRevision: 0 },
          {
            $set: {
              browserSetId: bobSetDoc!.setId,
              selectedEntryId: entryB,
              selectedUserId: uB.id,
              selectedSessionId: bobEntry.sessionId,
              sessionVersion: bobEntry.tokenVersion ?? 1,
              tokenVersion: bobEntry.tokenVersion ?? 1,
              selectionRevision: 1,
            },
          }
        );
      }
    });
    try {
      const res = await app.request("/api/auth/oauth2/consent", {
        method: "POST",
        headers: hdrs({ Cookie: ambCookieA }),
        body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: oauthQuery, transaction_id: txId }),
      });
      const resText = await res.clone().text();
      assert.equal(boundToBob, true, "Barrier hook must have bound the transaction to Bob mid-finalization");
      assert.ok(res.status === 401 || res.status === 409, `Expected 401/409 when unbound tx became bound mid-finalization, got ${res.status}: ${resText}`);
      assert.equal(await db.collection("oauthAuthorizationCode").countDocuments({ transactionId: txId }), 0);
      const txAfter = await db.collection("oauth_transactions").findOne({ transactionId: txId });
      assert.equal(txAfter?.issuedCodeHash ?? null, null, "Must not stamp issuedCodeHash onto newly selected Bob transaction");
      const bobSessAfter = await db.collection("session").findOne({ _id: bobSessBefore!._id });
      assert.deepEqual(bobSessAfter?.lastCodeIssuedAt ?? null, bobLastCodeBefore, "Must not stamp lastCodeIssuedAt onto Bob's session");
    } finally {
      setTokenBarrierHookForTesting(null);
    }
  });

  // 7. Expired and revoked sessions rejected on both GET /consent/context and POST /oauth2/consent
  await test("expired and revoked bound sessions return 401 on context and consent", async () => {
    const { txId: txExp } = await startTx("st_exp");
    const selExp = await selectTx(txExp, entryA, 0);
    const txExpDoc = await db.collection("oauth_transactions").findOne({ transactionId: txExp });
    const expSessId = String(txExpDoc!.selectedSessionId);
    const origSess = await db.collection("session").findOne({
      $or: [{ id: expSessId }, ...(ObjectId.isValid(expSessId) ? [{ _id: new ObjectId(expSessId) }] : [])],
    });
    await db.collection("session").updateOne({ _id: origSess!._id }, { $set: { expiresAt: new Date(Date.now() - 60_000) } });

    assert.equal((await app.request(`/api/identity/consent/context?transaction_id=${txExp}`, { headers: hdrs({ Cookie: bc }) })).status, 401);
    assert.equal((await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid", oauth_query: selExp.oauthQuery, transaction_id: txExp, expectedRevision: 1 }),
    })).status, 401);

    await db.collection("session").updateOne({ _id: origSess!._id }, { $set: { expiresAt: origSess!.expiresAt, revokedAt: new Date() } });
    assert.equal((await app.request(`/api/identity/consent/context?transaction_id=${txExp}`, { headers: hdrs({ Cookie: bc }) })).status, 401);
    assert.equal((await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid", oauth_query: selExp.oauthQuery, transaction_id: txExp, expectedRevision: 1 }),
    })).status, 401);
  });

  // 8. Invalid ID token verification invariant & Next.js callback reverted cleanly
  await test("Next.js callback reverts silent offline ID token fallback and invalid ID tokens fail verification", async () => {
    const cbSource = fs.readFileSync(path.resolve(__dirname, "../../../test/next-app/src/app/api/auth/callback/route.ts"), "utf8");
    assert.ok(!cbSource.includes("resolveUserClaimsFromIdTokenOrUserInfo"), "Offline ID token fallback helper must be reverted");
    assert.ok(!cbSource.includes("jwtVerify"), "Callback must not swallow failed jwtVerify calls");
    assert.ok(cbSource.includes("getUserInfo(tokens.access_token)"));

    const jwks = await (await app.request("/api/auth/jwks.json")).json();
    const { txId, verifier } = await startTx("st_idtok");
    const sel = await selectTx(txId, entryB, 0);
    const con = await app.request("/api/auth/oauth2/consent", {
      method: "POST",
      headers: hdrs({ Cookie: bc }),
      body: JSON.stringify({ accept: true, scope: "openid profile email", oauth_query: sel.oauthQuery, transaction_id: txId, expectedRevision: 1 }),
    });
    const code = new URL(((await con.json()) as any).url).searchParams.get("code")!;
    const tok = (await (await app.request("/api/auth/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", client_id: clientId, redirect_uri: redirectUri, code, code_verifier: verifier }),
    })).json()) as any;
    const parts = String(tok.id_token).split(".");
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA`;
    await assert.rejects(() => jwtVerify(tampered, createLocalJWKSet(jwks), { algorithms: ["RS256"], issuer: "http://localhost:3000", audience: clientId }));
    await assert.rejects(() => jwtVerify(tok.id_token, createLocalJWKSet(jwks), { algorithms: ["RS256"], issuer: "http://localhost:3000", audience: "wrong-client" }));
  });

  console.log(`\nP13 consent security & regression suite passed: ${passed}/${passed}`);
} finally {
  setTokenBarrierHookForTesting(null);
  await closeDb().catch(() => {});
  await suite.cleanup();
}
