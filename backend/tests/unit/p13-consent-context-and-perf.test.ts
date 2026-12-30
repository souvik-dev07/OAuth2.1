import assert from "node:assert/strict";
import crypto from "node:crypto";
import { Hono } from "hono";

// Ensure minimal test env before importing backend modules
process.env.NODE_ENV = "test";
process.env.MONGO_URI ||= "mongodb://127.0.0.1:27017/swyra_p13_unit_test";
process.env.BETTER_AUTH_SECRET ||= "p13-unit-test-secret-0123456789abcdef0123456789";
process.env.BETTER_AUTH_URL ||= "http://127.0.0.1:3000";
process.env.FRONTEND_URL ||= "http://127.0.0.1:5174";
process.env.ACCOUNT_KEY_PROVIDER ||= "disabled";

const { evaluateAuthorizeChooserRedirect } = await import("../../src/modules/identity/sessions/oauth-selection");
const { handleGetConsentContext } = await import("../../src/modules/identity/consent/consent-context");
const { digestBrowserProof, getBrowserSessionCookieName } = await import("../../src/modules/identity/sessions/browser-session-registry");
const { setTestDbOverride } = await import("../../src/infrastructure/database/mongo");

function makeFakeDb(collections: Record<string, any[]>) {
  const matchFilter = (doc: any, filter: any): boolean => {
    if (!filter || Object.keys(filter).length === 0) return true;
    for (const [k, v] of Object.entries(filter)) {
      if (k === "$or") {
        if (!(v as any[]).some((sub) => matchFilter(doc, sub))) return false;
        continue;
      }
      if (k === "$and") {
        if (!(v as any[]).every((sub) => matchFilter(doc, sub))) return false;
        continue;
      }
      const dv = doc[k];
      if (v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Date)) {
        const op = v as Record<string, any>;
        if ("$gt" in op && !(dv instanceof Date ? dv.getTime() > new Date(op.$gt).getTime() : dv > op.$gt)) return false;
        if ("$exists" in op && (dv !== undefined) !== op.$exists) return false;
        if ("$ne" in op && dv === op.$ne) return false;
        continue;
      }
      if (dv !== v) return false;
    }
    return true;
  };
  return {
    collection(name: string) {
      collections[name] ||= [];
      const rows = collections[name];
      return {
        async findOne(filter: any) {
          return rows.find((r) => matchFilter(r, filter)) ?? null;
        },
        find(filter: any) {
          return {
            async toArray() {
              return rows.filter((r) => matchFilter(r, filter));
            },
          };
        },
        async createIndex() { return "ok"; },
        async indexes() { return []; },
      };
    },
  };
}

let passed = 0;
async function test(name: string, fn: () => Promise<void>) {
  await fn();
  console.log(`[PASS] ${name}`);
  passed += 1;
}

try {
  // 1. Zero-DB has_accounts=0 hint on prompt=select_account
  await test("evaluateAuthorizeChooserRedirect adds has_accounts=0 only when browser proof cookie is absent", async () => {
    const emptyDb = makeFakeDb({}) as any;
    const common = {
      database: emptyDb,
      transactionId: "tx-1",
      client: { clientId: "c1", isPublic: true },
      redirectUri: "https://app.example.com/cb",
      state: "st-1",
      promptTokens: ["select_account"],
      query: { client_id: "c1", redirect_uri: "https://app.example.com/cb", state: "st-1", prompt: "select_account" },
      hasAmbientSession: false,
    };
    const withoutCookie = new URL((await evaluateAuthorizeChooserRedirect({ ...common, rawBrowserProof: undefined }))!);
    assert.equal(withoutCookie.searchParams.get("has_accounts"), "0");

    const withCookie = new URL((await evaluateAuthorizeChooserRedirect({ ...common, rawBrowserProof: crypto.randomBytes(24).toString("base64url") }))!);
    assert.equal(withCookie.searchParams.get("has_accounts"), null);
  });

  // 2. Consent context fail-closed validations
  await test("GET /consent/context rejects missing, invalid, and revoked transactions", async () => {
    const fakeDb = makeFakeDb({
      oauth_transactions: [
        {
          transactionId: "tx-revoked",
          clientId: "c1",
          redirectUri: "https://app.example.com/cb",
          state: "st-r",
          status: "pending",
          expiresAt: new Date(Date.now() + 60_000),
          revokedAt: new Date(),
        },
      ],
    });
    setTestDbOverride(fakeDb as any);
    const app = new Hono();
    app.get("/api/identity/consent/context", handleGetConsentContext);

    const rMissing = await app.request("/api/identity/consent/context");
    assert.equal(rMissing.status, 400);

    const rNotFound = await app.request("/api/identity/consent/context?transaction_id=tx-nope");
    assert.equal(rNotFound.status, 401);

    const rRevoked = await app.request("/api/identity/consent/context?transaction_id=tx-revoked");
    assert.equal(rRevoked.status, 401);
  });

  // 3. Consent context strictly rejects mismatched browser proof / session binding
  await test("GET /consent/context rejects wrong browser proof for bound transaction without ambient fallback", async () => {
    const goodProof = crypto.randomBytes(24).toString("base64url");
    const badProof = crypto.randomBytes(24).toString("base64url");
    const fakeDb = makeFakeDb({
      oauth_transactions: [
        {
          transactionId: "tx-bound",
          clientId: "c1",
          redirectUri: "https://consumer.example.com/callback",
          state: "st-b",
          scope: "openid profile email",
          codeChallenge: "A".repeat(43),
          codeChallengeMethod: "S256",
          browserSetId: "set-1",
          selectedEntryId: "ent-a",
          selectedUserId: "user-a",
          selectedSessionId: "sess-a",
          selectionRevision: 1,
          status: "pending",
          expiresAt: new Date(Date.now() + 60_000),
        },
      ],
      browser_session_sets: [
        {
          setId: "set-1",
          handleDigest: digestBrowserProof(goodProof),
          version: 1,
          entries: [
            { entryId: "ent-a", userId: "user-a", sessionId: "sess-a", sessionVersion: 1, status: "active", label: "al***@ex.test" },
          ],
          revokedAt: null,
          expiresAt: new Date(Date.now() + 60_000),
        },
      ],
      oauthClient: [
        { clientId: "c1", name: "Consumer App", redirectUris: ["https://consumer.example.com/callback"], disabled: false },
      ],
      user: [
        { id: "user-a", name: "Alice Example", email: "alice@example.com", tokenVersion: 1 },
      ],
      session: [
        { id: "sess-a", userId: "user-a", token: "tok-a", expiresAt: new Date(Date.now() + 60_000), revokedAt: null },
      ],
    });
    setTestDbOverride(fakeDb as any);
    const app = new Hono();
    app.get("/api/identity/consent/context", handleGetConsentContext);

    const cookieName = getBrowserSessionCookieName();
    const rBad = await app.request("/api/identity/consent/context?transaction_id=tx-bound", {
      headers: { cookie: `${cookieName}=${encodeURIComponent(badProof)}` },
    });
    assert.equal(rBad.status, 401);
  });

  console.log(`\nP13 consent/perf unit checks passed: ${passed}/3`);
} finally {
  setTestDbOverride(null);
}
