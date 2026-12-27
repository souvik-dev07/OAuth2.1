import assert from "node:assert/strict";
import { resolveSessionFenceFromTransaction, commitSelectedSessionLinearization } from "../../src/modules/identity/sessions/session-issuance-fence";
import { finalizeAuthorizeCodeWithFence } from "../../src/modules/oauth/clients/client-fence";
import { registerAuthenticatedSessionInBrowserSet } from "../../src/modules/identity/sessions/browser-session-registry";
import {
  commitTokenIssuanceLinearization,
  purgeTokensOnCommitFailure,
} from "../../src/modules/oauth/tokens/token-linearize";
import {
  issueOwnerContext,
  fetchOwnerContextMe,
  renewOwnerContext,
  clearOwnerContextHandle,
  getOwnerContextHandle,
} from "../../../frontend/lib/identityContext";

function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((res) => { resolve = res; });
  return { promise, resolve };
}

async function main() {
  let passed = 0;
  const check = async (name: string, fn: () => Promise<void>) => {
    await fn();
    passed += 1;
    console.log(`[PASS] ${name}`);
  };

  // P0-1a: DB failure during resolveSessionFenceFromTransaction must propagate (never downgrade to unbound)
  await check("P0-1a resolveSessionFenceFromTransaction fails closed on DB error", async () => {
    const brokenDb = {
      collection: () => ({
        findOne: async () => { throw new Error("MONGO_TRANSIENT_ERROR"); },
      }),
    };
    let threw = false;
    try {
      await resolveSessionFenceFromTransaction(brokenDb, "tx-err-1");
    } catch (err: any) {
      threw = String(err?.message).includes("MONGO_TRANSIENT_ERROR");
    }
    assert.equal(threw, true, "DB error must propagate instead of downgrading to unbound");
  });

  // P0-1b: Missing/revoked tx in finalizeAuthorizeCodeWithFence fails closed & purges code
  await check("P0-1b finalizeAuthorizeCodeWithFence rejects missing/revoked tx and purges code", async () => {
    let purged = false;
    const mockDb = {
      collection: (name: string) => ({
        findOne: async () => null,
        findOneAndUpdate: async () => ({ value: { clientId: "c1", id: "u1", tokenVersion: 1 } }),
        deleteMany: async () => {
          if (name === "oauthAuthorizationCode") purged = true;
          return { deletedCount: 1 };
        },
        updateOne: async () => ({ modifiedCount: 1 }),
      }),
    };
    const ok = await finalizeAuthorizeCodeWithFence(
      mockDb,
      { clientId: "c1", expectedClientType: "public", expectedCredentialVersion: 1 },
      {
        code: "code-revoked-tx",
        clientId: "c1",
        redirectUri: "http://localhost:3001/cb",
        userId: "u1",
        tokenVersion: 1,
        transactionId: "tx-missing-or-revoked",
      }
    );
    assert.equal(ok, false);
    assert.equal(purged, true);
  });

  // P0-1c: DB failure during session-fence lookup in finalizeAuthorizeCodeWithFence purges code & returns false
  await check("P0-1c finalizeAuthorizeCodeWithFence fails closed on session-fence DB failure", async () => {
    let purged = false;
    const mockDb = {
      collection: (name: string) => ({
        findOne: async () => {
          if (name === "oauth_transactions") throw new Error("TX_READ_FAILED");
          return null;
        },
        findOneAndUpdate: async () => ({ value: { clientId: "c1", id: "u1", tokenVersion: 1 } }),
        deleteMany: async () => {
          if (name === "oauthAuthorizationCode") purged = true;
          return { deletedCount: 1 };
        },
        updateOne: async () => ({ modifiedCount: 1 }),
      }),
    };
    const ok = await finalizeAuthorizeCodeWithFence(
      mockDb,
      { clientId: "c1", expectedClientType: "public", expectedCredentialVersion: 1 },
      {
        code: "code-db-err",
        clientId: "c1",
        redirectUri: "http://localhost:3001/cb",
        userId: "u1",
        tokenVersion: 1,
        transactionId: "tx-db-err",
      }
    );
    assert.equal(ok, false);
    assert.equal(purged, true);
  });

  // P0-1d: Targeted purgeTokensOnCommitFailure preserves unrelated session tokens for same user+client
  await check("P0-1d purgeTokensOnCommitFailure targeted scope preserves unrelated session tokens", async () => {
    const queries: Record<string, any> = {};
    const mockDb = {
      collection: (name: string) => ({
        deleteMany: async (q: any) => { queries[name] = q; return { deletedCount: 1 }; },
        updateMany: async (q: any) => { queries[name] = q; return { modifiedCount: 1 }; },
      }),
    };
    await purgeTokensOnCommitFailure(
      mockDb,
      "client-A",
      "user-1",
      "jwt-target",
      { access_token: "at-target", refresh_token: "rt-target" },
      "fam-target",
      true,
      "targeted"
    );
    const accessOr: any[] = queries.oauthAccessToken?.$or || [];
    const refreshOr: any[] = queries.oauthRefreshToken?.$or || [];
    assert.equal(
      accessOr.some((c) => c.clientId === "client-A" && c.userId === "user-1"),
      false,
      "Targeted access-token purge must NOT delete all tokens for client+user"
    );
    assert.equal(
      refreshOr.some((c) => c.clientId === "client-A" && c.userId === "user-1"),
      false,
      "Targeted refresh-token purge must NOT delete all tokens for client+user"
    );
    assert.deepEqual(queries.oauth_token_families, { familyId: "fam-target" });
  });

  // P0-5a: commitSelectedSessionLinearization refuses non-transactional DB
  await check("P0-5a commitSelectedSessionLinearization refuses non-transactional DB", async () => {
    const noTxDb = {
      collection: () => ({
        findOneAndUpdate: async () => ({ value: { transactionId: "tx-1" } }),
        findOne: async () => ({ setId: "set-1" }),
      }),
    };
    const ok = await commitSelectedSessionLinearization(noTxDb, {
      transactionId: "tx-1",
      expectedSelectionRevision: 1,
      expectedSessionId: "s-1",
      expectedEntryId: "e-1",
      expectedBrowserSetId: "set-1",
      expectedUserId: "u-1",
    });
    assert.equal(ok, false);
  });

  // P0-5b: browser-session-registry refuses non-transactional session replacement
  await check("P0-5b browser-session-registry refuses non-transactional session replacement", async () => {
    const fakeSet = {
      setId: "set-1",
      handleDigest: "d",
      version: 1,
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
      entries: [{ entryId: "e-1", userId: "u-1", sessionId: "old-s", status: "active", label: "u***@x.com", sessionVersion: 1 }],
    };
    const idxMap = new Map<string, any[]>();
    const noTxDb = {
      databaseName: "mock-no-tx",
      createCollection: async () => ({}),
      collection: (name: string) => ({
        createIndex: async (key: any, opts: any) => {
          const list = idxMap.get(name) || [];
          list.push({ key, unique: Boolean(opts?.unique), name: opts?.name || JSON.stringify(key) });
          idxMap.set(name, list);
          return "ok";
        },
        indexes: async () => idxMap.get(name) || [],
        dropIndex: async () => "ok",
        findOne: async () => (name === "browser_session_sets" ? fakeSet : null),
        findOneAndUpdate: async () => fakeSet,
        deleteMany: async () => ({ deletedCount: 1 }),
        updateMany: async () => ({ modifiedCount: 1 }),
      }),
    };
    let threw = false;
    try {
      await registerAuthenticatedSessionInBrowserSet({
        database: noTxDb as any,
        rawBrowserProof: "raw-proof-token-1234567890",
        userId: "u-1",
        sessionId: "new-s",
        sessionVersion: 1,
        label: "u***@x.com",
      });
    } catch (err: any) {
      threw = /transaction/i.test(String(err?.message));
    }
    assert.equal(threw, true);
  });

  // P1-1: Competing issueOwnerContext reports applied=false when superseded
  await check("P1-1 issueOwnerContext reports applied=false when superseded", async () => {
    const origFetch = globalThis.fetch;
    const origDoc = (globalThis as any).document;
    (globalThis as any).document = { cookie: "csrf_token=test" };
    try {
      clearOwnerContextHandle();
      const d1 = deferred<Response>();
      const d2 = deferred<Response>();
      let i = 0;
      globalThis.fetch = (async () => (++i === 1 ? d1.promise : d2.promise)) as any;

      const p1 = issueOwnerContext("entry-old");
      const p2 = issueOwnerContext("entry-new");
      d2.resolve(new Response(JSON.stringify({
        contextHandle: "handle-new-0123456789abcdef",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        purpose: "owner_dashboard",
        account: { entryId: "entry-new", label: "new" },
      }), { status: 200 }));
      const r2 = await p2;
      d1.resolve(new Response(JSON.stringify({
        contextHandle: "handle-old-0123456789abcdef",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        purpose: "owner_dashboard",
        account: { entryId: "entry-old", label: "old" },
      }), { status: 200 }));
      const r1 = await p1;
      assert.equal(getOwnerContextHandle(), "handle-new-0123456789abcdef");
      assert.equal(r2.applied, true);
      assert.equal(r1.applied, false);
    } finally {
      globalThis.fetch = origFetch;
      (globalThis as any).document = origDoc;
      clearOwnerContextHandle();
    }
  });

  // P1-2: EXACT same-context delayed 401 — NO clear, NO reissue.
  // Two requests share the exact same handle; the newer request succeeds BEFORE the older 401 arrives.
  await check("P1-2 exact same-context delayed 401 does not clear handle after newer 200", async () => {
    const origFetch = globalThis.fetch;
    const origDoc = (globalThis as any).document;
    (globalThis as any).document = { cookie: "csrf_token=test" };
    try {
      clearOwnerContextHandle();
      const olderMe = deferred<Response>();
      const newerMe = deferred<Response>();
      let meCall = 0;
      globalThis.fetch = (async (url: any) => {
        if (String(url).includes("/api/identity/contexts/me")) {
          meCall += 1;
          return meCall === 1 ? olderMe.promise : newerMe.promise;
        }
        return new Response(JSON.stringify({
          contextHandle: "exact-same-handle-0123456789",
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          purpose: "owner_dashboard",
          account: { entryId: "e-same", label: "same" },
        }), { status: 200 });
      }) as any;

      await issueOwnerContext("e-same");
      const pOlder = fetchOwnerContextMe().catch((e) => e);
      const pNewer = fetchOwnerContextMe();

      // Newer request succeeds FIRST on the exact same handle
      newerMe.resolve(new Response(JSON.stringify({
        entryId: "e-same",
        userId: "u-same",
        label: "same",
        purpose: "owner_dashboard",
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      }), { status: 200 }));
      await pNewer;

      // Older request then arrives with 401 on the SAME handle
      olderMe.resolve(new Response(JSON.stringify({ code: "ERR_CONTEXT_INVALID" }), { status: 401 }));
      await pOlder;

      assert.equal(
        getOwnerContextHandle(),
        "exact-same-handle-0123456789",
        "Older 401 sharing the same handle must NOT clear context after a newer 200 succeeded"
      );
    } finally {
      globalThis.fetch = origFetch;
      (globalThis as any).document = origDoc;
      clearOwnerContextHandle();
    }
  });

  // P0-6: MongoDB ClientSession propagated into every guard operation inside commitTokenIssuanceLinearization
  await check("P0-6 commitTokenIssuanceLinearization propagates ClientSession to all guards", async () => {
    const fakeSession = {
      id: "tx-sess-1",
      withTransaction: async (fn: () => Promise<void>) => { await fn(); },
      abortTransaction: async () => {},
      endSession: async () => {},
    };
    const seenSessions: Record<string, any> = {};
    const mockDb = {
      client: { startSession: () => fakeSession },
      collection: (name: string) => ({
        findOneAndUpdate: async (_q: any, _u: any, opts: any) => {
          seenSessions[name] = opts?.session;
          return { value: { ok: true } };
        },
        findOne: async (_q: any, opts: any) => {
          seenSessions[name] = opts?.session;
          return null; // deletion_ledger returns null (not denied)
        },
      }),
    };
    const ok = await commitTokenIssuanceLinearization(
      mockDb,
      "user-1",
      1,
      Date.now(),
      { clientId: "c1", expectedClientType: "public", expectedCredentialVersion: 1 },
      { sessionId: "s-1", transactionId: "tx-1", familyId: "fam-1" }
    );
    assert.equal(ok, true);
    for (const col of ["oauthClient", "oauth_transactions", "oauth_token_families", "session", "deletion_ledger", "user"]) {
      assert.equal(seenSessions[col], fakeSession, `Expected ClientSession propagated to ${col}`);
    }
  });

  // P0-7: commitTokenIssuanceLinearization fails closed when sessionGuard requires a transaction
  await check("P0-7 commitTokenIssuanceLinearization fails closed without transaction support", async () => {
    const noTxDb = {
      collection: () => ({
        findOneAndUpdate: async () => ({ value: { ok: true } }),
        findOne: async () => null,
      }),
    };
    const ok = await commitTokenIssuanceLinearization(
      noTxDb,
      "user-1",
      1,
      Date.now(),
      { clientId: "c1", expectedClientType: "public", expectedCredentialVersion: 1 },
      { sessionId: "s-1" }
    );
    assert.equal(ok, false);
  });

  // P0-8: Targeted purge without familyId MUST NOT delete/revoke all families for client+user
  await check("P0-8 purgeTokensOnCommitFailure targeted without familyId preserves all families", async () => {
    let familyTouched = false;
    const queries: Record<string, any> = {};
    const mockDb = {
      collection: (name: string) => ({
        deleteMany: async (q: any) => {
          if (name === "oauth_token_families") familyTouched = true;
          queries[name] = q;
          return { deletedCount: 1 };
        },
        updateMany: async (q: any) => {
          if (name === "oauth_token_families") familyTouched = true;
          queries[name] = q;
          return { modifiedCount: 1 };
        },
      }),
    };
    await purgeTokensOnCommitFailure(
      mockDb,
      "client-A",
      "user-1",
      "jwt-only",
      { access_token: "at-only", refresh_token: "rt-only" },
      null,
      true,
      "targeted"
    );
    assert.equal(familyTouched, false, "Targeted purge without familyId must NOT touch oauth_token_families");
    const accessOr: any[] = queries.oauthAccessToken?.$or || [];
    const refreshOr: any[] = queries.oauthRefreshToken?.$or || [];
    assert.equal(accessOr.some((c) => c.clientId === "client-A" && c.userId === "user-1"), false);
    assert.equal(refreshOr.some((c) => c.clientId === "client-A" && c.userId === "user-1"), false);
  });

  // P1-3: Overlapping renewOwnerContext calls deduplicate to a single HTTP request
  await check("P1-3 renewOwnerContext deduplicates overlapping calls", async () => {
    const origFetch = globalThis.fetch;
    const origDoc = (globalThis as any).document;
    (globalThis as any).document = { cookie: "csrf_token=test" };
    try {
      clearOwnerContextHandle();
      const renewDef = deferred<Response>();
      let renewCalls = 0;
      globalThis.fetch = (async (url: any) => {
        if (String(url).includes("/api/identity/contexts/renew")) {
          renewCalls += 1;
          return renewDef.promise;
        }
        return new Response(JSON.stringify({
          contextHandle: "renew-dedup-handle-0123456789",
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          purpose: "owner_dashboard",
          account: { entryId: "e-1", label: "one" },
        }), { status: 200 });
      }) as any;

      await issueOwnerContext("e-1");
      const r1 = renewOwnerContext();
      const r2 = renewOwnerContext();
      renewDef.resolve(new Response(JSON.stringify({
        expiresAt: new Date(Date.now() + 120_000).toISOString(),
        purpose: "owner_dashboard",
      }), { status: 200 }));
      const [res1, res2] = await Promise.all([r1, r2]);
      assert.equal(renewCalls, 1, "Overlapping renewals must share one HTTP request");
      assert.equal(res1.renewed, true);
      assert.equal(res2.renewed, true);
    } finally {
      globalThis.fetch = origFetch;
      (globalThis as any).document = origDoc;
      clearOwnerContextHandle();
    }
  });

  // P1-4: Delayed older 401 from fetchOwnerContextMe must not clear context after newer renewOwnerContext 200
  await check("P1-4 older me 401 does not clear context after newer renew 200", async () => {
    const origFetch = globalThis.fetch;
    const origDoc = (globalThis as any).document;
    (globalThis as any).document = { cookie: "csrf_token=test" };
    try {
      clearOwnerContextHandle();
      const oldMeDef = deferred<Response>();
      const newRenewDef = deferred<Response>();
      globalThis.fetch = (async (url: any) => {
        const u = String(url);
        if (u.includes("/api/identity/contexts/me")) return oldMeDef.promise;
        if (u.includes("/api/identity/contexts/renew")) return newRenewDef.promise;
        return new Response(JSON.stringify({
          contextHandle: "shared-handle-renew-0123456789",
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          purpose: "owner_dashboard",
          account: { entryId: "e-1", label: "one" },
        }), { status: 200 });
      }) as any;

      await issueOwnerContext("e-1");
      const pOldMe = fetchOwnerContextMe().catch((e) => e);
      const pRenew = renewOwnerContext();
      newRenewDef.resolve(new Response(JSON.stringify({
        expiresAt: new Date(Date.now() + 120_000).toISOString(),
        purpose: "owner_dashboard",
      }), { status: 200 }));
      await pRenew;
      oldMeDef.resolve(new Response(JSON.stringify({ code: "ERR_CONTEXT_INVALID" }), { status: 401 }));
      await pOldMe;
      assert.equal(getOwnerContextHandle(), "shared-handle-renew-0123456789");
    } finally {
      globalThis.fetch = origFetch;
      (globalThis as any).document = origDoc;
      clearOwnerContextHandle();
    }
  });

  console.log(`\nALL ${passed}/${passed} SESSION REPAIR QUALIFICATION CHECKS PASSED`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
