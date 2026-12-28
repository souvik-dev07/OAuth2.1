import { ObjectId } from "mongodb";
import { toApprovedDisplayLabel } from "../../../security/validation/security";
import type { AccountKeyProvider } from "../../identity/accounts/account-key-provider";
import {
  readProtectedProfile,
  type ProtectedProfileCollection,
} from "../../identity/profile/protected-profile-store";
import { AggregatedLogsParams, AggregatedLogsResult, NormalizedLogEntry } from "./logs-types";
import { buildLogsFilters, buildLogsPipeline } from "./logs-pipeline";
import { LocalFsArchiveStore, queryArchivedLogs, type ArchiveObjectStore } from "./audit-archive";

export interface AdminLogsDeps {
  protectedProfileStore?: ProtectedProfileCollection;
  accountKeyProvider?: AccountKeyProvider;
  migrationMode?: "compat" | "strict";
  archiveStore?: ArchiveObjectStore;
}

const ALLOWED_AUDIT_DETAIL_KEYS = new Set([
  "method",
  "provider",
  "scope",
  "scopes",
  "grantType",
  "clientType",
  "accessPolicy",
  "isDev",
  "mfaVerified",
  "errorCode",
  "status",
  "previousStatus",
  "targetRole",
  "riskLevel",
  "count",
  "attempt",
  "updatedFields",
]);

const APPROVED_UPDATED_FIELD_NAMES = new Set([
  "name",
  "displayName",
  "username",
  "redirectUrl",
  "redirectUrls",
  "callbackUrls",
  "scopes",
  "scope",
  "clientType",
  "accessPolicy",
  "isDev",
  "isPublic",
  "disabled",
  "description",
  "logoUri",
  "signingAlg",
  "shareEmail",
  "shareProfile",
  "role",
  "status",
]);

function sanitizeAuditValue(value: unknown, keyHint = ""): unknown {
  if (keyHint === "updatedFields") {
    if (!Array.isArray(value)) return undefined;
    const safeFields = value
      .filter((item): item is string => typeof item === "string" && APPROVED_UPDATED_FIELD_NAMES.has(item))
      .slice(0, 20);
    return safeFields.length > 0 ? safeFields : undefined;
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeAuditValue(item, keyHint));
  }
  if (typeof value === "string") {
    const cleaned = value.replace(/[\r\n\t]/g, " ").trim().slice(0, 200);
    return keyHint.toLowerCase().includes("email") || cleaned.includes("@")
      ? toApprovedDisplayLabel(cleaned)
      : cleaned;
  }
  return undefined;
}

function sanitizeAuditDetails(details: unknown): Record<string, unknown> | null {
  if (!details || typeof details !== "object" || Array.isArray(details)) {
    return null;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(details as Record<string, unknown>)) {
    if (!ALLOWED_AUDIT_DETAIL_KEYS.has(k)) continue;
    const safe = sanitizeAuditValue(v, k);
    if (safe !== undefined) out[k] = safe;
  }
  return Object.keys(out).length > 0 ? out : null;
}

export async function getAggregatedLogs(
  database: any,
  params: AggregatedLogsParams,
  deps: AdminLogsDeps = {}
): Promise<AggregatedLogsResult> {
  const { page, limit } = params;
  const filterContext = buildLogsFilters(params);
  const { authFilter, auditFilter, unmappedSessionPipeline } = filterContext;

  const [authCount, auditCount, sessionCountDocs] = await Promise.all([
    database.collection("auth_events").countDocuments(authFilter),
    database.collection("admin_audit").countDocuments(auditFilter),
    database.collection("session").aggregate([
      ...unmappedSessionPipeline,
      { $count: "total" },
    ]).toArray(),
  ]);

  const sessionCount = (sessionCountDocs && sessionCountDocs[0]?.total) || 0;
  const totalCount = authCount + auditCount + sessionCount;
  const totalPages = Math.ceil(totalCount / limit) || 1;

  if (totalCount === 0 && !params.includeArchive) {
    return {
      entries: [],
      totalCount: 0,
      page,
      limit,
      totalPages: 1,
    };
  }

  const docs = totalCount > 0 ? await database.collection("auth_events").aggregate(buildLogsPipeline(filterContext, page, limit)).toArray() : [];

  const paginated: NormalizedLogEntry[] = docs.map((doc: any) => {
    const rawIp = typeof doc.ipAddress === "string" ? doc.ipAddress.trim() : null;
    const isRedacted = doc.redacted === true || doc.privacyRedacted === true;
    const ipAddress = !isRedacted && rawIp && rawIp.toLowerCase() !== "unknown" ? rawIp : null;
    const ipStatus = isRedacted
      ? "redacted"
      : ipAddress
        ? "verified"
        : rawIp && rawIp.toLowerCase() === "unknown"
          ? "unverified_proxy"
          : "not_recorded";
    const rawUa = typeof doc.userAgent === "string" ? doc.userAgent.replace(/[\r\n\t]/g, " ").trim() : "";
    const userAgent = !isRedacted && rawUa ? rawUa.slice(0, 256) : null;
    const ts = doc.timestamp;
    const createdAt = ts ? new Date(ts).toISOString() : null;

    let appName: string | null = null;
    if (doc.source === "admin_audit") {
      appName = "Platform Console";
    } else if (doc.source === "session") {
      appName = "Client not recorded";
    } else {
      appName = doc.clientName || doc.clientId || (doc.clientId === null ? "Platform Console" : null);
    }

    return {
      eventId: doc.eventId ? String(doc.eventId) : (doc._id ? String(doc._id) : null),
      userId: doc.userId ? String(doc.userId) : "unknown",
      userEmail: doc.targetIdentifier || (doc.userId ? String(doc.userId) : null),
      action: doc.eventType || "auth_event",
      outcome: doc.outcome || null,
      ipAddress,
      ipStatus,
      userAgent,
      source: doc.source || "auth_events",
      createdAt,
      appName,
      applicationName: appName,
      clientId: doc.clientId || null,
      reason: doc.reason || null,
      details: sanitizeAuditDetails(doc.details),
    };
  });

  // Single batch user resolution for any unpopulated emails
  const unresolvedUserIds = new Set<string>();
  paginated.forEach((entry) => {
    if (entry.userId && (!entry.userEmail || entry.userEmail === entry.userId || entry.userEmail === "unknown")) {
      unresolvedUserIds.add(entry.userId);
    }
  });

  if (unresolvedUserIds.size > 0) {
    const stringIds = Array.from(unresolvedUserIds);
    const emailMap = new Map<string, string>();
    const useProtected = Boolean(deps.protectedProfileStore && deps.accountKeyProvider);

    if (useProtected && deps.migrationMode === "strict") {
      await Promise.all(
        stringIds.map(async (uid) => {
          const resolved = await readProtectedProfile({
            store: deps.protectedProfileStore!,
            provider: deps.accountKeyProvider!,
            accountId: uid,
            migrationMode: "strict",
            fields: ["email"],
          });
          emailMap.set(uid, resolved.email);
        })
      );
    } else {
      const objectIds = stringIds
        .filter((id) => ObjectId.isValid(id))
        .map((id) => {
          try {
            return new ObjectId(id);
          } catch {
            return null;
          }
        })
        .filter((id): id is ObjectId => id !== null);

      const userDocs = await database
        .collection("user")
        .find(
          {
            $or: [
              ...(objectIds.length > 0 ? [{ _id: { $in: objectIds } }] : []),
              { id: { $in: stringIds } },
            ],
          },
          { projection: { email: 1, id: 1 } }
        )
        .toArray();

      const legacyMap = new Map<string, any>();
      userDocs.forEach((u: any) => {
        legacyMap.set(String(u._id), u);
        if (u.id) legacyMap.set(String(u.id), u);
      });

      if (useProtected) {
        await Promise.all(
          stringIds.map(async (uid) => {
            const resolved = await readProtectedProfile({
              store: deps.protectedProfileStore!,
              provider: deps.accountKeyProvider!,
              accountId: uid,
              migrationMode: deps.migrationMode ?? "compat",
              legacyUserDoc: legacyMap.get(uid) ?? null,
              fields: ["email"],
            });
            emailMap.set(uid, resolved.email);
          })
        );
      } else {
        userDocs.forEach((u: any) => {
          if (u.email) {
            emailMap.set(String(u._id), u.email);
            if (u.id) emailMap.set(String(u.id), u.email);
          }
        });
      }
    }

    paginated.forEach((entry) => {
      if (entry.userId && (!entry.userEmail || entry.userEmail === entry.userId || entry.userEmail === "unknown")) {
        const found = emailMap.get(entry.userId);
        if (found) {
          entry.userEmail = toApprovedDisplayLabel(found);
        }
      }
    });
  }

  // Always enforce approved email masking on every response (both userEmail and any
  // email-like userId), even when all rows already had populated targetIdentifier values.
  paginated.forEach((entry) => {
    if (entry.userEmail && entry.userEmail.includes("@")) {
      entry.userEmail = toApprovedDisplayLabel(entry.userEmail);
    }
    if (entry.userId && entry.userId.includes("@")) {
      entry.userId = toApprovedDisplayLabel(entry.userId);
    }
  });

  if (params.includeArchive && (deps.archiveStore || process.env.AUDIT_ARCHIVE_DIR)) {
    const store = deps.archiveStore ?? new LocalFsArchiveStore(process.env.AUDIT_ARCHIVE_DIR!);
    // Fetch unpaginated top (page * limit) from hot storage when merging with archive so page 2+ is stable
    const hotWindow =
      page > 1
        ? await getAggregatedLogs(database, { ...params, page: 1, limit: page * limit, includeArchive: false }, deps)
        : { entries: paginated };
    const archived = await queryArchivedLogs(database, store, params);

    const seenKeys = new Set<string>();
    const deduped: NormalizedLogEntry[] = [];
    let overlapCount = 0;
    for (const item of hotWindow.entries) {
      const dedupKey = item.eventId
        ? `id:${item.eventId}`
        : `comp:${item.createdAt || ""}|${item.userId}|${item.action}|${item.clientId || ""}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);
      deduped.push(item);
    }
    for (const item of archived.entries) {
      const dedupKey = item.eventId
        ? `id:${item.eventId}`
        : `comp:${item.createdAt || ""}|${item.userId}|${item.action}|${item.clientId || ""}`;
      if (seenKeys.has(dedupKey)) {
        overlapCount += 1;
        continue;
      }
      seenKeys.add(dedupKey);
      deduped.push(item);
    }

    deduped.sort((a, b) => {
      const cmp = (b.createdAt || "").localeCompare(a.createdAt || "");
      return cmp !== 0 ? cmp : (b.eventId || "").localeCompare(a.eventId || "");
    });

    // Enforce approved email masking and detail allowlist on archived + merged rows as well.
    deduped.forEach((entry) => {
      if (entry.userEmail && entry.userEmail.includes("@")) {
        entry.userEmail = toApprovedDisplayLabel(entry.userEmail);
      }
      if (entry.userId && entry.userId.includes("@")) {
        entry.userId = toApprovedDisplayLabel(entry.userId);
      }
      if (entry.details) {
        entry.details = sanitizeAuditDetails(entry.details);
      }
    });

    const archivedHotCount = await database
      .collection("auth_events")
      .countDocuments({ ...filterContext.authFilter, archivedAt: { $exists: true } });
    const start = (page - 1) * limit;
    const effectiveTotal = Math.max(deduped.length, (totalCount - archivedHotCount) + archived.totalArchiveCount);
    return {
      entries: deduped.slice(start, start + limit),
      totalCount: effectiveTotal,
      page,
      limit,
      totalPages: Math.ceil(effectiveTotal / limit) || 1,
    };
  }

  return {
    entries: paginated,
    totalCount,
    page,
    limit,
    totalPages,
  };
}
