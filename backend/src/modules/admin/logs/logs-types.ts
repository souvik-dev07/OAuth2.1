export type AuditIpStatus = "verified" | "unverified_proxy" | "redacted" | "not_recorded";

export interface NormalizedLogEntry {
  eventId?: string | null;
  userId: string;
  userEmail: string | null;
  action: string;
  outcome: string | null;
  ipAddress: string | null;
  ipStatus?: AuditIpStatus;
  userAgent?: string | null;
  source?: "auth_events" | "admin_audit" | "session" | string;
  createdAt: string | null;
  appName?: string | null;
  applicationName?: string | null;
  clientId?: string | null;
  reason?: string | null;
  details?: Record<string, unknown> | null;
}

export interface AggregatedLogsParams {
  page: number;
  limit: number;
  outcome?: string | null;
  action?: string | null;
  clientId?: string | null;
  from?: Date | null;
  to?: Date | null;
  search?: string | null;
  includeArchive?: boolean;
}

export interface AggregatedLogsResult {
  entries: NormalizedLogEntry[];
  totalCount: number;
  page: number;
  limit: number;
  totalPages: number;
}
