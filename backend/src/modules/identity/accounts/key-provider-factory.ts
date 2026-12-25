import { config } from "../../../config";
import { MongoProfileCollection, type ProtectedProfileCollection } from "../profile/protected-profile-store";
import {
  AccountKeyAccessError,
  InMemoryAccountKeyProvider,
  type AccountKeyProvider,
} from "./account-key-provider";
import {
  AwsKmsAccountKeyProvider,
  createAwsKmsHttpClient,
  createMongoAwsKmsKeyStore,
  type AwsKmsClient,
} from "./aws-kms-account-key-provider";
import { OpenBaoAccountKeyProvider } from "./openbao-account-key-provider";
import { MongoAccountKeyProvider } from "./mongo-account-key-provider";

export type AccountKeyProviderKind = "builtin" | "openbao" | "aws_kms" | "in_memory" | "disabled";

export type AccountKeyProviderDiagnosticState =
  | "active"
  | "disabled"
  | "incomplete"
  | "disallowed_in_production";

export interface AccountKeyProviderDiagnostic {
  configured: string;
  resolvedKind: AccountKeyProviderKind | "incomplete";
  state: AccountKeyProviderDiagnosticState;
  detail: string;
}

let cachedInMemoryProvider: InMemoryAccountKeyProvider | null = null;

export function diagnoseAccountKeyProvider(): AccountKeyProviderDiagnostic {
  const configured = config.identity.accountKeyProvider;
  const hasAddr = Boolean(config.identity.openbao.addr?.trim());
  const hasToken = Boolean(config.identity.openbao.token?.trim());
  const hasMasterSecret = Boolean(config.identity.accountKeyMasterSecret && config.identity.accountKeyMasterSecret.length >= 32);

  if (configured === "in_memory" && config.env === "production") {
    return {
      configured,
      resolvedKind: "in_memory",
      state: "disallowed_in_production",
      detail: "InMemoryAccountKeyProvider is disallowed in production",
    };
  }
  if (configured === "disabled") {
    return { configured, resolvedKind: "disabled", state: "disabled", detail: "Explicitly disabled" };
  }
  if (configured === "builtin") {
    if (!hasMasterSecret) {
      return {
        configured,
        resolvedKind: "incomplete",
        state: "incomplete",
        detail: "Built-in provider requires ACCOUNT_KEY_MASTER_SECRET (minimum 32 characters)",
      };
    }
    return { configured, resolvedKind: "builtin", state: "active", detail: "Built-in MongoDB AES-256-GCM key provider active" };
  }
  if (configured === "openbao" || (configured === "auto" && (hasAddr || hasToken))) {
    if (!hasAddr || !hasToken) {
      return {
        configured,
        resolvedKind: "incomplete",
        state: "incomplete",
        detail: "OpenBao configuration incomplete: both OPENBAO_ADDR and OPENBAO_TOKEN are required",
      };
    }
    return { configured, resolvedKind: "openbao", state: "active", detail: "OpenBao Transit + KV configured" };
  }
  if (configured === "aws_kms") {
    return { configured, resolvedKind: "aws_kms", state: "active", detail: "AWS KMS per-account provider configured" };
  }
  if (configured === "in_memory") {
    return { configured, resolvedKind: "in_memory", state: "active", detail: "Disposable in-memory provider active" };
  }
  if (configured === "auto" && hasMasterSecret) {
    return { configured, resolvedKind: "builtin", state: "active", detail: "Built-in MongoDB AES-256-GCM key provider active (auto)" };
  }
  return {
    configured,
    resolvedKind: "disabled",
    state: "disabled",
    detail: "No account key provider configured (set ACCOUNT_KEY_MASTER_SECRET for built-in or OPENBAO_ADDR/OPENBAO_TOKEN)",
  };
}

export function resolveAccountKeyProviderKind(): AccountKeyProviderKind {
  const diag = diagnoseAccountKeyProvider();
  if (diag.state === "incomplete") {
    throw new AccountKeyAccessError("provider_outage", diag.detail);
  }
  if (diag.state === "disallowed_in_production") {
    throw new AccountKeyAccessError("provider_outage", diag.detail);
  }
  return diag.resolvedKind as AccountKeyProviderKind;
}

export function createConfiguredAccountKeyProvider(opts?: {
  database?: any;
  awsKmsClient?: AwsKmsClient;
  resolveAwsAccountKeyRef?: (accountId: string) => Promise<string> | string;
  verifyExclusiveOwnership?: (accountId: string, keyRef: string) => Promise<boolean> | boolean;
}): AccountKeyProvider | null {
  const kind = resolveAccountKeyProviderKind();
  if (kind === "disabled") return null;

  if (kind === "builtin") {
    const masterSecret = config.identity.accountKeyMasterSecret;
    if (!masterSecret || masterSecret.length < 32) {
      throw new AccountKeyAccessError(
        "provider_outage",
        "Built-in key provider requires ACCOUNT_KEY_MASTER_SECRET (minimum 32 characters)",
      );
    }
    if (!opts?.database) {
      throw new AccountKeyAccessError("provider_outage", "Built-in key provider requires a MongoDB database handle");
    }
    return new MongoAccountKeyProvider({ masterSecret, database: opts.database });
  }

  if (kind === "openbao") {
    const { addr, token, transitMount, kvMount, namespace } = config.identity.openbao;
    if (!addr || !token) {
      throw new AccountKeyAccessError("provider_outage", "OpenBao key provider configuration incomplete");
    }
    return new OpenBaoAccountKeyProvider({
      address: addr,
      token,
      transitMount,
      kvMount,
      namespace,
    });
  }

  if (kind === "aws_kms") {
    const disallowedSharedKeyRefs = config.identity.awsKmsKeyId ? [config.identity.awsKmsKeyId] : [];
    const mongoStore = opts?.database ? createMongoAwsKmsKeyStore(opts.database) : null;
    const resolver = opts?.resolveAwsAccountKeyRef ?? mongoStore?.resolveAccountKeyRef;
    const verifyOwnership = opts?.verifyExclusiveOwnership ?? mongoStore?.verifyExclusiveOwnership;
    if (!resolver) {
      throw new AccountKeyAccessError(
        "provider_outage",
        "AWS KMS requires durable per-account key ownership store; shared AWS_KMS_KEY_ID is disallowed",
      );
    }
    return new AwsKmsAccountKeyProvider({
      client: opts?.awsKmsClient ?? createAwsKmsHttpClient(),
      resolveAccountKeyRef: resolver,
      verifyExclusiveOwnership: verifyOwnership,
      disallowedSharedKeyRefs,
    });
  }

  if (config.env === "production") {
    throw new AccountKeyAccessError("provider_outage", "InMemoryAccountKeyProvider is disallowed in production");
  }
  if (!cachedInMemoryProvider) {
    cachedInMemoryProvider = new InMemoryAccountKeyProvider();
  }
  return cachedInMemoryProvider;
}

export function resolveRuntimeProtectedDeps(
  database: any,
  deps?: { protectedProfileStore?: ProtectedProfileCollection; accountKeyProvider?: AccountKeyProvider },
): { protectedProfileStore: ProtectedProfileCollection; accountKeyProvider?: AccountKeyProvider } {
  const accountKeyProvider = deps?.accountKeyProvider ?? createConfiguredAccountKeyProvider({ database }) ?? undefined;
  return {
    protectedProfileStore: deps?.protectedProfileStore ?? new MongoProfileCollection(database),
    accountKeyProvider,
  };
}
