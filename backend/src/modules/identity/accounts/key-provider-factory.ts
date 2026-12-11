import { config } from "../../../config";
import { MongoProfileCollection, type ProtectedProfileCollection } from "../profile/protected-profile-store";
import {
  AccountKeyAccessError,
  InMemoryAccountKeyProvider,
  type AccountKeyProvider,
} from "./account-key-provider";
import { AwsKmsAccountKeyProvider, type AwsKmsClient } from "./aws-kms-account-key-provider";
import { OpenBaoAccountKeyProvider } from "./openbao-account-key-provider";

export type AccountKeyProviderKind = "openbao" | "aws_kms" | "in_memory" | "disabled";

let cachedInMemoryProvider: InMemoryAccountKeyProvider | null = null;

export function resolveAccountKeyProviderKind(): AccountKeyProviderKind {
  const configured = config.identity.accountKeyProvider;
  if (configured !== "auto") return configured;
  if (config.identity.openbao.addr && config.identity.openbao.token) {
    return "openbao";
  }
  return "disabled";
}

export function createConfiguredAccountKeyProvider(opts?: {
  awsKmsClient?: AwsKmsClient;
  resolveAwsAccountKeyRef?: (accountId: string) => Promise<string> | string;
}): AccountKeyProvider | null {
  const kind = resolveAccountKeyProviderKind();
  if (kind === "disabled") return null;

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
    if (!opts?.awsKmsClient || !opts?.resolveAwsAccountKeyRef) {
      throw new AccountKeyAccessError("provider_outage", "AWS KMS client and key-ref resolver must be configured");
    }
    return new AwsKmsAccountKeyProvider({
      client: opts.awsKmsClient,
      resolveAccountKeyRef: opts.resolveAwsAccountKeyRef,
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
): { protectedProfileStore?: ProtectedProfileCollection; accountKeyProvider?: AccountKeyProvider } {
  const accountKeyProvider = deps?.accountKeyProvider ?? createConfiguredAccountKeyProvider() ?? undefined;
  if (!accountKeyProvider) {
    return {
      protectedProfileStore: deps?.protectedProfileStore,
      accountKeyProvider: undefined,
    };
  }
  return {
    protectedProfileStore: deps?.protectedProfileStore ?? new MongoProfileCollection(database),
    accountKeyProvider,
  };
}
