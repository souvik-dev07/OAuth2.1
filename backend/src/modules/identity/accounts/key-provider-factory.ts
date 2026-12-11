import { config } from "../../../config";
import { MongoProfileCollection, type ProtectedProfileCollection } from "../profile/protected-profile-store";
import {
  AccountKeyAccessError,
  InMemoryAccountKeyProvider,
  type AccountKeyProvider,
} from "./account-key-provider";
import { AwsKmsAccountKeyProvider, createAwsKmsHttpClient, type AwsKmsClient } from "./aws-kms-account-key-provider";
import { OpenBaoAccountKeyProvider } from "./openbao-account-key-provider";

export type AccountKeyProviderKind = "openbao" | "aws_kms" | "in_memory" | "disabled";

let cachedInMemoryProvider: InMemoryAccountKeyProvider | null = null;

export function resolveAccountKeyProviderKind(): AccountKeyProviderKind {
  const configured = config.identity.accountKeyProvider;
  if (configured !== "auto") return configured;
  if (config.identity.openbao.addr && config.identity.openbao.token) {
    return "openbao";
  }
  if (config.identity.awsKmsKeyId && process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY) {
    return "aws_kms";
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
    const keyId = config.identity.awsKmsKeyId;
    const resolver = opts?.resolveAwsAccountKeyRef ?? (keyId ? () => keyId : undefined);
    if (!resolver) {
      throw new AccountKeyAccessError("provider_outage", "AWS_KMS_KEY_ID or key-ref resolver must be configured");
    }
    return new AwsKmsAccountKeyProvider({
      client: opts?.awsKmsClient ?? createAwsKmsHttpClient(),
      resolveAccountKeyRef: resolver,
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
  const accountKeyProvider = deps?.accountKeyProvider ?? createConfiguredAccountKeyProvider() ?? undefined;
  return {
    protectedProfileStore: deps?.protectedProfileStore ?? new MongoProfileCollection(database),
    accountKeyProvider,
  };
}
