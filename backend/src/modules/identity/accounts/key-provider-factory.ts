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
  database?: any;
  awsKmsClient?: AwsKmsClient;
  resolveAwsAccountKeyRef?: (accountId: string) => Promise<string> | string;
  verifyExclusiveOwnership?: (accountId: string, keyRef: string) => Promise<boolean> | boolean;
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
