# 0010 · Self Hosted Account Key Management (OpenBao Transit)

**Status**: Proposed  
**Date**: 2026-12-11  
**Branch**: `v2`  
**Verified Baseline**: `403d7bd`

## Summary

SWYRA Auth V2 seals per account protected fields (`identity_profiles`, `export_jobs`) with per field 256 bit AES-256-GCM DEKs wrapped by `AccountKeyProvider`. Previously only `InMemoryAccountKeyProvider` (disposable, non persistent) and `AwsKmsAccountKeyProvider` (requires AWS KMS) existed, with no configuration driven provider factory. This spec selects **OpenBao Transit** as the self hosted production key authority, defines `OpenBaoAccountKeyProvider` and a config based provider factory, and documents exact operational costs and destruction guarantees.

## Audit of Existing Implementation

- `AccountKeyProvider` (`backend/src/modules/identity/accounts/account-key-provider.ts:25-48`) defines `wrapDataKey`, `unwrapDataKey`, `denyAccess`, `scheduleDestruction`, and `getKeyState`, plus `AccountKeyAccessError` codes (`cross_account_denied`, `key_denied`, `key_scheduled_destruction`, `key_destroyed`, `provider_outage`, `key_not_found`).
- `AwsKmsAccountKeyProvider` (`backend/src/modules/identity/accounts/aws-kms-account-key-provider.ts:52`) binds `EncryptionContext: { swyra_account_id: accountId }` and maps KMS states (`Enabled` -> `active`, `Disabled` -> `denied`, `PendingDeletion` -> `scheduled_destruction`, `NotFoundException` -> `key_destroyed`).
- `sealProtectedField` / `openProtectedField` (`backend/src/modules/identity/profile/protected-envelope.ts`) generates a 32 byte DEK per field, wraps it via `AccountKeyProvider`, and binds canonical AAD `[accountId, collection, recordId, fieldPurpose, schemaVersion, keyVersion]`.
- `processNextDeletionCleanupJob` (`backend/src/modules/identity/privacy/deletion-cleanup.ts`) executes Phase 1 (`denyAccess` + `scheduleDestruction`), Phase 2 (purges credentials, lookups, `identity_profiles`, consents, devices), and Final phase (verifies `getKeyState === "destroyed"` before marking `user.status = "purged"`).

## Evaluation: OpenBao Transit vs Alternatives

| Option | Self Hosted | Per Account Cost | Native Key Wrap & AAD | Key Rotation | Immediate Delete | Operational Overhead |
|---|---|---|---|---|---|---|
| **OpenBao Transit** (Recommended) | Yes (Apache 2.0 / MPL 2.0 fork) | Zero per key fee | `aes256-gcm96` + `associated_data` | `POST /keys/:name/rotate` | Yes (`DELETE /keys/:name`) | Medium (run OpenBao + unseal + TLS + backups) |
| Local Master KEK in `.env` | Yes | Zero | Software HKDF/AES-GCM | Manual | No (cannot destroy per account key) | Low, but weak erasure and single point of compromise |
| AWS KMS | No (AWS account required) | \$1/key/month + API calls | Native `EncryptionContext` | Annual/manual | 7 to 30 day pending window | Low (managed service) |

**Decision:** Use **OpenBao Transit** via native `fetch` (zero external Vault/OpenBao SDK dependencies) behind `AccountKeyProvider`.

## Operational Costs and Destruction Guarantees

1. **Operational Costs:**
   - Self hosted deployments must operate OpenBao (single node or HA Raft) with TLS, unseal/auto unseal management, scoped AppRole or token authentication (`transit/*` + `kv/*` state), and monitoring.
   - Each `wrapDataKey` / `unwrapDataKey` incurs one local/VPC HTTP(S) round trip to OpenBao (~1 to 3 ms on loopback/LAN).
   - No per key monthly charge, allowing isolated per account Transit keys (`swyra-acct-<sha256_prefix>`).
2. **Destruction Guarantees and Backup Caveat:**
   - Calling `scheduleDestruction` in OpenBao Transit configures `deletion_allowed: true` and executes `DELETE /v1/<transitMount>/keys/<keyName>`, immediately removing the key from **live** OpenBao storage and transitioning the key state to `destroyed`.
   - Any MongoDB backup restored later against the live OpenBao instance cannot unwrap `identity_profiles` or `export_jobs` sealed under that `keyRef` (`key_destroyed`), and the `deletion_ledger` blocks identity resurrection on login/lookup/profile/export paths.
   - **Honest limitation:** If an **OpenBao storage/Raft snapshot** taken *prior* to key deletion is also restored alongside an old MongoDB backup, the restored OpenBao instance will still contain the deleted key. True cryptographic erasure against backup restoration therefore requires OpenBao snapshot retention/purge policies in addition to live key deletion.

## Design

- **Adapter (`backend/src/modules/identity/accounts/openbao-account-key-provider.ts`):**
  - Uses native `fetch` with `AbortSignal.timeout(2000)` and explicit `X-Vault-Token` (or `OPENBAO_TOKEN`) and optional `X-Vault-Namespace`.
  - Per account key name: `swyra-acct-${sha256(accountId).slice(0, 32)}`, `keyRef = "openbao:v1:" + keyName`.
  - `wrapDataKey`: ensures the Transit key exists (`type: "aes256-gcm96"`, `exportable: false`, `allow_plaintext_backup: false`), verifies it is not `denied` or `destroyed`, and calls `POST /v1/<transitMount>/encrypt/<keyName>` with `plaintext` (base64) and `associated_data` (base64 of `swyra_account_id:${accountId}`).
  - `unwrapDataKey`: verifies `keyRef` belongs to `accountId` (`cross_account_denied` on mismatch), checks denial state, and calls `POST /v1/<transitMount>/decrypt/<keyName>` with `associated_data`. Missing key (404/400 `encryption key not found`) returns `key_destroyed` if previously marked destroyed/deleted, or `key_not_found` if never provisioned.
  - `rotateKey` (helper): calls `POST /v1/<transitMount>/keys/<keyName>/rotate`, incrementing OpenBao `latest_version` while preserving decryption of prior versions.
  - `denyAccess`: records `"denied"` state in OpenBao KV (`<kvMount>/data/swyra-key-state/<keyName>`) with monotonic sequence; rejects downgrade if already `destroyed`.
  - `scheduleDestruction`: marks state `"destroyed"` in OpenBao KV, sets `deletion_allowed: true` on the Transit key, and executes `DELETE /v1/<transitMount>/keys/<keyName>` (idempotent if already destroyed).
  - Outages / 5xx / network errors fail closed with `AccountKeyAccessError("provider_outage", ...)`.
- **Configuration & Provider Factory (`backend/src/modules/identity/accounts/key-provider-factory.ts`):**
  - `ACCOUNT_KEY_PROVIDER`: `auto` | `openbao` | `aws_kms` | `in_memory` | `disabled` (default `auto`).
  - `OPENBAO_ADDR`, `OPENBAO_TOKEN`, `OPENBAO_TRANSIT_MOUNT` (default `transit`), `OPENBAO_KV_MOUNT` (default `secret`), `OPENBAO_NAMESPACE` (optional).
  - In `NODE_ENV=production`, `OPENBAO_ADDR` must use `https://` (non-loopback) unless `DEPLOYMENT_ENVIRONMENT=development-cloud` or `development`, and `in_memory` is disallowed in production.
  - `resolveRuntimeProtectedDeps` wires the configured provider into registration, protected profiles, OAuth JWT issuance, UserInfo, refresh, export, email change, and deletion cleanup (failing closed when a required provider is missing).
  - `docker-compose.yml` pins `openbao/openbao:2.7.3` with persistent file storage (`docker/openbao/config.hcl`) and least-privilege ACL policy (`docker/openbao/swyra-policy.hcl`).
- **Migration Strategy:**
  - Existing encrypted envelopes carry `keyRef` (`mem_key_*`, AWS KMS ARN/ID, or `openbao:v1:*`). Re-sealing an existing profile (`sealProtectedField` under the target provider) migrates records cleanly without changing envelope schema (`ProtectedEnvelope`).
