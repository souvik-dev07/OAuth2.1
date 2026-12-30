import { Hono } from "hono";
import { handleEmailChangeRequest, handleEmailChangeConfirm } from "../authentication/recovery/email-change";
import { handleConfirmRecentAuth, handleListOwnerSessions, handleRevokeOwnerSession, handleListOwnerApps, handleDisconnectOwnerApp, handleGetOwnerMe, handlePatchOwnerMe, handleGetOwnerPrivacy, handlePatchOwnerPrivacy } from "./profile/owner-portal";
import { handleCreateOwnerExport, handleDownloadOwnerExport, handleGetOwnerExportStatus } from "./privacy/export-route";
import { handleGetDeletionStatus, handleRequestOwnerDeletion } from "./privacy/deletion-route";
import { csrfProtection } from "../../middleware/csrf";
import {
  handleGetRegistrationConfig,
  handleGetRegistrationIntentStatus,
} from "../authentication/registration/registration-shared";
import {
  handleRegistrationStart,
  handleRegistrationResend,
} from "../authentication/registration/registration";
import { handleRegistrationVerify } from "../authentication/registration/registration-verify";
import { handleRegistrationComplete, handleUsernameCheck } from "../authentication/registration/registration-complete-route";
import {
  handleListBrowserAccounts,
  handleRemoveBrowserAccount,
  handleSelectBrowserAccount,
  handleSignOutBrowserAccount,
} from "./accounts/accounts";
import {
  handleGetOwnerContextMe,
  handleIssueIdentityContext,
  handleRenewIdentityContext,
} from "./contexts/contexts";
import { handleClaimInvitation } from "./invitations/invitations";
import { handleGetConsentContext } from "./consent/consent-context";
import { handleBackupCodeRecovery, recoveryAccountRateLimit, recoveryIpRateLimit } from "../authentication/recovery/recovery";
import {
  contextIssueIpRateLimit,
  handleOwnerTotpDisable,
  handleOwnerTotpEnable,
  handleOwnerTotpVerify,
  totpIpRateLimit,
  totpSubjectRateLimit,
} from "../authentication/mfa/totp";
import { handleMailCallback } from "../../infrastructure/mail/mail-webhooks";
import {
  handleListDevices,
  handleRevokeDevice,
  handleRevokeCredential,
  handleWebAuthnRegisterOptions,
  handleWebAuthnRegisterVerify,
  handleWebAuthnAssertOptions,
  handleWebAuthnAssertVerify,
  handleVerifyLoginStepUp,
} from "./devices/devices";

const identity = new Hono();

identity.use("*", async (c, next) => {
  c.header("Cache-Control", "no-store");
  await next();
});

identity.use("/registration/*", csrfProtection);
identity.use("/username/*", csrfProtection);
identity.use("/accounts/*", csrfProtection);
identity.use("/contexts", csrfProtection);
identity.use("/contexts/*", csrfProtection);
identity.use("/invitations/*", csrfProtection);
identity.use("/recovery/*", csrfProtection);
identity.use("/totp/*", csrfProtection);
identity.use("/email-change/*", csrfProtection);
identity.use("/sessions", csrfProtection);
identity.use("/sessions/*", csrfProtection);
identity.use("/apps", csrfProtection);
identity.use("/apps/*", csrfProtection);
identity.use("/me", csrfProtection);
identity.use("/me/*", csrfProtection);
identity.use("/devices", csrfProtection);
identity.use("/devices/*", csrfProtection);

identity.get("/registration/config", handleGetRegistrationConfig);
identity.get("/registration/intent/:intentId", handleGetRegistrationIntentStatus);
identity.post("/registration/start", handleRegistrationStart);
identity.post("/registration/resend", handleRegistrationResend);
identity.post("/registration/verify", handleRegistrationVerify);
identity.post("/registration/complete", handleRegistrationComplete);
identity.post("/username/check", handleUsernameCheck);

identity.get("/accounts", handleListBrowserAccounts);
identity.post("/accounts/select", handleSelectBrowserAccount);
identity.post("/accounts/sign-out", handleSignOutBrowserAccount);
identity.post("/accounts/remove", handleRemoveBrowserAccount);
identity.get("/consent/context", handleGetConsentContext);

identity.post("/contexts", contextIssueIpRateLimit, handleIssueIdentityContext);
identity.get("/contexts/me", handleGetOwnerContextMe);
identity.post("/contexts/renew", handleRenewIdentityContext);

identity.post("/invitations/claim", handleClaimInvitation);
identity.post("/recovery/backup-code", recoveryIpRateLimit, recoveryAccountRateLimit, handleBackupCodeRecovery);

identity.post("/totp/enable", totpIpRateLimit, handleOwnerTotpEnable);
identity.post("/totp/verify", totpIpRateLimit, totpSubjectRateLimit, handleOwnerTotpVerify);
identity.post("/totp/disable", totpIpRateLimit, totpSubjectRateLimit, handleOwnerTotpDisable);
identity.post("/email-change/request", totpIpRateLimit, handleEmailChangeRequest);
identity.post("/email-change/confirm", totpIpRateLimit, handleEmailChangeConfirm);
identity.get("/sessions", handleListOwnerSessions);
identity.post("/sessions/confirm-auth", totpIpRateLimit, totpSubjectRateLimit, handleConfirmRecentAuth);
identity.post("/sessions/:sessionId/revoke", totpIpRateLimit, handleRevokeOwnerSession);
identity.get("/apps", handleListOwnerApps);
identity.post("/apps/:clientId/disconnect", totpIpRateLimit, handleDisconnectOwnerApp);
identity.get("/me", handleGetOwnerMe);
identity.patch("/me", totpIpRateLimit, handlePatchOwnerMe);
identity.post("/me/export", totpIpRateLimit, handleCreateOwnerExport);
identity.get("/me/export/:jobId", handleGetOwnerExportStatus);
identity.get("/me/export/:jobId/download", handleDownloadOwnerExport);

identity.get("/devices", handleListDevices);
identity.post("/devices/:deviceId/revoke", totpIpRateLimit, handleRevokeDevice);
identity.post("/devices/credentials/:credentialId/revoke", totpIpRateLimit, handleRevokeCredential);
identity.post("/devices/webauthn/register/options", totpIpRateLimit, handleWebAuthnRegisterOptions);
identity.post("/devices/webauthn/register/verify", totpIpRateLimit, handleWebAuthnRegisterVerify);
identity.post("/devices/webauthn/assert/options", totpIpRateLimit, handleWebAuthnAssertOptions);
identity.post("/devices/webauthn/assert/verify", totpIpRateLimit, handleWebAuthnAssertVerify);
identity.post("/devices/step-up/verify", totpIpRateLimit, handleVerifyLoginStepUp);
identity.post("/me/deletion", totpIpRateLimit, handleRequestOwnerDeletion);
identity.get("/deletion/status", handleGetDeletionStatus);
identity.get("/privacy", handleGetOwnerPrivacy);
identity.patch("/privacy", totpIpRateLimit, handlePatchOwnerPrivacy);

identity.post("/mail/callbacks", handleMailCallback);

export default identity;
