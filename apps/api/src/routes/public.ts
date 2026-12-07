import { Hono } from "hono";
import type { HonoEnv } from "../env";
import {
  confirmAccountDeletion,
  sendAccountDeletionLink,
} from "../handlers/account-deletion";
import { verifyEmailToken } from "../handlers/account-email";
import {
  resendNewDeviceEmail,
  sendEmailTwoFactorLogin,
} from "../handlers/login-email";
import { downloadAttachment, uploadAttachment } from "../handlers/attachments";
import {
  createAuthRequest,
  getAuthRequestResponse,
} from "../handlers/auth-requests";
import { getKnownDevice } from "../handlers/devices";
import {
  checkDigitalAssetLink,
  getFillAssistFile,
  getFillAssistManifest,
} from "../handlers/fill-assist";
import { getWebsiteIcon } from "../handlers/icons";
import {
  connectToken,
  getPasskeyAssertionOptions,
  prelogin,
  revokeToken,
} from "../handlers/identity";
import {
  getAlive,
  getConfig,
  getHealth,
  getVersion,
  publicPasswordHint,
  registerAccount,
} from "../handlers/public";
import {
  connectAnonymousRealtime,
  connectRealtime,
  negotiateRealtime,
} from "../handlers/realtime";
import {
  finishOfficialRegistration,
  startOfficialRegistration,
  verifyOfficialRegistration,
} from "../handlers/registration";
import {
  accessSendFileWithToken,
  accessSendWithToken,
  downloadSendFile,
} from "../handlers/sends";
import { recoverTwoFactor } from "../handlers/two-factor";
import {
  revocationRequestValidator,
  tokenRequestValidator,
} from "../middleware/validation";

export const publicRouter = new Hono<HonoEnv>()
  .get("/api/demo", (c) => {
    c.header("Cache-Control", "no-store");
    return c.json({ enabled: false });
  })
  .post("/notifications/hub/negotiate", ...negotiateRealtime)
  .get("/notifications/hub", ...connectRealtime)
  .get("/notifications/anonymous-hub", ...connectAnonymousRealtime)
  .get("/api/notifications/hub", ...connectRealtime)
  .post("/identity/accounts/prelogin", ...prelogin)
  .post("/identity/accounts/prelogin/password", ...prelogin)
  .get(
    "/identity/accounts/webauthn/assertion-options",
    ...getPasskeyAssertionOptions,
  )
  .post("/identity/connect/token", tokenRequestValidator, ...connectToken)
  .post(
    "/identity/connect/revocation",
    revocationRequestValidator,
    ...revokeToken,
  )
  .post("/identity/accounts/recover-2fa", ...recoverTwoFactor)
  .post(
    "/identity/accounts/register/send-verification-email",
    ...startOfficialRegistration,
  )
  .post(
    "/identity/accounts/register/verification-email-clicked",
    ...verifyOfficialRegistration,
  )
  .post("/identity/accounts/register/finish", ...finishOfficialRegistration)
  .get("/api/devices/knowndevice", ...getKnownDevice)
  .post("/api/auth-requests", ...createAuthRequest)
  .post("/api/auth-requests/", ...createAuthRequest)
  .get("/api/auth-requests/:id/response", ...getAuthRequestResponse)
  .get("/fill-assist/manifest.json", ...getFillAssistManifest)
  .get("/fill-assist/:filename", ...getFillAssistFile)
  .get("/.well-known/assetlinks/check", ...checkDigitalAssetLink)
  .get("/icons/:host/icon.png", ...getWebsiteIcon)
  .put("/api/ciphers/:id/attachment/:attachmentId", ...uploadAttachment)
  .post("/api/ciphers/:id/attachment/:attachmentId", ...uploadAttachment)
  .get("/api/attachments/download", ...downloadAttachment)
  .get("/api/ciphers/attachment/download", ...downloadAttachment)
  .post("/api/sends/access", ...accessSendWithToken)
  .post("/api/sends/access/file/:fileId", ...accessSendFileWithToken)
  .get("/api/sends/:idOrAccessId/:fileId", ...downloadSendFile)
  // Edgewarden owns this flow (bootstrap secret, invite code, and Turnstile).
  // Current Bitwarden registration instead uses identity email verification.
  .post("/api/edgewarden/accounts/register", ...registerAccount)
  .post("/api/accounts/password-hint", ...publicPasswordHint)
  .post("/api/accounts/delete-recover", ...sendAccountDeletionLink)
  .post("/api/accounts/delete-recover-token", ...confirmAccountDeletion)
  .post("/api/accounts/verify-email-token", ...verifyEmailToken)
  .post("/api/accounts/resend-new-device-otp", ...resendNewDeviceEmail)
  .post("/api/two-factor/send-email-login", ...sendEmailTwoFactorLogin)
  .get("/config", ...getConfig)
  .get("/api/config", ...getConfig)
  .get("/alive", ...getAlive)
  .get("/api/alive", ...getAlive)
  .get("/identity/alive", ...getAlive)
  .get("/api/health", ...getHealth)
  .get("/api/version", ...getVersion);
