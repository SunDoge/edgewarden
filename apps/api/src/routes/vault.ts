import { Hono } from "hono";
import type { HonoEnv } from "../env";
import {
  disableEmailTwoFactor,
  enableEmailTwoFactor,
  getEmailTwoFactor,
  sendEmailTwoFactorSetup,
} from "../handlers/login-email";
import { deleteAccount } from "../handlers/account-deletion";
import {
  requestAccountActionOtp,
  verifyAccountActionOtp,
} from "../handlers/account-action-otp";
import { deauthorizeSessions } from "../handlers/account-sessions";
import {
  changeAccountEmail,
  sendChangeEmailToken,
  sendEmailVerification,
} from "../handlers/account-email";
import { regenerateAccountKeyPair } from "../handlers/account-key-regeneration";
import {
  getAccountKeyRotation,
  getKeyRotationData,
  rotateAccountKey,
  rotateOfficialAccountKey,
  rotateOfficialPasswordKey,
} from "../handlers/account-key-rotation";
import {
  createAccountPasskey,
  deleteAccountPasskey,
  getAccountPasskeyActionAssertionOptions,
  getAccountPasskeyAttestationOptions,
  listAccountPasskeys,
  updateAccountPasskeyEncryption,
} from "../handlers/account-passkeys";
import {
  changeKdf,
  changePassword,
  getApiKey,
  getKeys,
  getProfile,
  getRevisionDate,
  listAccountOrganizations,
  rotateApiKey,
  setKeys,
  setUserKeyId,
  setVerifyDevices,
  updateAvatar,
  updateProfile,
  verifyAccountPassword,
} from "../handlers/accounts";
import {
  createAdminInvite,
  deleteAdminInvite,
  deleteAdminInvites,
  deleteAdminUser,
  getAdminPushRelaySettings,
  getAdminRegistrationPolicy,
  getAdminV2AutoUpgrade,
  getAdminEmailSettings,
  getAuditSettings,
  listAdminInvites,
  listAdminUsers,
  listAuditLogs,
  setAdminUserStatus,
  updateAdminRegistrationPolicy,
  updateAdminV2AutoUpgrade,
  updateAdminEmailSettings,
  testAdminEmailSettings,
  testAdminPushRelaySettings,
  updateAdminPushRelaySettings,
  updateAuditSettings,
} from "../handlers/admin";
import {
  cancelDeviceUnlockRequest,
  createDeviceUnlockRequest,
  getAuthRequest,
  listAuthRequests,
  listPendingAuthRequests,
  redeemDeviceUnlockRequest,
  updateAuthRequest,
} from "../handlers/auth-requests";
import {
  deleteRemoteBackup,
  downloadRemoteBackup,
  exportBackup,
  getBackupBlob,
  getBackupSettings,
  importBackup,
  inspectRemoteBackup,
  listRemoteBackups,
  restoreRemoteBackup,
  runBackup,
  updateBackupSettings,
} from "../handlers/backup";
import { getEmptyCompatibilityList } from "../handlers/compatibility";
import {
  clearDevicePushToken,
  createDevice,
  deleteAllDevices,
  deleteDevice,
  deleteDevices,
  getDevice,
  getKnownDevice,
  getProtectedDevice,
  listDevices,
  reportLostDeviceTrust,
  untrustDevices,
  updateDeviceKeys,
  updateDevice,
  updateDeviceName,
  updateDevicePushToken,
  updateDevicesTrust,
} from "../handlers/devices";
import { getDomains, updateDomains } from "../handlers/domains";
import {
  approveEmergencyAccess,
  confirmEmergencyContact,
  deleteEmergencyAccess,
  emergencyAccessPolicies,
  getEmergencyAccess,
  getEmergencyAccessAttachment,
  initiateEmergencyAccess,
  inviteEmergencyContact,
  listGrantedEmergencyAccess,
  listTrustedEmergencyContacts,
  rejectEmergencyAccess,
  takeoverEmergencyAccess,
  takeoverEmergencyAccessPassword,
  updateEmergencyContact,
  viewEmergencyAccess,
} from "../handlers/emergency-access";
import {
  acceptEmergencyInvitation,
  resendEmergencyInvitation,
} from "../handlers/emergency-access-invitations";
import {
  createFolder,
  deleteAllFolders,
  deleteFolder,
  deleteFolders,
  getFolder,
  listFolders,
  updateFolder,
} from "../handlers/folders";
import {
  getUserPublicKey,
  getUserPublicKeys,
  listUserCollections,
} from "../handlers/organizations";
import { createRealtimeConnectionTicket } from "../handlers/realtime";
import {
  createFileSend,
  createTextSend,
  deleteSend,
  deleteSends,
  getSend,
  getSendFileUpload,
  listSends,
  removeSendAuth,
  removeSendPassword,
  uploadSendFile,
  updateSend,
} from "../handlers/sends";
import { sync } from "../handlers/sync";
import {
  disableAuthenticator,
  disableTwoFactor,
  enableAuthenticator,
  getAuthenticator,
  getRecoveryCode,
  listTwoFactor,
} from "../handlers/two-factor";
import {
  createTwoFactorPasskey,
  deleteAllTwoFactorPasskeys,
  deleteTwoFactorPasskey,
  getTwoFactorPasskeyChallenge,
  getTwoFactorPasskeys,
} from "../handlers/two-factor-passkeys";
import {
  disableYubikeys,
  getYubikeySettings,
  saveYubicoConfig,
  saveYubikeys,
} from "../handlers/yubikey";
import { authMiddleware, requireAdmin } from "../middleware/auth";
import { realtimeMutationMiddleware } from "../middleware/realtime";
import {
  requireAccountPasskey,
  requireAuthRequest,
  requireDevice,
  requireDeviceByIdentifier,
  requireFolder,
  requireSend,
  requireSendFile,
} from "../middleware/resources";
import {
  attachmentRoutes,
  cipherArchiveRoutes,
  cipherRoutes,
} from "./vault/ciphers";
import {
  organizationBaseRoutes,
  organizationCollectionRoutes,
  organizationMemberRoutes,
} from "./vault/organizations";

const accountRoutes = new Hono<HonoEnv>()
  .get("/api/accounts/organizations", ...listAccountOrganizations)
  .get("/api/users/:userId/public-key", ...getUserPublicKey)
  .get("/api/users/:userId/keys", ...getUserPublicKeys)
  .get("/api/accounts/profile", ...getProfile)
  .put("/api/accounts/profile", ...updateProfile)
  .put("/api/accounts/avatar", ...updateAvatar)
  .get("/api/accounts/keys", ...getKeys)
  .post("/api/accounts/keys", ...setKeys)
  .post("/api/accounts/key-management/user-key-id", ...setUserKeyId)
  .post(
    "/api/accounts/key-management/regenerate-keys",
    ...regenerateAccountKeyPair,
  )
  .get("/api/accounts/key-management/key-rotation-data", ...getKeyRotationData)
  .post(
    "/api/accounts/key-management/rotate-user-account-keys",
    ...rotateOfficialPasswordKey,
  )
  .post(
    "/api/accounts/key-management/rotate-user-keys",
    ...rotateOfficialAccountKey,
  )
  .get("/api/edgewarden/accounts/key-rotation", ...getAccountKeyRotation)
  .post("/api/edgewarden/accounts/key-rotation", ...rotateAccountKey)
  .post("/api/accounts/password", ...changePassword)
  .post("/api/accounts/kdf", ...changeKdf)
  .post("/api/accounts/email-token", ...sendChangeEmailToken)
  .post("/api/accounts/email", ...changeAccountEmail)
  .post("/api/accounts/verify-email", ...sendEmailVerification)
  .post("/api/accounts/verify-password", ...verifyAccountPassword)
  .post("/api/accounts/request-otp", ...requestAccountActionOtp)
  .post("/api/accounts/verify-otp", ...verifyAccountActionOtp)
  .post("/api/accounts/security-stamp", ...deauthorizeSessions)
  .put("/api/accounts/verify-devices", ...setVerifyDevices)
  .get("/api/accounts/revision-date", ...getRevisionDate)
  .post("/api/accounts/api-key", ...getApiKey)
  .post("/api/accounts/rotate-api-key", ...rotateApiKey)
  .delete("/api/accounts", ...deleteAccount)
  .get("/api/two-factor", ...listTwoFactor)
  .post("/api/two-factor/get-email", ...getEmailTwoFactor)
  .post("/api/two-factor/send-email", ...sendEmailTwoFactorSetup)
  .put("/api/two-factor/email", ...enableEmailTwoFactor)
  .delete("/api/two-factor/email", ...disableEmailTwoFactor)
  .post("/api/two-factor/get-authenticator", ...getAuthenticator)
  .put("/api/two-factor/authenticator", ...enableAuthenticator)
  .delete("/api/two-factor/authenticator", ...disableAuthenticator)
  // Edgewarden recovery extension: the Bitwarden API only exposes
  // provider-specific removal endpoints, while this action intentionally
  // removes every configured provider after password re-verification.
  .post("/api/edgewarden/two-factor/disable", ...disableTwoFactor)
  .post("/api/two-factor/get-recover", ...getRecoveryCode)
  .post("/api/two-factor/get-webauthn", ...getTwoFactorPasskeys)
  .post(
    "/api/two-factor/get-webauthn-challenge",
    ...getTwoFactorPasskeyChallenge,
  )
  .put("/api/two-factor/webauthn", ...createTwoFactorPasskey)
  .delete("/api/two-factor/webauthn", ...deleteTwoFactorPasskey)
  .delete("/api/two-factor/webauthn/all", ...deleteAllTwoFactorPasskeys);

const yubikeyControlRoutes = new Hono<HonoEnv>().put(
  "/config",
  requireAdmin,
  ...saveYubicoConfig,
);

const yubikeyCompatibilityRoutes = new Hono<HonoEnv>()
  .post("/api/two-factor/get-yubikey", ...getYubikeySettings)
  .put("/api/two-factor/yubikey", ...saveYubikeys)
  .delete("/api/two-factor/yubikey", ...disableYubikeys);

const folderAndDeviceRoutes = new Hono<HonoEnv>()
  .get("/api/folders", ...listFolders)
  .post("/api/folders", ...createFolder)
  .delete("/api/folders", ...deleteFolders)
  .delete("/api/folders/all", ...deleteAllFolders)
  .get("/api/folders/:id", requireFolder, ...getFolder)
  .put("/api/folders/:id", requireFolder, ...updateFolder)
  .delete("/api/folders/:id", requireFolder, ...deleteFolder)
  .get("/api/devices", ...listDevices)
  .post("/api/devices", ...createDevice)
  .post("/api/edgewarden/devices/delete", ...deleteDevices)
  .get("/api/devices/knowndevice", ...getKnownDevice)
  .get(
    "/api/devices/identifier/:identifier",
    requireDeviceByIdentifier,
    ...getDevice,
  )
  .get("/api/devices/:id", requireDevice, ...getDevice)
  .put("/api/devices/:id", requireDevice, ...updateDevice)
  .put(
    "/api/devices/identifier/:identifier/token",
    requireDeviceByIdentifier,
    ...updateDevicePushToken,
  )
  .put(
    "/api/devices/identifier/:identifier/clear-token",
    requireDeviceByIdentifier,
    ...clearDevicePushToken,
  )
  .delete("/api/devices/:id", requireDevice, ...deleteDevice)
  .post("/api/devices/:id/deactivate", requireDevice, ...deleteDevice)
  .put("/api/edgewarden/devices/:id/name", requireDevice, ...updateDeviceName)
  .put(
    "/api/devices/:identifier/keys",
    requireDeviceByIdentifier,
    ...updateDeviceKeys,
  )
  .post(
    "/api/devices/:identifier/retrieve-keys",
    requireDeviceByIdentifier,
    ...getProtectedDevice,
  )
  .post("/api/devices/update-trust", ...updateDevicesTrust)
  .post("/api/devices/untrust", ...untrustDevices)
  .post("/api/devices/lost-trust", ...reportLostDeviceTrust)
  .delete("/api/edgewarden/devices", ...deleteAllDevices);

const requestAndSettingsRoutes = new Hono<HonoEnv>()
  .post("/api/edgewarden/unlock-requests", ...createDeviceUnlockRequest)
  .post(
    "/api/edgewarden/unlock-requests/:id/redeem",
    ...redeemDeviceUnlockRequest,
  )
  .delete("/api/edgewarden/unlock-requests/:id", ...cancelDeviceUnlockRequest)
  .get("/api/auth-requests", ...listAuthRequests)
  .get("/api/auth-requests/pending", ...listPendingAuthRequests)
  .get("/api/auth-requests/:id", requireAuthRequest, ...getAuthRequest)
  .put("/api/auth-requests/:id", requireAuthRequest, ...updateAuthRequest)
  .get("/api/settings/domains", ...getDomains)
  .put("/api/settings/domains", ...updateDomains)
  .get("/api/collections", ...listUserCollections)
  .get("/api/policies", ...getEmptyCompatibilityList);

const emergencyAccessRoutes = new Hono<HonoEnv>()
  .get("/api/emergency-access/trusted", ...listTrustedEmergencyContacts)
  .get("/api/emergency-access/granted", ...listGrantedEmergencyAccess)
  .post("/api/emergency-access/invite", ...inviteEmergencyContact)
  .post("/api/emergency-access/:id/accept", ...acceptEmergencyInvitation)
  .post("/api/emergency-access/:id/reinvite", ...resendEmergencyInvitation)
  .get("/api/emergency-access/:id", ...getEmergencyAccess)
  .put("/api/emergency-access/:id", ...updateEmergencyContact)
  .post("/api/emergency-access/:id/confirm", ...confirmEmergencyContact)
  .post("/api/emergency-access/:id/initiate", ...initiateEmergencyAccess)
  .post("/api/emergency-access/:id/approve", ...approveEmergencyAccess)
  .post("/api/emergency-access/:id/reject", ...rejectEmergencyAccess)
  .post("/api/emergency-access/:id/view", ...viewEmergencyAccess)
  .get(
    "/api/emergency-access/:id/:cipherId/attachment/:attachmentId",
    ...getEmergencyAccessAttachment,
  )
  .post("/api/emergency-access/:id/takeover", ...takeoverEmergencyAccess)
  .post(
    "/api/emergency-access/:id/password",
    ...takeoverEmergencyAccessPassword,
  )
  .get("/api/emergency-access/:id/policies", ...emergencyAccessPolicies)
  .delete("/api/emergency-access/:id", ...deleteEmergencyAccess);

const backupRoutes = new Hono<HonoEnv>()
  .use("/api/admin/backup/*", requireAdmin)
  .post("/api/admin/backup/export", ...exportBackup)
  .get("/api/admin/backup/blob", ...getBackupBlob)
  .get("/api/admin/backup/settings", ...getBackupSettings)
  .put("/api/admin/backup/settings", ...updateBackupSettings)
  .post("/api/admin/backup/run", ...runBackup)
  .get("/api/admin/backup/remote", ...listRemoteBackups)
  .get("/api/admin/backup/remote/download", ...downloadRemoteBackup)
  .get("/api/admin/backup/remote/integrity", ...inspectRemoteBackup)
  .delete("/api/admin/backup/remote/file", ...deleteRemoteBackup)
  .post("/api/admin/backup/remote/restore", ...restoreRemoteBackup)
  .post("/api/admin/backup/import", ...importBackup);

const adminRoutes = new Hono<HonoEnv>()
  .use("/api/admin/*", requireAdmin)
  .get("/api/admin/users", ...listAdminUsers)
  .get("/api/admin/registration", ...getAdminRegistrationPolicy)
  .get("/api/admin/v2-upgrade", ...getAdminV2AutoUpgrade)
  .get("/api/admin/email", ...getAdminEmailSettings)
  .get("/api/admin/push-relay", ...getAdminPushRelaySettings)
  .put("/api/admin/registration", ...updateAdminRegistrationPolicy)
  .put("/api/admin/v2-upgrade", ...updateAdminV2AutoUpgrade)
  .put("/api/admin/email", ...updateAdminEmailSettings)
  .post("/api/admin/email/test", ...testAdminEmailSettings)
  .put("/api/admin/push-relay", ...updateAdminPushRelaySettings)
  .post("/api/admin/push-relay/test", ...testAdminPushRelaySettings)
  .put("/api/admin/users/:id/status", ...setAdminUserStatus)
  .delete("/api/admin/users/:id", ...deleteAdminUser)
  .get("/api/admin/invites", ...listAdminInvites)
  .post("/api/admin/invites", ...createAdminInvite)
  .delete("/api/admin/invites/:code", ...deleteAdminInvite)
  .delete("/api/admin/invites", ...deleteAdminInvites)
  .get("/api/admin/logs", ...listAuditLogs)
  .get("/api/admin/logs/settings", ...getAuditSettings)
  .put("/api/admin/logs/settings", ...updateAuditSettings);

const apiPasskeyRoutes = new Hono<HonoEnv>()
  .get("/api/webauthn", ...listAccountPasskeys)
  .post(
    "/api/webauthn/attestation-options",
    ...getAccountPasskeyAttestationOptions,
  )
  .post(
    "/api/webauthn/assertion-options",
    ...getAccountPasskeyActionAssertionOptions,
  )
  .post("/api/webauthn", ...createAccountPasskey)
  .put("/api/webauthn", ...updateAccountPasskeyEncryption)
  .post(
    "/api/webauthn/:id/delete",
    requireAccountPasskey,
    ...deleteAccountPasskey,
  );

const compatibilityPasskeyRoutes = new Hono<HonoEnv>()
  .get("/webauthn", ...listAccountPasskeys)
  .post("/webauthn/attestation-options", ...getAccountPasskeyAttestationOptions)
  .post(
    "/webauthn/assertion-options",
    ...getAccountPasskeyActionAssertionOptions,
  )
  .post("/webauthn", ...createAccountPasskey)
  .put("/webauthn", ...updateAccountPasskeyEncryption)
  .post("/webauthn/:id/delete", requireAccountPasskey, ...deleteAccountPasskey);

const sendRoutes = new Hono<HonoEnv>()
  .get("/api/sends", ...listSends)
  .post("/api/sends", ...createTextSend)
  .post("/api/sends/file/v2", ...createFileSend)
  .post("/api/edgewarden/sends/delete", ...deleteSends)
  .get("/api/sends/:id", requireSend, ...getSend)
  .put("/api/sends/:id", requireSend, ...updateSend)
  .delete("/api/sends/:id", requireSend, ...deleteSend)
  .put("/api/sends/:id/remove-password", requireSend, ...removeSendPassword)
  .put("/api/sends/:id/remove-auth", requireSend, ...removeSendAuth)
  .get(
    "/api/sends/:id/file/:fileId",
    requireSend,
    requireSendFile,
    ...getSendFileUpload,
  )
  .post(
    "/api/sends/:id/file/:fileId",
    requireSend,
    requireSendFile,
    ...uploadSendFile,
  );

export const vaultRouter = new Hono<HonoEnv>()
  .use("/api/*", authMiddleware)
  .use("/api/*", realtimeMutationMiddleware)
  .use("/webauthn/*", authMiddleware)
  .use("/webauthn", authMiddleware)
  .get("/api/sync", ...sync)
  .post("/api/notifications/token", ...createRealtimeConnectionTicket)
  .route("/", accountRoutes)
  .route("/", organizationBaseRoutes)
  .route("/", organizationMemberRoutes)
  .route("/", organizationCollectionRoutes)
  .route("/api/yubico-control", yubikeyControlRoutes)
  .route("/", yubikeyCompatibilityRoutes)
  .route("/", cipherRoutes)
  .route("/", cipherArchiveRoutes)
  .route("/", attachmentRoutes)
  .route("/", folderAndDeviceRoutes)
  .route("/", requestAndSettingsRoutes)
  .route("/", emergencyAccessRoutes)
  .route("/", backupRoutes)
  .route("/", adminRoutes)
  .route("/", apiPasskeyRoutes)
  .route("/", compatibilityPasskeyRoutes)
  .route("/", sendRoutes);
