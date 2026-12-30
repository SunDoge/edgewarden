import type { Context } from "hono";
import type { HonoEnv } from "../env";
import { checkAccountRateLimit } from "../middleware/rate-limit";
import {
  hashPasswordServer,
  usesRandomPasswordSalt,
  verifyLoginPassword,
} from "../services/auth";
import { approvedLoginRequest } from "../services/approved-login-request";
import { decryptCredential } from "../services/credential-protection";
import * as usersDb from "../services/db/users";
import * as webauthnDb from "../services/db/webauthn";
import { getDevice } from "../services/db/devices";
import {
  consumeLoginEmailCode,
  newDeviceVerificationEnabled,
  queueLoginEmailCode,
} from "../services/login-email-codes";
import { issueIdentitySession } from "../services/identity-session";
import {
  isLoginLocked,
  loginAttemptIdentifierHash,
  recordLoginFailure,
} from "../services/login-attempts";
import { scheduleNewDeviceLoginEmail } from "../services/new-device-login-email";
import {
  logPushRelayFailure,
  pushDeviceRegistrationFromDatabase,
  resolvePushRelayStatus,
} from "../services/push-relay";
import {
  liveRememberedDeviceQuery,
  newRememberedDeviceToken,
  rememberedDeviceProof,
} from "../services/remembered-two-factor";
import { turnstileEnabled, verifyTurnstileToken } from "../services/turnstile";
import {
  completeTwoFactorRecovery,
  matchesTwoFactorRecoveryCode,
} from "../services/two-factor-recovery";
import { loadYubicoCredentials } from "../services/yubico-config";
import { identityErrorResponse } from "../utils/response";
import { now } from "../utils/time";
import { isTotpEnabled, verifyTotpToken } from "../utils/totp";
import {
  userYubicoPublicIds,
  verifyYubicoOtp,
  yubicoPublicId,
} from "../utils/yubico";
import {
  buildTokenResponse,
  getWebRememberedDeviceToken,
  readDeviceInfo,
  setWebRememberedDeviceToken,
  setWebRefreshCookie,
  usesVaultCookies,
  TWO_FACTOR_AUTHENTICATOR,
  TWO_FACTOR_EMAIL,
  TWO_FACTOR_RECOVERY,
  TWO_FACTOR_REMEMBER,
  TWO_FACTOR_WEBAUTHN,
  TWO_FACTOR_YUBIKEY,
  twoFactorRequiredResponse,
} from "./identity-token-helpers";
import { assertTwoFactorPasskey } from "./two-factor-passkeys";

function deviceVerificationError(
  message:
    | "No device information provided"
    | "New device verification required"
    | "Invalid New Device OTP",
) {
  // Official clients compare ErrorModel.Message verbatim when opening the OTP prompt.
  return identityErrorResponse(
    message,
    "device_error",
    400,
    message.toLowerCase(),
  );
}

export async function handlePasswordGrant(
  c: Context<HonoEnv>,
): Promise<Response> {
  const db = c.get("db");
  const body = c.get("tokenRequest");
  const email = body.username?.toLowerCase();
  const passwordHash = body.password;
  const twoFactorToken = body.twoFactorToken ?? body.TwoFactorToken ?? "";
  const twoFactorProvider =
    body.twoFactorProvider ?? body.TwoFactorProvider ?? "";
  const requestedAuthRequestId = (
    body.authRequest ??
    body.AuthRequest ??
    ""
  ).trim();
  const deviceInfo = readDeviceInfo(body);
  const vaultCookies = usesVaultCookies(body);
  const twoFactorClient = {
    native: !vaultCookies,
    deviceIdentifier: deviceInfo.identifier,
  };
  if (!(await resolvePushRelayStatus(db, c.env)).enabled)
    deviceInfo.pushToken = null;

  if (turnstileEnabled(c.env) && !requestedAuthRequestId) {
    const captchaResponse = body.captchaResponse ?? body.CaptchaResponse ?? "";
    const remoteIp = c.req.header("CF-Connecting-IP") ?? undefined;
    if (
      !(await verifyTurnstileToken(c.env, captchaResponse, "login", remoteIp))
    ) {
      return identityErrorResponse(
        "Human verification failed. Please try again.",
        "CaptchaRequired",
        400,
      );
    }
  }

  if (!email || !passwordHash) {
    return identityErrorResponse(
      "Email and password are required",
      "invalid_request",
      400,
    );
  }
  if (
    !(await checkAccountRateLimit(c, email)) ||
    (await isLoginLocked(db, email))
  ) {
    return identityErrorResponse(
      "Too many failed login attempts.",
      "TooManyRequests",
      429,
    );
  }

  let user = await usersDb.getUserByEmail(db, email);
  if (!user || user.status !== "active") {
    await recordLoginFailure(db, email);
    return identityErrorResponse(
      "Username or password is incorrect. Try again",
      "invalid_grant",
      400,
    );
  }

  const authRequestId = requestedAuthRequestId;
  let valid = false;
  let validatedAuthRequestId: string | null = null;
  if (authRequestId) {
    const request = await approvedLoginRequest(
      db,
      user.id,
      authRequestId,
      passwordHash,
    );
    if (request) {
      valid = true;
      validatedAuthRequestId = request.id;
    }
  } else {
    valid = await verifyLoginPassword(
      passwordHash,
      user.master_password_hash,
      user.email,
    );
  }

  if (!valid) {
    await recordLoginFailure(db, email);
    return identityErrorResponse(
      "Username or password is incorrect. Try again",
      "invalid_grant",
      400,
    );
  }
  const twoFactorPasskeys =
    await webauthnDb.countAccountPasskeyCredentialsByUserId(
      db,
      user.id,
      "twoFactor",
    );
  const yubicoIds = userYubicoPublicIds(user);
  let totpSecret: string | null = null;
  let recoveryCode: string | null = null;
  try {
    totpSecret = user.totp_secret
      ? await decryptCredential(
          user.totp_secret,
          c.env.DATA_ENCRYPTION_SECRET,
          "totp-secret",
        )
      : null;
    recoveryCode = user.totp_recovery_code
      ? await decryptCredential(
          user.totp_recovery_code,
          c.env.DATA_ENCRYPTION_SECRET,
          "totp-recovery",
        )
      : null;
  } catch {
    return identityErrorResponse(
      "Two-step configuration could not be decrypted",
      "server_error",
      500,
    );
  }

  const needsTwoFactor =
    isTotpEnabled(totpSecret) ||
    Boolean(user.two_factor_email) ||
    twoFactorPasskeys > 0 ||
    yubicoIds.length > 0;
  let rememberedProof: string | undefined;
  let newRememberedToken: string | undefined;
  const twoFactorUser = user;
  async function requireTwoFactor(provider: string) {
    if (
      twoFactorUser.two_factor_email &&
      (provider === String(TWO_FACTOR_EMAIL) ||
        (!isTotpEnabled(totpSecret) && !twoFactorPasskeys && !yubicoIds.length))
    ) {
      await queueLoginEmailCode(c.executionCtx, db, c.env, twoFactorUser, {
        purpose: "email-login",
        scope: "",
        recipient: twoFactorUser.two_factor_email,
      });
    }
    return twoFactorRequiredResponse(
      c.req.raw,
      c.env,
      db,
      twoFactorUser,
      twoFactorClient,
    );
  }

  // Device approval replaces the master-password proof; it still needs 2FA.
  if (needsTwoFactor) {
    let provider = twoFactorProvider.trim();
    let token = twoFactorToken.trim();
    if (vaultCookies && !provider && !token) {
      const cookie = getWebRememberedDeviceToken(c, user.id);
      if (cookie) {
        provider = String(TWO_FACTOR_REMEMBER);
        token = cookie;
      }
    }
    if (provider === String(TWO_FACTOR_REMEMBER)) {
      if (deviceInfo.identifier && /^[\w-]{43}$/.test(token)) {
        const proof = await rememberedDeviceProof(
          c.env.JWT_SECRET,
          user,
          deviceInfo.identifier,
          token,
        );
        if (
          await liveRememberedDeviceQuery(
            db,
            user.id,
            deviceInfo.identifier,
            proof,
            now(),
          ).executeTakeFirst()
        )
          rememberedProof = proof;
      }
      if (!rememberedProof) {
        if (vaultCookies) setWebRememberedDeviceToken(c, user.id, "");
        return requireTwoFactor(provider);
      }
    } else if (!provider || !token) {
      return requireTwoFactor(provider);
    } else if (provider === String(TWO_FACTOR_AUTHENTICATOR)) {
      if (!(await verifyTotpToken(totpSecret ?? "", token))) {
        return identityErrorResponse(
          "Two-step token is invalid. Try again.",
          "invalid_grant",
          400,
        );
      }
    } else if (provider === String(TWO_FACTOR_EMAIL)) {
      if (
        !user.two_factor_email ||
        !(await consumeLoginEmailCode(
          db,
          c.env.JWT_SECRET,
          user,
          {
            purpose: "email-login",
            scope: "",
            recipient: user.two_factor_email,
          },
          token,
        ))
      ) {
        return identityErrorResponse(
          "Two-step email code is invalid or expired.",
          "invalid_grant",
          400,
        );
      }
    } else if (provider === String(TWO_FACTOR_WEBAUTHN)) {
      try {
        await assertTwoFactorPasskey(
          c.req.raw,
          c.env,
          db,
          c.get("dbDialect"),
          user,
          twoFactorClient,
          JSON.parse(token),
        );
      } catch {
        return identityErrorResponse(
          "Two-step passkey is invalid. Try again.",
          "invalid_grant",
          400,
        );
      }
    } else if (provider === String(TWO_FACTOR_YUBIKEY)) {
      const credentials = await loadYubicoCredentials(db, c.env);
      const publicId = yubicoPublicId(token);
      if (
        !credentials ||
        !publicId ||
        !yubicoIds.includes(publicId) ||
        !(await verifyYubicoOtp(token, credentials))
      ) {
        return identityErrorResponse(
          "YubiKey OTP is invalid. Try again.",
          "invalid_grant",
          400,
        );
      }
    } else if (
      provider === String(TWO_FACTOR_RECOVERY) ||
      provider === "-1" ||
      provider === "100"
    ) {
      const stamp =
        recoveryCode && matchesTwoFactorRecoveryCode(token, recoveryCode)
          ? await completeTwoFactorRecovery(
              c,
              user,
              validatedAuthRequestId ?? undefined,
            )
          : null;
      if (!stamp) {
        return identityErrorResponse(
          "Recovery code is invalid.",
          "invalid_grant",
          400,
        );
      }
      // Recovery used and invalidated the verified approval in its transaction.
      validatedAuthRequestId = null;
      const updatedUser = await usersDb.getUserById(db, user.id);
      if (
        !updatedUser ||
        updatedUser.status !== "active" ||
        updatedUser.security_stamp !== stamp
      ) {
        return identityErrorResponse(
          "Account is unavailable.",
          "invalid_grant",
          400,
        );
      }
      user = updatedUser;
    } else {
      return identityErrorResponse(
        "Two-step token is invalid. Try again.",
        "invalid_grant",
        400,
      );
    }
    if (
      deviceInfo.identifier &&
      (body.twoFactorRemember ?? body.TwoFactorRemember) === "1" &&
      [
        TWO_FACTOR_AUTHENTICATOR,
        TWO_FACTOR_EMAIL,
        TWO_FACTOR_WEBAUTHN,
        TWO_FACTOR_YUBIKEY,
      ].some((method) => String(method) === provider)
    )
      newRememberedToken = newRememberedDeviceToken();
  } else if (
    !validatedAuthRequestId &&
    user.verify_devices &&
    user.created_at <= now() - 86_400 &&
    !(
      deviceInfo.identifier &&
      (await getDevice(db, user.id, deviceInfo.identifier))
    ) &&
    (await newDeviceVerificationEnabled(db, c.env)) &&
    (await db
      .selectFrom("devices")
      .select("id")
      .where("user_id", "=", user.id)
      .executeTakeFirst())
  ) {
    if (!deviceInfo.identifier)
      return deviceVerificationError("No device information provided");
    const challenge = {
      purpose: "new-device",
      scope: deviceInfo.identifier,
      recipient: user.email,
    } as const;
    const supplied = body.NewDeviceOtp ?? body.newDeviceOtp;
    if (supplied === undefined) {
      const queued = await queueLoginEmailCode(
        c.executionCtx,
        db,
        c.env,
        user,
        challenge,
      );
      if (!queued)
        return identityErrorResponse(
          "New device verification email is unavailable.",
          "server_error",
          503,
        );
      return deviceVerificationError("New device verification required");
    }
    if (
      !(await consumeLoginEmailCode(
        db,
        c.env.JWT_SECRET,
        user,
        challenge,
        supplied.trim(),
      ))
    )
      return deviceVerificationError("Invalid New Device OTP");
    if (user.email_verified !== 1) {
      await db
        .updateTable("users")
        .set({ email_verified: 1 })
        .where("id", "=", user.id)
        .where("security_stamp", "=", user.security_stamp)
        .execute();
      user = { ...user, email_verified: 1 };
    }
  }

  if (!authRequestId && !usesRandomPasswordSalt(user.master_password_hash)) {
    const upgradedHash = await hashPasswordServer(passwordHash);
    await db
      .updateTable("users")
      .set({ master_password_hash: upgradedHash })
      .where("id", "=", user.id)
      .where("master_password_hash", "=", user.master_password_hash)
      .where("security_stamp", "=", user.security_stamp)
      .where("status", "=", "active")
      .where("deletion_requested_at", "is", null)
      .execute();
  }

  const session = await issueIdentitySession({
    db,
    dialect: c.get("dbDialect"),
    user,
    device: deviceInfo,
    jwtSecret: c.env.JWT_SECRET,
    clientId: body.client_id,
    rememberedDeviceProof: rememberedProof,
    newRememberedDeviceProof: newRememberedToken
      ? await rememberedDeviceProof(
          c.env.JWT_SECRET,
          user,
          deviceInfo.identifier,
          newRememberedToken,
        )
      : undefined,
    loginFailureIdentifierHash: await loginAttemptIdentifierHash(email),
    authRequest: validatedAuthRequestId
      ? { id: validatedAuthRequestId, token: crypto.randomUUID() }
      : null,
  });
  if (!session) {
    if (rememberedProof) {
      if (vaultCookies) setWebRememberedDeviceToken(c, user.id, "");
      return requireTwoFactor(String(TWO_FACTOR_REMEMBER));
    }
    return identityErrorResponse(
      "Authentication request has already been used.",
      "invalid_grant",
      400,
    );
  }
  const { accessToken, refreshToken } = session;
  scheduleNewDeviceLoginEmail(
    c.executionCtx,
    c.env,
    user,
    session.registeredDevice,
  );
  if (deviceInfo.pushToken && session.deviceSession) {
    c.executionCtx.waitUntil(
      pushDeviceRegistrationFromDatabase(
        c.env,
        user.id,
        session.deviceSession.identifier,
      ).catch((error) =>
        logPushRelayFailure("push.device.login-register.failed", error),
      ),
    );
  }
  if (vaultCookies) {
    setWebRefreshCookie(c, refreshToken, user.id);
    if (newRememberedToken)
      setWebRememberedDeviceToken(c, user.id, newRememberedToken);
  }
  return c.json(
    buildTokenResponse(
      accessToken,
      refreshToken,
      user,
      vaultCookies ? undefined : newRememberedToken,
      null,
      !vaultCookies,
    ),
  );
}
